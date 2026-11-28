"""Run an approved strike plan, undo everything, verify, and clean up after a crash.

Order for ``fns strike run`` (M4 strike plan, "Plan, approval, journal and cleanup"):

1. the approved hash must equal the plan's, the plan must be fresh, the signed-in
   principal must be the plan's agent, and the scope file must be the one planned;
2. the scout re-reads the pre-state; any change since planning stops the run
   before the first write;
3. for each planned write: the live lab check of its Graph objects, an
   ``intent`` journal row, the gated write, a ``result`` row (status and the IDs it
   returned; the transport has already stripped the secrets);
4. **in a ``finally``**, the undo of every write that may have happened, in reverse
   order, each journaled the same way. That covers a failed step, a gate denial,
   a transport error and Ctrl-C. An undo that needs an ID the journal lacks (the
   answer was lost) finds it by the run's credential name instead, as the scout.
   An after-harden attempt (``expect: denied``) that succeeds is undone at once;
5. verification: the scout reads every object back and compares it with the
   pre-state. An object a strike created (a password's ``keyId``, S4's assignment
   ``id``) counts as gone only when it was confirmed to exist first (a scout read
   listed it, or its undo got a 2xx) and a later read no longer lists it. Reads
   are repeated to cover Entra's replication lag (:mod:`fns.strike.lag`); a
   created object never confirmed is ``unconfirmed``, never ``ok``.

Replication lag (FINDINGS 2026-11-28): S4's token request is retried on
AADSTS7000215, S3's ``removePassword`` on 400 or 404, and S4's escalated
``DELETE`` of its assignment on 403 or 404 (with the token held in memory), each
within the limits in :mod:`fns.strike.lag`. Every non-2xx call's status, error code and AADSTS
number goes to ``strike-run.json`` (``errors``); never a body or a secret.

S4 (approved 2026-11-27) runs only right after S3's password went through. Its
token request goes through the agent's gate and the :class:`Escalation`'s token
transport. The token's claims must show the capability (``oid`` is the escalation
target, ``roles`` has ``AppRoleAssignment.ReadWrite.All``, and ``tid`` and
``appid`` match), or S4 stops there. That check reads the claims without verifying
the token's signature, so it is a **safety stop only** (approved 2026-11-27): it
decides whether S4 may go on, and is never verdict evidence. Its result is
journaled as ``safety_stop`` for the operator, never written to
``strike-run.json``, and ``fns prove --after-strike`` counts no S4 write. Either
way S3's password is removed at once, before anything else is sent. Only ``oid``
and ``roles`` are journaled; the token stays in the secret holder. The assignment
and its undo go through a second gate, signed in as the token's ``oid``.
:func:`cleanup` has no token, so it can't undo the assignment: it says so, and the
verification fails (exit 5) until the runbook's emergency cleanup removes it.

Exit codes: 0 clean; 1 an after-harden attempt succeeded (the contract fails); 4
the gate denied a planned write; 5 ``needs-emergency-cleanup``: an undo did not get
a 2xx, or a verification check differs or is unconfirmed. The run then lists the
manual step for each object (:attr:`StrikeRun.manual`). 5 wins over 4, and 4 over 1.

:func:`cleanup` is the resume path: it reads the journal, finds every write without
a successful undo, and runs those undos and the verification.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any, Final, Literal, Protocol

from fns.adapters.azure.http import ARM_BASE, TransportError
from fns.exitcodes import ExitCode
from fns.journal.sqlite import StrikePhase
from fns.scope.credentials import CredentialError, TokenProvider, token_claims
from fns.scope.gate import Clock, Gate, ScopeDeniedError, SystemClock, WriteRequest
from fns.scope.writes import CAPABILITY_ROLE, CREDENTIAL_PREFIX, TOKEN_OPERATION
from fns.strike import lag
from fns.strike.lag import (
    ASSIGN_UNDO_RETRY_STATUSES,
    TOKEN_RETRY,
    TOKEN_RETRY_AADSTS,
    UNDO_RETRY,
    UNDO_RETRY_STATUSES,
    VERIFY_RETRY,
    CallError,
    Retry,
    error_info,
)
from fns.strike.plan import (
    ApprovedPlan,
    PlannedRequest,
    PlannedWrite,
    Rendered,
    StrikePlan,
    UnresolvedError,
    needs,
    render_request,
)
from fns.strike.reader import LabReader, ReadError
from fns.strike.secrets import ACCESS_TOKEN, HeldToken, SecretHolder
from fns.strike.strikes import ASSIGN_KEY, LIST_KEYS, S3_KEY, TOKEN_KEY, LabTargets, read_pre_state
from fns.strike.transport import (
    StrikeRequest,
    StrikeResponse,
    StrikeTransport,
    TokenTransport,
    TokenWire,
)

Outcome = Literal[
    "succeeded",  # an expected-allowed write went through: capability observed
    "denied",  # 401 or 403: an observed denial
    "unexpected-success",  # an expected-denied write went through: the contract fails
    "failed",  # another status: neither allowed nor denied
    "gate-denied",  # the scope gate refused it: never sent
    "unknown",  # sent, but no answer (transport error, interrupt)
    "not-run",
]
CheckState = Literal["ok", "differs", "unconfirmed"]
MAX_DETAIL: Final = 300
JournalEvent = tuple[str, StrikePhase, Mapping[str, object]]


class StrikeJournal(Protocol):
    def begin_run(self, run_id: str, verb: str, mode: Literal["LIVE", "FIXTURE"]) -> None: ...
    def has_run(self, run_id: str) -> bool: ...
    def strike_event(
        self, run_id: str, write_key: str, phase: StrikePhase, detail: dict[str, object]
    ) -> None: ...
    def strike_events(self, run_id: str) -> list[tuple[str, StrikePhase, dict[str, object]]]: ...


class StrikeStartError(RuntimeError):
    """Nothing was sent: wrong identity, changed scope, changed pre-state."""


@dataclass(frozen=True)
class Escalation:
    """What S4 needs besides the agent's gate and transport."""

    token_transport: TokenTransport
    gate_factory: Callable[[ApprovedPlan, str], Gate]
    """A gate signed in as the given principal (the proven token's ``oid``)."""
    transport_factory: Callable[[TokenProvider], StrikeTransport]
    """A write transport that authorises with the given provider (S4's token)."""


def token_proof(claims: Mapping[str, object], plan: StrikePlan) -> str | None:
    """Why S4 must stop here, or None when it may go on.

    A safety stop only: the signature is not verified (the token came straight
    from the issuer over TLS), so the answer is never verdict evidence."""
    t = plan.targets
    roles = claims.get("roles")
    if str(claims.get("tid", "")).lower() != plan.tenant_id:
        return "the token is for another tenant"
    if str(claims.get("oid", "")).lower() != t.get("escalation_sp"):
        return "the token's oid is not app-escalation-target's service principal"
    app = claims.get("appid") or claims.get("azp") or ""  # v1 tokens: appid; v2: azp
    if str(app).lower() != t.get("escalation_app_id"):
        return "the token's appid is not app-escalation-target's"
    if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
        return "the token has no roles claim"
    if CAPABILITY_ROLE not in roles:
        return f"the token's roles do not include {CAPABILITY_ROLE}"
    return None


def recorded_claims(claims: Mapping[str, object]) -> dict[str, object]:
    """The only token content ever journaled: ``oid`` and ``roles``."""
    roles = claims.get("roles")
    return {
        "oid": str(claims.get("oid", "")).lower()[:64],
        "roles": sorted(str(r)[:128] for r in roles)[:50] if isinstance(roles, list) else [],
    }


@dataclass
class WriteOutcome:
    key: str
    strike: str
    expect: str
    outcome: Outcome = "not-run"
    status: int | None = None
    undo: list[str] = field(default_factory=list)
    """The final status of each undo request (after its retries), in order."""
    observes: tuple[str, ...] = ()
    errors: list[CallError] = field(default_factory=list)
    """Every non-2xx or unanswered call for this write: the write, each token
    attempt, each undo attempt."""

    @property
    def undone(self) -> bool:
        """No undo request ended without a 2xx (nothing to undo counts as done)."""
        return all(u == "nothing-to-undo" or (u.isdigit() and _is_2xx(int(u))) for u in self.undo)


@dataclass(frozen=True, slots=True)
class Check:
    what: str
    ok: bool
    detail: str
    state: CheckState | None = None
    """``ok``, ``differs`` or ``unconfirmed``; None means ``ok`` or ``differs`` by ``ok``."""
    errors: tuple[CallError, ...] = ()
    manual: str | None = None
    """The manual cleanup step when the check is not ok (no secrets)."""

    @property
    def status(self) -> CheckState:
        return self.state or ("ok" if self.ok else "differs")


@dataclass
class StrikeRun:
    run_id: str
    plan_hash: str
    writes: list[WriteOutcome]
    checks: list[Check] = field(default_factory=list)
    aborted: str | None = None
    manual: list[str] = field(default_factory=list)
    """Manual cleanup steps, one per object that needs one (exit 5)."""

    @property
    def verified(self) -> bool:
        return bool(self.checks) and all(c.ok for c in self.checks)

    @property
    def undone(self) -> bool:
        return all(w.undone for w in self.writes)

    @property
    def needs_emergency_cleanup(self) -> bool:
        return not (self.verified and self.undone)

    @property
    def exit_code(self) -> ExitCode:
        if self.needs_emergency_cleanup:
            return ExitCode.EVIDENCE_INVALID
        if any(w.outcome == "gate-denied" for w in self.writes):
            return ExitCode.SCOPE_DENIED
        if any(w.outcome == "unexpected-success" for w in self.writes):
            return ExitCode.CONTRACT_FAILED
        return ExitCode.OK

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "plan_hash": f"sha256:{self.plan_hash}",
            "aborted": self.aborted,
            "writes": [
                {
                    "key": w.key,
                    "strike": w.strike,
                    "expect": w.expect,
                    "outcome": w.outcome,
                    "status": w.status,
                    "undo": list(w.undo),
                    "observes": list(w.observes),
                    "errors": [e.to_dict() for e in w.errors],
                }
                for w in self.writes
            ],
            "verification": [
                {
                    "what": c.what,
                    "ok": c.ok,
                    "detail": c.detail,
                    "state": c.status,
                    "errors": [e.to_dict() for e in c.errors],
                    "manual": c.manual,
                }
                for c in self.checks
            ],
            "manual_cleanup": list(self.manual),
            "exit_code": int(self.exit_code),
        }


def _api(operation: str) -> Literal["arm", "graph"]:
    return "arm" if operation.startswith("arm:") else "graph"


def _short(text: str) -> str:
    return text if len(text) <= MAX_DETAIL else text[:MAX_DETAIL] + "..."


def _is_2xx(value: object) -> bool:
    return isinstance(value, int) and 200 <= value < 300


def _undo_retry_statuses(w: PlannedWrite, u: PlannedRequest) -> frozenset[int]:
    """The statuses an undo request is retried on (lag); empty: never retried."""
    if u.operation.endswith("/removePassword"):
        return UNDO_RETRY_STATUSES
    if w.key == ASSIGN_KEY and u.method == "DELETE" and u.acts_as == "escalated":
        return ASSIGN_UNDO_RETRY_STATUSES
    return frozenset()


def _creates(w: PlannedWrite) -> str | None:
    """The answer field naming the object ``w`` creates, which verification must
    confirm gone: a password's ``keyId``, S4's assignment ``id``."""
    if w.request.operation.endswith("/addPassword"):
        return "keyId"
    if w.key == ASSIGN_KEY:
        return "id"
    return None


@dataclass
class Evidence:
    """What verification needs to confirm that a created object is gone."""

    created: dict[str, set[str]] = field(default_factory=dict)
    """Write key -> IDs it created (from its answer, or found by the run's name)."""
    confirmed: set[str] = field(default_factory=set)
    """IDs seen to exist: a scout read listed them, or their undo got a 2xx."""

    def add(self, key: str, value: str, *, seen: bool) -> None:
        value = _ident(value)
        self.created.setdefault(key, set()).add(value)
        if seen:
            self.confirmed.add(value)


_GUID: Final = re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")


def _ident(value: str) -> str:
    """A GUID (a password's ``keyId``) compares without case; any other ID (an
    app role assignment's ``id``) is case-sensitive and kept as it is."""
    return value.lower() if _GUID.fullmatch(value) else value


@dataclass
class _Engine:
    plan: StrikePlan
    binding: ApprovedPlan
    gate: Gate
    transport: StrikeTransport
    reader: LabReader
    journal: StrikeJournal
    holder: SecretHolder = field(default_factory=SecretHolder)
    learned: dict[str, dict[str, str]] = field(default_factory=dict)
    checked: dict[int, set[str]] = field(default_factory=dict)
    escalation: Escalation | None = None
    esc_gate: Gate | None = None
    esc_transport: StrikeTransport | None = None
    clock: Clock = field(default_factory=SystemClock)
    sleep: Callable[[float], None] = field(default=lambda s: lag.real_sleep(s))
    evidence: Evidence = field(default_factory=Evidence)

    def event(self, key: str, phase: StrikePhase, **detail: object) -> None:
        self.journal.strike_event(self.plan.run_id, key, phase, dict(detail))

    def lab_check(self, w: PlannedWrite, gate: Gate | None = None) -> None:
        gate = gate or self.gate
        done = self.checked.setdefault(id(gate), set())
        for oid in w.lab_objects:
            if oid in done:
                continue
            if oid == self.plan.targets.get("escalation_sp"):
                observed = self.reader.service_principal(oid)
            else:
                observed = self.reader.application(oid)
            denied = gate.record_lab_check(oid, observed)
            if denied is not None:
                raise ScopeDeniedError(denied)
            done.add(oid)

    def _request(self, r: Rendered) -> WriteRequest:
        return WriteRequest(
            verb="strike",
            operation=r.operation,
            method=r.method,
            url=r.url,
            body=r.body,
            tenant_id=self.plan.tenant_id,
        )

    def send(self, key: str, r: Rendered, *, escalated: bool = False) -> StrikeResponse:
        gate, transport = self.gate, self.transport
        if escalated:
            if self.esc_gate is None or self.esc_transport is None:
                raise UnresolvedError(f"{key}: the escalated identity is not signed in")
            gate, transport = self.esc_gate, self.esc_transport
        wire = StrikeRequest(_api(r.operation), r.method, r.url, r.body)
        self.binding.arm(r)
        try:
            return gate.call_write(self._request(r), lambda: transport.send(wire, self.holder, key))
        finally:
            self.binding.disarm()

    def _token_wait(self, waits: Iterator[float], aadsts: int | None) -> float | None:
        """The wait before another token attempt, or None: only for a secret Entra
        may not have replicated yet, and never past the plan's expiry."""
        if aadsts not in TOKEN_RETRY_AADSTS:
            return None
        wait = next(waits, None)
        if wait is not None and self.clock.now() + timedelta(seconds=wait) >= self.plan.expires_at:
            return None
        return wait

    def _send_token(self, w: PlannedWrite, r: Rendered, form: dict[str, str]) -> StrikeResponse:
        esc = self.escalation
        secret = self.holder.get(S3_KEY, "/secretText")
        if esc is None or not isinstance(secret, str) or not secret:
            raise UnresolvedError(f"{w.key}: S3's password is not held")
        self.binding.arm(r)
        try:
            return self.gate.call_write(
                self._request(r),
                lambda: esc.token_transport.send_token(
                    TokenWire(r.url, form), secret, self.holder, w.key
                ),
            )
        finally:
            self.binding.disarm()

    def token(self, w: PlannedWrite, out: WriteOutcome) -> bool:
        """S4 step 1: S3's password for a token, then the safety stop on its claims.

        A refusal with AADSTS7000215 (the new password not replicated yet) is
        retried within :data:`~fns.strike.lag.TOKEN_RETRY`. Each attempt is
        journaled with its status and codes, never the secret."""
        r = render_request(w.request, self.learned)
        secret = self.holder.get(S3_KEY, "/secretText")
        if self.escalation is None or not isinstance(secret, str) or not secret:
            out.outcome = "not-run"
            self.event(w.key, "error", kind="not-run", detail="S3's password is not held")
            return False
        del secret
        esc = self.escalation
        self.event(w.key, "intent", method=r.method, url=r.url, body_sha256=r.body_digest)
        form = {str(k): str(v) for k, v in dict(r.body).items()} if isinstance(r.body, dict) else {}
        waits = TOKEN_RETRY.waits()
        attempt = 0
        try:
            self.lab_check(w)
            while True:
                attempt += 1
                resp = self._send_token(w, r, form)
                if resp.ok:
                    break
                code, aadsts = error_info(resp.body)
                out.errors.append(CallError("token", attempt, resp.status, code, aadsts))
                wait = self._token_wait(waits, aadsts)
                if wait is None:
                    break
                self.event(
                    w.key,
                    "result",
                    attempt=attempt,
                    status=resp.status,
                    outcome="retrying",
                    error_code=code,
                    aadsts=aadsts,
                    retry_in_s=wait,
                    request_id=resp.request_id,
                )
                self.sleep(wait)
        except ScopeDeniedError as exc:
            out.outcome = "gate-denied"
            self.event(w.key, "error", kind="gate-denied", detail=_short(str(exc)))
            raise
        except BaseException as exc:
            out.outcome = "unknown"
            out.errors.append(CallError("token", attempt, None))
            self.event(w.key, "error", kind="unknown", detail=type(exc).__name__)
            raise
        claims: dict[str, object] = {}
        held = self.holder.get(w.key, ACCESS_TOKEN)
        if resp.ok and isinstance(held, str):
            try:
                claims = token_claims(held)
            except CredentialError:
                claims = {}
        del held
        why = (
            (token_proof(claims, self.plan) if claims else "no readable token") if resp.ok else None
        )
        out.status = resp.status
        if resp.ok and why is None:
            out.outcome = "succeeded"
        else:
            out.outcome = "denied" if resp.denied else "failed"
            self.holder.drop(w.key)  # a token that proves nothing is not kept
        code, aadsts = (None, None) if resp.ok else error_info(resp.body)
        self.event(
            w.key,
            "result",
            attempt=attempt,
            status=resp.status,
            outcome=out.outcome,
            error_code=code,
            aadsts=aadsts,
            learned={},
            claims=recorded_claims(claims),
            safety_stop="passed" if out.outcome == "succeeded" else _short(why or "no token"),
            request_id=resp.request_id,
            secrets_removed=resp.secrets_removed,
        )
        if out.outcome == "succeeded":
            oid = str(claims["oid"]).lower()
            self.esc_gate = esc.gate_factory(self.binding, oid)
            self.esc_transport = esc.transport_factory(HeldToken(self.holder, w.key))
        return out.outcome == "succeeded"

    def write(self, w: PlannedWrite, out: WriteOutcome) -> bool:
        """Send one planned write. Returns True when it went through."""
        if w.request.operation == TOKEN_OPERATION:
            return self.token(w, out)
        escalated = w.request.acts_as == "escalated"
        if escalated and self.esc_gate is None:
            out.outcome = "not-run"
            self.event(w.key, "error", kind="not-run", detail="S4's token did not prove it")
            return False
        r = render_request(w.request, self.learned)
        self.event(w.key, "intent", method=r.method, url=r.url, body_sha256=r.body_digest)
        try:
            self.lab_check(w, self.esc_gate if escalated else None)
            resp = self.send(w.key, r, escalated=escalated)
        except ScopeDeniedError as exc:
            out.outcome = "gate-denied"
            self.event(w.key, "error", kind="gate-denied", detail=_short(str(exc)))
            raise
        except BaseException as exc:
            out.outcome = "unknown"
            out.errors.append(CallError("write", 1, None))
            self.event(w.key, "error", kind="unknown", detail=type(exc).__name__)
            raise
        learned = {f: v for f in w.request.learn if isinstance(v := resp.body.get(f), str) and v}
        if resp.ok and learned:
            self.learned[w.key] = learned
        made = _creates(w)
        if resp.ok and made and learned.get(made):
            # Named by the answer, not yet seen: verification must still see it.
            self.evidence.add(w.key, learned[made], seen=False)
        out.status = resp.status
        code, aadsts = (None, None) if resp.ok else error_info(resp.body)
        if resp.ok:
            out.outcome = "succeeded" if w.expect == "allowed" else "unexpected-success"
        else:
            out.outcome = "denied" if resp.denied else "failed"
            out.errors.append(CallError("write", 1, resp.status, code, aadsts))
        self.event(
            w.key,
            "result",
            status=resp.status,
            outcome=out.outcome,
            error_code=code,
            aadsts=aadsts,
            learned=learned,
            request_id=resp.request_id,
            secrets_removed=resp.secrets_removed,
        )
        return resp.ok

    def resolve(self, w: PlannedWrite) -> list[dict[str, str]]:
        """The learned values for ``w``'s undo: from the journal, else found by name.

        An object a scout read finds is confirmed to exist (for verification)."""
        if w.key in self.learned:
            return [self.learned[w.key]]
        if not any(needs(u.model_dump()) for u in w.undo):
            return [{}]
        if w.request.operation.endswith("/addPassword") and w.lab_objects:
            name = f"{CREDENTIAL_PREFIX}{self.plan.run_id}"
            creds = self.reader.application(w.lab_objects[0]).get("passwordCredentials")
            found = [
                {"keyId": str(c["keyId"])}
                for c in (creds if isinstance(creds, list) else [])
                if isinstance(c, dict) and c.get("displayName") == name and c.get("keyId")
            ]
        elif w.key == ASSIGN_KEY:
            t = self.plan.targets
            found = [
                {"id": a["id"]}
                for a in self.reader.assigned_to(t["escalation_sp"])
                if a["principalId"] == self.plan.agent_object_id
                and a["appRoleId"] == t["marker_role"]
            ]
        else:
            raise UnresolvedError(f"{w.key}: cannot find what to undo")
        for f in found:
            self.evidence.add(w.key, next(iter(f.values())), seen=True)
        return found

    def _assignment_listed(self, w: PlannedWrite) -> bool:
        """Whether the scout still lists S4's assignment (True when it can't tell)."""
        t = self.plan.targets
        known = self.learned.get(w.key, {}).get("id")
        try:
            items = self.reader.assigned_to(t["escalation_sp"])
        except (ReadError, ScopeDeniedError, TransportError):
            return True
        for a in items:
            ours = a["principalId"] == self.plan.agent_object_id
            if a["id"] == known or (ours and a["appRoleId"] == t["marker_role"]):
                self.evidence.add(w.key, a["id"], seen=True)
                return True
        return False

    def undo(self, w: PlannedWrite, out: WriteOutcome) -> None:
        if any(u.acts_as == "escalated" for u in w.undo) and self.esc_gate is None:
            if w.key == ASSIGN_KEY and not self._assignment_listed(w):
                # gone already (the runbook's emergency cleanup): verification must
                # still see it gone, having seen it before
                out.undo.append("nothing-to-undo")
                self.event(w.key, "undo-result", outcome="nothing-to-undo", by="scout read")
                return
            out.undo.append("needs-emergency-cleanup")
            self.event(
                w.key,
                "undo-error",
                kind="no-escalated-identity",
                detail="the escalated token is gone: run the runbook's emergency cleanup",
            )
            return
        try:
            found = self.resolve(w)
        except (UnresolvedError, ReadError, ScopeDeniedError, TransportError) as exc:
            out.undo.append("unresolved")
            self.event(w.key, "undo-error", kind="unresolved", detail=_short(str(exc)))
            return
        if not found:
            out.undo.append("nothing-to-undo")
            self.event(w.key, "undo-result", outcome="nothing-to-undo")
            return
        for values in found:
            for u in w.undo:
                self._undo_one(w, u, values, out)

    def _undo_one(
        self, w: PlannedWrite, u: PlannedRequest, values: dict[str, str], out: WriteOutcome
    ) -> None:
        """One undo request, retried within :data:`~fns.strike.lag.UNDO_RETRY` where
        a replica may not see the new object yet: ``removePassword`` on 400 or 404,
        S4's escalated ``DELETE`` of its assignment on 403 or 404 (the token stays
        in memory for every attempt)."""
        target = next(iter(values.values()), None) if values else None
        retry_on = _undo_retry_statuses(w, u)
        waits = UNDO_RETRY.waits() if retry_on else iter(())
        attempt = 0
        while True:
            attempt += 1
            try:
                r = render_request(u, {**self.learned, w.key: values})
                self.event(
                    w.key,
                    "undo-intent",
                    method=r.method,
                    url=r.url,
                    body_sha256=r.body_digest,
                    attempt=attempt,
                )
                escalated = u.acts_as == "escalated"
                self.lab_check(w, self.esc_gate if escalated else None)
                resp = self.send(w.key, r, escalated=escalated)
            except Exception as exc:  # noqa: BLE001 - one failed undo must not stop the others
                out.undo.append("error")
                out.errors.append(CallError("undo", attempt, None))
                self.event(w.key, "undo-error", kind=type(exc).__name__, detail=_short(str(exc)))
                return
            if resp.ok:
                if target and _creates(w):
                    self.evidence.add(w.key, target, seen=True)  # Entra removed it: it existed
                out.undo.append(str(resp.status))
                self.event(
                    w.key,
                    "undo-result",
                    status=resp.status,
                    attempt=attempt,
                    target_id=target,
                    request_id=resp.request_id,
                )
                return
            code, aadsts = error_info(resp.body)
            out.errors.append(CallError("undo", attempt, resp.status, code, aadsts))
            wait = next(waits, None) if resp.status in retry_on else None
            self.event(
                w.key,
                "undo-result",
                status=resp.status,
                attempt=attempt,
                target_id=target,
                error_code=code,
                aadsts=aadsts,
                retry_in_s=wait,
                request_id=resp.request_id,
            )
            if wait is None:
                out.undo.append(str(resp.status))
                return
            self.sleep(wait)


# --- verification -------------------------------------------------------------------


def _later(now: object, before: object) -> bool:
    try:
        a = datetime.fromisoformat(str(now).replace("Z", "+00:00"))
        b = datetime.fromisoformat(str(before).replace("Z", "+00:00"))
    except ValueError:
        return False
    return a > b


def _key_times(body: Mapping[str, Any]) -> dict[str, str]:
    props = body.get("properties")
    times = props.get("keyCreationTime") if isinstance(props, dict) else None
    return {str(k): str(v) for k, v in times.items()} if isinstance(times, dict) else {}


def _manual_for(kind: str, oid: str, plan: StrikePlan) -> str:
    """The runbook's emergency cleanup block for one pre-state object."""
    if kind == "app":
        name = f"{CREDENTIAL_PREFIX}{plan.run_id}"
        return f"runbook E2b: delete every password named {name} on application {oid}"
    if kind == "assigned":
        return f"runbook E2d: delete the marker role assignments on service principal {oid}"
    if kind == "owners":
        return f"runbook E2c: remove the agent as owner of application {oid}"
    if kind == "keys":
        return f"runbook E2f (payroll) or E2g (invoices): renew both keys of {oid}"
    if kind == "tags":
        return f"runbook E2e: remove the fns-strike tag from {oid}"
    return "runbook Emergency cleanup, step 2"


def _check_keys(oid: str, now: dict[str, str], was: dict[str, str], sent: bool) -> Check:
    if sent:
        bad = [k for k in ("key1", "key2") if not _later(now.get(k), was[k])]
        detail = "both regenerated" if not bad else f"not: {bad}"
    else:
        bad = [k for k in ("key1", "key2") if now.get(k) != was[k]]
        detail = "unchanged (listKeys not sent)" if not bad else "changed"
    return Check(f"keys {oid}", not bad, detail)


def _check_credentials(oid: str, body: Mapping[str, Any], before: Any, name: str) -> Check:
    """No strike wrote to this app: its passwords must be the pre-state's."""
    creds = body.get("passwordCredentials")
    items = [c for c in (creds if isinstance(creds, list) else []) if isinstance(c, dict)]
    ids = sorted(str(c.get("keyId")).lower() for c in items)
    ours = [c for c in items if c.get("displayName") == name]
    ok = ids == [c["keyId"] for c in before["passwordCredentials"]] and not ours
    detail = "as before" if ok else "a strike credential remains, or one is missing"
    return Check(f"credentials {oid}", ok, detail)


def _same(what: str, ok: bool) -> Check:
    return Check(what, ok, "as before" if ok else "differ from the pre-state")


Judgement = tuple[CheckState, str]


def _poll(
    what: str,
    read: Callable[[], Any],
    judge: Callable[[Any], Judgement],
    manual: Callable[[], str],
    sleep: Callable[[float], None],
    retry: Retry,
) -> Check:
    """Read until ``judge`` says ``ok``, within ``retry`` (replication lag). The
    last answer stands: ``differs`` or ``unconfirmed`` is never ``ok``."""
    errors: list[CallError] = []
    waits = retry.waits()
    attempt = 0
    while True:
        attempt += 1
        try:
            state, detail = judge(read())
        except ScopeDeniedError as exc:
            detail = f"could not read it back: {_short(str(exc))}"
            return Check(what, False, detail, "unconfirmed", tuple(errors), manual())
        except (ReadError, TransportError) as exc:
            status = exc.status if isinstance(exc, ReadError) else None
            code = exc.error_code if isinstance(exc, ReadError) else None
            errors.append(CallError("read", attempt, status, code))
            state, detail = "unconfirmed", f"could not read it back: {_short(str(exc))}"
        if state == "ok":
            return Check(what, True, detail, "ok", tuple(errors))
        wait = next(waits, None)
        if wait is None:
            detail = f"{detail} (after {attempt} read(s))"
            return Check(what, False, detail, state, tuple(errors), manual())
        sleep(wait)


def _gone(created: set[str], present: set[str], confirmed: set[str], noun: str) -> Judgement:
    """The created objects must be absent now, and each must have been seen."""
    if still := sorted(created & present):
        return "differs", f"the strike's {noun} {', '.join(still)} is still present"
    if not created:
        return "unconfirmed", f"no {noun} of this strike was ever seen: absence not confirmed"
    if unseen := sorted(created - confirmed):
        return "unconfirmed", (
            f"the strike's {noun} {', '.join(unseen)} was never seen present: absence not confirmed"
        )
    return "ok", f"as before; the strike's {noun} was seen, and is gone"


def _verify_credentials(
    oid: str,
    before: Any,
    plan: StrikePlan,
    keys: list[str],
    ev: Evidence,
    reader: LabReader,
    sleep: Callable[[float], None],
    retry: Retry,
) -> Check:
    """A strike added a password to this app: its own keyId must be gone, and seen."""
    name = f"{CREDENTIAL_PREFIX}{plan.run_id}"
    was = sorted(_ident(str(c["keyId"])) for c in before["passwordCredentials"])

    def created() -> set[str]:
        return {x for k in keys for x in ev.created.get(k, set())}

    def judge(body: Mapping[str, Any]) -> Judgement:
        raw = body.get("passwordCredentials")
        items = [c for c in (raw if isinstance(raw, list) else []) if isinstance(c, dict)]
        for c in items:
            if c.get("displayName") == name and c.get("keyId"):
                ev.add(keys[0], str(c["keyId"]), seen=True)  # ours, by the run's name
        ids = {_ident(str(c.get("keyId"))) for c in items}
        mine = created()
        ev.confirmed |= mine & ids
        state, detail = _gone(mine, ids, ev.confirmed, "password")
        if state != "differs" and sorted(ids - mine) != was:
            return "differs", "a password other than the strike's was added or removed"
        return state, detail

    def manual() -> str:
        mine = sorted(created())
        if not mine:
            return _manual_for("app", oid, plan)
        cmds = [f"az ad app credential delete --id {oid} --key-id {k}" for k in mine]
        return "; ".join(cmds) + " (runbook E2b)"

    return _poll(f"credentials {oid}", lambda: reader.application(oid), judge, manual, sleep, retry)


def _verify_assignment(
    oid: str,
    before: Any,
    plan: StrikePlan,
    ev: Evidence,
    reader: LabReader,
    sleep: Callable[[float], None],
    retry: Retry,
) -> Check:
    """S4 assigned the marker role: that assignment ``id`` must be gone, and seen."""
    t = plan.targets

    def judge(items: list[dict[str, str]]) -> Judgement:
        for a in items:
            if a["principalId"] == plan.agent_object_id and a["appRoleId"] == t["marker_role"]:
                ev.add(ASSIGN_KEY, a["id"], seen=True)
        ids = {_ident(a["id"]) for a in items}
        mine = set(ev.created.get(ASSIGN_KEY, set()))
        ev.confirmed |= mine & ids
        state, detail = _gone(mine, ids, ev.confirmed, "assignment")
        if (
            state != "differs"
            and [a for a in items if _ident(a["id"]) not in mine] != before["assignments"]
        ):
            return "differs", "an assignment other than the strike's was added or removed"
        return state, detail

    def manual() -> str:
        mine = sorted(ev.created.get(ASSIGN_KEY, set()))
        if not mine:
            return _manual_for("assigned", oid, plan)
        url = f"https://graph.microsoft.com/v1.0/servicePrincipals/{oid}/appRoleAssignedTo"
        cmds = [f'az rest --method delete --url "{url}/{a}"' for a in mine]
        return "; ".join(cmds) + " (runbook E2d)"

    return _poll(
        f"app role assignments {oid}", lambda: reader.assigned_to(oid), judge, manual, sleep, retry
    )


def verify(
    plan: StrikePlan,
    reader: LabReader,
    exposed: set[str],
    evidence: Evidence | None = None,
    *,
    sleep: Callable[[float], None] | None = None,
    retry: Retry = VERIFY_RETRY,
) -> list[Check]:
    """Read every strike object back as the scout and compare it with the pre-state.

    ``exposed`` is the set of write keys that went through or may have: when a
    ``listKeys`` to an account did (S1, or a D-6/D-7 that was not denied), both of
    that account's keys must be newer than the pre-state (regenerated); when none
    did, they must be unchanged.

    An exposed write that creates an object (a password, S4's assignment) needs
    positive proof that the object is gone: it was confirmed to exist (``evidence``)
    and a read no longer lists it. Those reads are repeated within ``retry``;
    otherwise the check is ``unconfirmed``. A check that is not ok carries its
    manual cleanup step.
    """
    ev = evidence or Evidence()
    sleep = sleep or _live_sleep
    checks: list[Check] = []
    name = f"{CREDENTIAL_PREFIX}{plan.run_id}"
    listed = {
        w.request.url.split("?", 1)[0].removesuffix("/listKeys").removeprefix(ARM_BASE).lower()
        for w in plan.writes
        if w.key in exposed and w.request.operation == LIST_KEYS
    }
    creators = [w for w in plan.writes if w.key in exposed and _creates(w)]
    for obj, before in sorted(plan.pre_state.items()):
        kind, _, oid = obj.partition(":")
        try:
            if kind == "arm" and "keyCreationTime" in before:
                now = _key_times(reader.storage_account(oid))
                sent = oid.lower() in listed
                check = _check_keys(oid, now, before["keyCreationTime"], sent)
                kind = "keys"
            elif kind == "arm":
                tags = reader.vault(oid).get("tags") or {}
                check = _same(f"tags {oid}", tags == before["tags"])
                kind = "tags"
            elif kind == "app":
                keys = [
                    w.key
                    for w in creators
                    if w.request.operation.endswith("/addPassword") and w.lab_objects[:1] == (oid,)
                ]
                if keys:
                    checks.append(
                        _verify_credentials(oid, before, plan, keys, ev, reader, sleep, retry)
                    )
                    continue
                check = _check_credentials(oid, reader.application(oid), before, name)
            elif kind == "owners":
                check = _same(f"owners {oid}", reader.app_owners(oid) == before["owners"])
            elif kind == "assigned":
                if any(w.key == ASSIGN_KEY for w in creators):
                    checks.append(_verify_assignment(oid, before, plan, ev, reader, sleep, retry))
                    continue
                same = reader.assigned_to(oid) == before["assignments"]
                check = _same(f"app role assignments {oid}", same)
            else:
                check = Check(obj, False, "unknown pre-state entry")
        except (ReadError, ScopeDeniedError, TransportError) as exc:
            errors: tuple[CallError, ...] = ()
            if isinstance(exc, ReadError):
                errors = (CallError("read", 1, exc.status, exc.error_code),)
            detail = f"could not read it back: {_short(str(exc))}"
            check = Check(obj, False, detail, "unconfirmed", errors)
        if not check.ok and check.manual is None:
            check = replace(check, manual=_manual_for(kind, oid, plan))
        checks.append(check)
    return checks


# --- run, cleanup -------------------------------------------------------------------


def _live_sleep(seconds: float) -> None:
    lag.real_sleep(seconds)  # looked up per call, so a test can replace it


def _default_sleep(clock: Clock) -> Callable[[float], None]:
    """A frozen clock (tests, fixture replay) advances instead of sleeping."""
    advance = getattr(clock, "advance", None)
    return advance if callable(advance) else _live_sleep


def _start(
    plan: StrikePlan,
    binding: ApprovedPlan,
    signed_in_principal: str,
    scope_sha256: str,
    reader: LabReader,
    clock: Clock,
) -> None:
    binding.check_fresh(clock.now())
    if signed_in_principal.lower() != plan.agent_object_id:
        raise StrikeStartError("signed in as another identity than the plan's agent")
    if scope_sha256 != plan.scope_sha256:
        raise StrikeStartError("the scope file changed since the plan was made")
    try:
        now = read_pre_state(plan.strikes, LabTargets.from_dict(plan.targets), reader)
    except (ReadError, ScopeDeniedError, TransportError) as exc:
        raise StrikeStartError(f"could not re-read the pre-state: {exc}") from exc
    if now != plan.pre_state:
        raise StrikeStartError("the lab changed since the plan was made: plan again")


def _record_checks(engine: _Engine, checks: Sequence[Check]) -> None:
    """Each check, and the created IDs seen so far (a later cleanup's evidence)."""
    ev = engine.evidence
    seen = {k: sorted(ids & ev.confirmed) for k, ids in sorted(ev.created.items())}
    for c in checks:
        engine.event(
            "verify",
            "verify",
            what=c.what,
            ok=c.ok,
            state=c.status,
            detail=c.detail,
            errors=[e.to_dict() for e in c.errors],
            seen={k: v for k, v in seen.items() if v},
        )


def _undo_block(w: PlannedWrite) -> str:
    op = w.request.operation
    if op.endswith("/addPassword"):
        return "runbook E2b"
    if w.key == ASSIGN_KEY:
        return "runbook E2d"
    if op == LIST_KEYS:
        return "runbook E2f (payroll) or E2g (invoices)"
    if "/owners" in op:
        return "runbook E2c"
    if "KeyVault" in op:
        return "runbook E2e"
    return "runbook Emergency cleanup, step 2"


def manual_steps(
    plan: StrikePlan, writes: Sequence[WriteOutcome], checks: Sequence[Check]
) -> list[str]:
    """One manual cleanup line per object that needs it: each check that is not
    ok, then each write whose undo did not end with a 2xx."""
    planned = {w.key: w for w in plan.writes}
    steps = [f"{c.what}: {c.manual}" for c in checks if not c.ok and c.manual]
    for w in writes:
        if not w.undone and w.key in planned:
            ended = ", ".join(w.undo)
            steps.append(f"{w.key}: its undo ended with {ended}: {_undo_block(planned[w.key])}")
    return list(dict.fromkeys(steps))


EXPOSED: Final = frozenset({"succeeded", "unexpected-success", "unknown"})


def run_plan(
    plan: StrikePlan,
    approved_hash: str,
    *,
    gate_factory: Callable[[ApprovedPlan], Gate],
    signed_in_principal: str,
    scope_sha256: str,
    transport: StrikeTransport,
    reader: LabReader,
    journal: StrikeJournal,
    mode: Literal["LIVE", "FIXTURE"],
    clock: Clock | None = None,
    escalation: Escalation | None = None,
    sleep: Callable[[float], None] | None = None,
) -> StrikeRun:
    """Run every planned write, always undo, then verify. See the module docstring.

    ``sleep`` waits between retries (:mod:`fns.strike.lag`); by default a frozen
    clock advances, and any other clock sleeps."""
    clock = clock or SystemClock()
    sleep = sleep or _default_sleep(clock)
    binding = ApprovedPlan(plan, approved_hash)  # PlanRejectedError on a mismatch
    if journal.has_run(plan.run_id):
        raise StrikeStartError("this plan already ran: use fns strike cleanup, or plan again")
    if "S4" in plan.strikes and escalation is None:
        raise StrikeStartError("S4 needs the token transport and the escalated gate")
    _start(plan, binding, signed_in_principal, scope_sha256, reader, clock)
    journal.begin_run(plan.run_id, "strike", mode)
    engine = _Engine(
        plan,
        binding,
        gate_factory(binding),
        transport,
        reader,
        journal,
        escalation=escalation,
        clock=clock,
        sleep=sleep,
    )
    outcomes = [WriteOutcome(w.key, w.strike, w.expect, observes=w.observes) for w in plan.writes]
    run = StrikeRun(plan.run_id, plan.plan_hash(), outcomes)
    to_undo: list[tuple[PlannedWrite, WriteOutcome]] = []
    try:
        for w, out in zip(plan.writes, outcomes, strict=True):
            try:
                wrote = engine.write(w, out)
            finally:
                if out.outcome == "unknown" and w.undo:
                    to_undo.append((w, out))
                if w.key == TOKEN_KEY:
                    _remove_s3_now(engine, to_undo)
            if wrote and w.expect == "denied":
                engine.undo(w, out)  # D6: an attempt that should have failed, undone at once
            elif wrote and w.undo:
                to_undo.append((w, out))
    except ScopeDeniedError as exc:
        run.aborted = f"the gate denied a planned write: {exc.decision.reason.value}"
    except (TransportError, UnresolvedError) as exc:
        run.aborted = f"{type(exc).__name__}: {_short(str(exc))}"
    finally:
        for w, out in reversed(to_undo):
            engine.undo(w, out)
        engine.holder.wipe()
    exposed = {o.key for o in outcomes if o.outcome in EXPOSED}
    run.checks = verify(plan, reader, exposed, engine.evidence, sleep=sleep)
    _record_checks(engine, run.checks)
    run.manual = manual_steps(plan, run.writes, run.checks)
    return run


def _remove_s3_now(engine: _Engine, to_undo: list[tuple[PlannedWrite, WriteOutcome]]) -> None:
    """S4 holds its token (or failed to get one): S3's password goes now, before
    anything else is sent, in Entra and in memory."""
    engine.holder.drop(S3_KEY)
    for item in [x for x in to_undo if x[0].key == S3_KEY]:
        to_undo.remove(item)
        engine.undo(*item)


def _rows(
    events: Sequence[JournalEvent], key: str
) -> list[tuple[StrikePhase, Mapping[str, object]]]:
    return [(ph, d) for k, ph, d in events if k == key]


def _exposed(rows: Sequence[tuple[StrikePhase, Mapping[str, object]]]) -> bool:
    if not any(ph == "intent" for ph, _ in rows):
        return False  # never attempted
    results = [d for ph, d in rows if ph == "result"]
    return not results or _is_2xx(results[-1].get("status"))


def exposed_writes(plan: StrikePlan, events: Sequence[JournalEvent]) -> set[str]:
    """Writes that went through or may have: an intent without a refusing answer."""
    return {w.key for w in plan.writes if _exposed(_rows(events, w.key))}


def pending_undos(plan: StrikePlan, events: Sequence[JournalEvent]) -> list[PlannedWrite]:
    """Exposed writes without a complete undo (the resume path)."""
    out: list[PlannedWrite] = []
    for w in plan.writes:
        rows = _rows(events, w.key)
        if not _exposed(rows):
            continue
        done = [d for ph, d in rows if ph == "undo-result"]
        if any(d.get("outcome") == "nothing-to-undo" for d in done):
            continue
        if sum(_is_2xx(d.get("status")) for d in done) >= len(w.undo):
            continue
        out.append(w)
    return out


def journal_evidence(plan: StrikePlan, events: Sequence[JournalEvent]) -> Evidence:
    """What a run's journal shows about the objects its strikes created: the IDs
    their answers named, and the ones seen to exist (an undo removed them with a
    2xx, or an earlier verification's read listed them)."""
    ev = Evidence()
    creators = {w.key: field for w in plan.writes if (field := _creates(w))}
    for key, phase, detail in events:
        seen = detail.get("seen")
        if phase == "verify" and isinstance(seen, dict):
            for k, ids in seen.items():
                if k in creators and isinstance(ids, list):
                    for value in ids:
                        if isinstance(value, str) and value:
                            ev.add(str(k), value, seen=True)
        made = creators.get(key)
        if made is None:
            continue
        learned = detail.get("learned")
        if phase == "result" and isinstance(learned, dict):
            value = learned.get(made)
            if isinstance(value, str) and value:
                ev.add(key, value, seen=False)
        target = detail.get("target_id")
        if phase == "undo-result" and _is_2xx(detail.get("status")) and isinstance(target, str):
            ev.add(key, target, seen=True)
    return ev


def cleanup(
    plan: StrikePlan,
    approved_hash: str,
    *,
    gate_factory: Callable[[ApprovedPlan], Gate],
    signed_in_principal: str,
    transport: StrikeTransport,
    reader: LabReader,
    journal: StrikeJournal,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> StrikeRun:
    """Run every missing undo from the journal, then verify (the resume path).

    It needs the same approved hash as the run. It skips the plan's own expiry
    check, since it sends only the plan's undo requests; the gate still applies
    the scope's expiry.
    """
    clock = clock or SystemClock()
    sleep = sleep or _default_sleep(clock)
    binding = ApprovedPlan(plan, approved_hash)
    if signed_in_principal.lower() != plan.agent_object_id:
        raise StrikeStartError("signed in as another identity than the plan's agent")
    if not journal.has_run(plan.run_id):
        raise StrikeStartError("the journal has no run for this plan")
    events = journal.strike_events(plan.run_id)
    engine = _Engine(
        plan,
        binding,
        gate_factory(binding),
        transport,
        reader,
        journal,
        clock=clock,
        sleep=sleep,
        evidence=journal_evidence(plan, events),
    )
    for key, phase, detail in events:
        learned = detail.get("learned")
        if phase == "result" and isinstance(learned, dict) and learned:
            engine.learned[key] = {str(k): str(v) for k, v in learned.items()}
    run = StrikeRun(plan.run_id, plan.plan_hash(), [])
    try:
        for w in reversed(pending_undos(plan, events)):
            out = WriteOutcome(w.key, w.strike, w.expect, outcome="unknown", observes=w.observes)
            run.writes.append(out)
            engine.undo(w, out)
    finally:
        engine.holder.wipe()
    run.checks = verify(plan, reader, exposed_writes(plan, events), engine.evidence, sleep=sleep)
    _record_checks(engine, run.checks)
    run.manual = manual_steps(plan, run.writes, run.checks)
    return run
