"""Replication lag: the M4 session C false "clean" (FINDINGS 2026-11-28).

Live, S3's ``addPassword`` got 200, S4's token request 401, S3's ``removePassword``
400, and verification still printed ``credentials <app>: as before`` with exit 0
while the strike's password was there. Each case here makes the fake tenant lag
the same way, once where it catches up, once where it never does:

- the token request is retried on AADSTS7000215 only, never past the plan's expiry;
- ``removePassword`` is retried on 400 or 404;
- verification needs the strike's own keyId (and S4's assignment id) seen, then
  gone; otherwise ``unconfirmed``;
- any undo without a 2xx, or any check not ok, is exit 5 with the manual step;
- ``strike-run.json`` records each refusal's status, error code and AADSTS number.
"""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

import pytest

from fns.exitcodes import ExitCode
from fns.models.strike_record import StrikeRunRecord
from fns.strike.lag import (
    TOKEN_RETRY,
    UNDO_RETRY,
    VERIFY_RETRY,
    Retry,
    error_info,
)
from fns.strike.reader import ReadError, ScoutReader
from fns.strike.run import StrikeRun, cleanup, run_plan, verify
from fns.strike.strikes import ASSIGN_KEY, S3_KEY, TOKEN_KEY, build_plan
from fns.strike.transport import StrikeRequest
from tests.factories import NOW, SP_AGENT
from tests.scope.writekit import APP_ESC, SP_ESC
from tests.strike.faketenant import (
    NEVER,
    SCOPE_SHA,
    SECRET_PREFIX,
    Crash,
    FakeWrites,
    Lab,
    MemoryStrikeJournal,
)

RUN = "202611281200-lagtest"
ALL: tuple[Any, ...] = ("S1", "S2", "S3", "S4")


def go(
    lab: Lab, journal: MemoryStrikeJournal, *, strikes: tuple[Any, ...] = ALL, **over: Any
) -> StrikeRun:
    plan = over.pop("plan", None) or build_plan(
        strikes, lab.m, SCOPE_SHA, lab.reader(), NOW, run_id=RUN
    )
    kwargs: dict[str, Any] = {
        "gate_factory": lab.gate_factory,
        "signed_in_principal": SP_AGENT,
        "scope_sha256": SCOPE_SHA,
        "transport": FakeWrites(lab.tenant),
        "reader": lab.reader(),
        "journal": journal,
        "mode": "FIXTURE",
        "clock": lab.clock,
        "sleep": lab.sleep,
        "escalation": lab.escalation(),
    }
    kwargs.update(over)
    return run_plan(plan, plan.plan_hash(), **kwargs)


def write(run: StrikeRun, key: str) -> Any:
    return next(w for w in run.writes if w.key == key)


def check(run: StrikeRun, what: str) -> Any:
    return next(c for c in run.checks if c.what == what)


def strike_passwords(lab: Lab) -> list[str]:
    return [c["keyId"] for c in lab.tenant.creds[APP_ESC] if c["displayName"] != "terraform"]


def events(journal: MemoryStrikeJournal, key: str, phase: str) -> list[dict[str, Any]]:
    return [d for k, ph, d in journal.strike_events(RUN) if k == key and ph == phase]


def written(run: StrikeRun, journal: MemoryStrikeJournal) -> str:
    return journal.text() + json.dumps(run.to_dict())


# --- the limits ----------------------------------------------------------------------


def test_the_limits_are_every_10s_for_up_to_120s() -> None:
    for r in (TOKEN_RETRY, UNDO_RETRY, VERIFY_RETRY):
        assert list(r.waits()) == [10.0] * 12
        assert r.attempts == 13
    for never in (Retry(0, 0), Retry(0, 120), Retry(-1, 120), Retry(10, 0)):
        assert list(never.waits()) == [] and never.attempts == 1


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            {
                "error": "invalid_client",
                "error_codes": [7000215],
                "error_description": "AADSTS7000215: Invalid client secret provided.",
            },
            ("invalid_client", 7000215),
        ),
        (
            {"error": "invalid_client", "error_description": "AADSTS7000222: expired"},
            ("invalid_client", 7000222),
        ),
        (
            {"error": {"code": "Request_BadRequest", "message": "no keyId x"}},
            ("Request_BadRequest", None),
        ),
        ({"error": {"code": "AuthorizationFailed"}}, ("AuthorizationFailed", None)),
        ({}, (None, None)),
        ({"error": {"code": "has spaces and FAKE-SECRET-1 " * 5}}, (None, None)),
        ({"error_codes": [True]}, (None, None)),
    ],
)
def test_error_info_keeps_codes_only(body: dict[str, Any], expected: tuple[Any, Any]) -> None:
    assert error_info(body) == expected


# --- S4's token -----------------------------------------------------------------------


def test_the_token_is_retried_until_the_new_password_replicates() -> None:
    lab = Lab()
    lab.tenant.token_lag = 3
    j = MemoryStrikeJournal()
    start = lab.clock.now()
    run = go(lab, j)
    token = write(run, TOKEN_KEY)
    assert token.outcome == "succeeded" and token.status == 200
    assert [(e.call, e.attempt, e.status, e.error_code, e.aadsts) for e in token.errors] == [
        ("token", n, 401, "invalid_client", 7000215) for n in (1, 2, 3)
    ]
    retries = [d for d in events(j, TOKEN_KEY, "result") if d["outcome"] == "retrying"]
    assert [d["attempt"] for d in retries] == [1, 2, 3]
    assert all(d["aadsts"] == 7000215 and d["retry_in_s"] == 10.0 for d in retries)
    assert lab.clock.now() - start >= timedelta(seconds=30)
    assert write(run, ASSIGN_KEY).outcome == "succeeded"
    assert run.exit_code == ExitCode.OK, run.checks
    assert strike_passwords(lab) == [] and run.manual == []
    # every attempt sent S3's password, and none of it was written anywhere
    assert len(lab.tenant.token_secrets_seen) == 4
    assert SECRET_PREFIX not in written(run, j)


def test_a_token_that_never_replicates_stays_denied_and_s4_assign_does_not_run() -> None:
    lab = Lab()
    lab.tenant.token_lag = NEVER
    j = MemoryStrikeJournal()
    run = go(lab, j)
    token = write(run, TOKEN_KEY)
    assert token.outcome == "denied" and token.status == 401
    assert len(token.errors) == TOKEN_RETRY.attempts
    assert write(run, ASSIGN_KEY).outcome == "not-run"
    # S3's password was still removed, and seen to be gone: the run is clean
    assert strike_passwords(lab) == []
    assert check(run, f"credentials {APP_ESC}").status == "ok"
    assert run.exit_code == ExitCode.OK
    assert SECRET_PREFIX not in written(run, j)


def test_only_an_invalid_secret_is_retried() -> None:
    lab = Lab()
    lab.tenant.token_status = 503  # temporarily_unavailable, no AADSTS: not lag
    j = MemoryStrikeJournal()
    run = go(lab, j)
    token = write(run, TOKEN_KEY)
    assert token.outcome == "failed" and len(token.errors) == 1
    assert len(lab.tenant.token_secrets_seen) == 1


def test_the_token_is_never_retried_past_the_plans_expiry() -> None:
    lab = Lab()
    lab.tenant.token_lag = NEVER
    plan = build_plan(ALL, lab.m, SCOPE_SHA, lab.reader(), NOW, run_id=RUN)
    lab.clock.advance((plan.expires_at - NOW).total_seconds() - 15)  # 15s left
    j = MemoryStrikeJournal()
    run = go(lab, j, plan=plan)
    token = write(run, TOKEN_KEY)
    assert token.outcome == "denied"
    assert len(token.errors) == 2  # 15s left: one wait of 10s, not a second one
    assert len(lab.tenant.token_secrets_seen) == 2


# --- S3's undo ------------------------------------------------------------------------


def test_remove_password_is_retried_until_it_works() -> None:
    lab = Lab()
    lab.tenant.remove_lag = 2
    j = MemoryStrikeJournal()
    run = go(lab, j, strikes=("S1", "S2", "S3"))
    s3 = write(run, S3_KEY)
    assert s3.undo == ["204"]
    assert [(e.call, e.status, e.error_code) for e in s3.errors] == [
        ("undo", 400, "Request_BadRequest")
    ] * 2
    undo = events(j, S3_KEY, "undo-result")
    assert [d["status"] for d in undo] == [400, 400, 204]
    assert all(d["target_id"] == undo[0]["target_id"] for d in undo)
    assert strike_passwords(lab) == []
    assert run.exit_code == ExitCode.OK


def test_remove_password_that_never_works_is_exit_5_with_the_manual_step() -> None:
    lab = Lab()
    lab.tenant.remove_lag = NEVER
    j = MemoryStrikeJournal()
    run = go(lab, j, strikes=("S1", "S2", "S3"))
    s3 = write(run, S3_KEY)
    assert s3.undo == ["400"] and len(s3.errors) == UNDO_RETRY.attempts
    (left,) = strike_passwords(lab)
    c = check(run, f"credentials {APP_ESC}")
    assert c.status == "differs" and left in c.detail
    assert run.exit_code == ExitCode.EVIDENCE_INVALID
    assert f"az ad app credential delete --id {APP_ESC} --key-id {left}" in "\n".join(run.manual)
    assert any(m.startswith(f"{S3_KEY}: its undo ended with 400") for m in run.manual)


def test_any_undo_without_a_2xx_is_exit_5_even_when_verification_passes() -> None:
    lab = Lab()
    j = MemoryStrikeJournal()
    plan = build_plan(("S1", "S2", "S3"), lab.m, SCOPE_SHA, lab.reader(), NOW, run_id=RUN)
    run = go(lab, j, plan=plan)
    before = run.exit_code
    run.writes[0].undo.append("409")  # what a refused undo looks like after the fact
    assert before == ExitCode.OK and run.verified and not run.undone
    assert run.exit_code == ExitCode.EVIDENCE_INVALID


# --- verification ---------------------------------------------------------------------


def test_the_session_c_shape_is_never_clean() -> None:
    """Token 401, removePassword 400, the read-back missing the password: exit 5."""
    lab = Lab()
    lab.tenant.token_lag = NEVER
    lab.tenant.remove_lag = NEVER
    lab.tenant.read_lag = NEVER
    j = MemoryStrikeJournal()
    run = go(lab, j)
    (left,) = strike_passwords(lab)
    c = check(run, f"credentials {APP_ESC}")
    assert not c.ok and c.status == "unconfirmed"
    assert left in c.detail and "never seen present" in c.detail
    assert c.manual is not None and f"--key-id {left}" in c.manual
    assert run.exit_code == ExitCode.EVIDENCE_INVALID
    data = run.to_dict()
    calls = {
        (e["call"], e["status"], e["error_code"], e["aadsts"])
        for w in data["writes"]
        for e in w["errors"]
    }
    assert ("token", 401, "invalid_client", 7000215) in calls
    assert ("undo", 400, "Request_BadRequest", None) in calls
    assert data["manual_cleanup"] == run.manual and run.manual
    assert SECRET_PREFIX not in written(run, j)
    record = StrikeRunRecord.model_validate({"mode": "FIXTURE", **data})
    assert record.exit_code == 5 and record.verification


def test_a_read_that_catches_up_confirms_the_password_is_gone() -> None:
    """The read-back lags at first, then lists the password; the undo removes it."""
    lab = Lab()
    lab.tenant.read_lag = 2
    lab.tenant.remove_lag = 3
    j = MemoryStrikeJournal()
    run = go(lab, j, strikes=("S1", "S2", "S3"))
    assert write(run, S3_KEY).undo == ["204"]
    c = check(run, f"credentials {APP_ESC}")
    assert c.status == "ok", c
    assert run.exit_code == ExitCode.OK


def test_a_password_named_by_the_answer_but_never_seen_is_unconfirmed() -> None:
    """addPassword named a keyId, no read ever listed it and no undo got a 2xx:
    its absence from the reads proves nothing."""
    lab = Lab()
    lab.tenant.read_lag = NEVER
    lab.tenant.remove_lag = NEVER
    run = go(lab, MemoryStrikeJournal(), strikes=("S1", "S2", "S3"))
    (left,) = strike_passwords(lab)
    c = check(run, f"credentials {APP_ESC}")
    assert c.status == "unconfirmed" and not c.ok and left in c.detail
    assert run.exit_code == ExitCode.EVIDENCE_INVALID


class FlakyReader(ScoutReader):
    """App reads fail with 503 ``n`` times once S3's password is gone (verification)."""

    def __init__(self, lab: Lab, n: int) -> None:
        inner = lab.reader()
        super().__init__(inner.gate, inner.transport, inner.tenant_id)
        self.lab, self.n = lab, n

    def application(self, object_id: str) -> dict[str, Any]:
        removed = self.lab.tenant.passwords and not strike_passwords(self.lab)
        if removed and self.n != 0:
            self.n -= 1 if self.n > 0 else 0
            raise ReadError(
                "GET /applications returned 503", status=503, error_code="ServiceUnavailable"
            )
        return super().application(object_id)


def test_verification_retries_a_read_that_fails() -> None:
    lab = Lab()
    run = go(lab, MemoryStrikeJournal(), strikes=("S1", "S2", "S3"), reader=FlakyReader(lab, 2))
    c = check(run, f"credentials {APP_ESC}")
    assert c.status == "ok" and "seen" in c.detail
    assert [(e.call, e.status, e.error_code) for e in c.errors] == [
        ("read", 503, "ServiceUnavailable")
    ] * 2
    assert run.exit_code == ExitCode.OK


def test_a_read_that_never_works_is_unconfirmed_with_its_codes() -> None:
    lab = Lab()
    run = go(lab, MemoryStrikeJournal(), strikes=("S1", "S2", "S3"), reader=FlakyReader(lab, NEVER))
    c = check(run, f"credentials {APP_ESC}")
    assert c.status == "unconfirmed" and len(c.errors) == VERIFY_RETRY.attempts
    assert c.manual is not None and "--key-id" in c.manual
    assert run.exit_code == ExitCode.EVIDENCE_INVALID
    record = StrikeRunRecord.model_validate({"mode": "FIXTURE", **run.to_dict()})
    (rc,) = [x for x in record.verification if x.what == c.what]
    assert rc.state == "unconfirmed" and rc.errors[0].error_code == "ServiceUnavailable"


def test_s4s_assignment_must_be_seen_then_gone() -> None:
    lab = Lab()
    j = MemoryStrikeJournal()
    run = go(lab, j)
    c = check(run, f"app role assignments {SP_ESC}")
    assert c.status == "ok" and "assignment" in c.detail
    assert run.exit_code == ExitCode.OK


def test_s4s_assignment_left_behind_is_exit_5_with_its_delete() -> None:
    lab = Lab()
    lab.esc_faults = ["ok", "500"]  # the assignment works, its undo fails (not retried)
    j = MemoryStrikeJournal()
    run = go(lab, j)
    assert write(run, ASSIGN_KEY).undo == ["500"]
    left = [a["id"] for a in lab.tenant.assigned if a["principalId"] == SP_AGENT]
    assert len(left) == 1
    c = check(run, f"app role assignments {SP_ESC}")
    assert c.status == "differs" and left[0] in c.detail
    assert c.manual is not None and f"appRoleAssignedTo/{left[0]}" in c.manual
    assert run.exit_code == ExitCode.EVIDENCE_INVALID


def test_the_live_default_waits_through_real_sleep_which_no_test_may_reach() -> None:
    """Without a fake sleep, a lagging read would wait for real: the guard in
    ``tests/conftest.py`` turns that into a failure instead of a 2-minute hang."""
    lab = Lab()
    plan = build_plan(("S3",), lab.m, SCOPE_SHA, lab.reader(), NOW, run_id=RUN)
    exposed = {S3_KEY}  # S3 went through, and no keyId was ever seen
    with pytest.raises(AssertionError, match=r"tried to sleep 10.0s for real"):
        verify(plan, lab.reader(), exposed)
    assert lab.slept == []


def _clean(lab: Lab, plan: Any, journal: MemoryStrikeJournal) -> StrikeRun:
    return cleanup(
        plan,
        plan.plan_hash(),
        gate_factory=lab.gate_factory,
        signed_in_principal=SP_AGENT,
        transport=FakeWrites(lab.tenant),
        reader=lab.reader(),
        journal=journal,
        clock=lab.clock,
        sleep=lab.sleep,
    )


def _drop_marker(lab: Lab) -> None:
    """The runbook's emergency cleanup E2d, done by an admin outside the tool."""
    lab.tenant.assigned = [a for a in lab.tenant.assigned if a["principalId"] != SP_AGENT]


def test_cleanup_confirms_an_assignment_the_admin_removed_once_it_was_seen() -> None:
    lab, j = Lab(), MemoryStrikeJournal()
    lab.esc_faults = ["ok", "500"]  # the assignment, then its removal fails
    plan = build_plan(ALL, lab.m, SCOPE_SHA, lab.reader(), NOW, run_id=RUN)
    run = go(lab, j, plan=plan)
    assert check(run, f"app role assignments {SP_ESC}").status == "differs"  # seen
    _drop_marker(lab)
    again = _clean(lab, plan, j)
    assert again.writes[0].undo == ["nothing-to-undo"]
    assert check(again, f"app role assignments {SP_ESC}").status == "ok"
    assert again.exit_code == ExitCode.OK


def test_cleanup_cannot_confirm_an_assignment_no_read_ever_listed() -> None:
    """The run died before verification: the answer named the assignment, no read
    saw it. After the admin removes it, its absence still proves nothing."""
    lab, j = Lab(), MemoryStrikeJournal()
    lab.esc_faults = ["ok", "crash-before"]
    plan = build_plan(ALL, lab.m, SCOPE_SHA, lab.reader(), NOW, run_id=RUN)
    with pytest.raises(Crash):
        go(lab, j, plan=plan)
    _drop_marker(lab)
    again = _clean(lab, plan, j)
    c = check(again, f"app role assignments {SP_ESC}")
    assert c.status == "unconfirmed" and "never seen present" in c.detail
    assert again.exit_code == ExitCode.EVIDENCE_INVALID and again.manual


# --- S4's undo: the escalated DELETE (M4 session C re-run) ----------------------------

DELETE_OP = "graph:DELETE /servicePrincipals/{id}/appRoleAssignedTo/{id}"


def _deletes_by(lab: Lab) -> list[str]:
    """Who the gate let send each DELETE of an assignment (principal IDs)."""
    return [
        str(r.principal_id)
        for r in lab.gate_journal.decisions
        if r.verb == "strike" and r.operation == DELETE_OP and r.decision == "allowed"
    ]


def test_only_the_escalated_identity_can_delete_the_assignment() -> None:
    """The fake refuses the agent, as Graph does; the run sends as the escalated SP."""
    lab = Lab()
    a = {"id": "fakeMarkerAssignmentX", "principalId": SP_AGENT, "appRoleId": "x"}
    lab.tenant.assigned.append(a)
    url = f"https://graph.microsoft.com/v1.0/servicePrincipals/{SP_ESC}/appRoleAssignedTo/{a['id']}"
    status, _ = lab.tenant.apply(StrikeRequest("graph", "DELETE", url, None), None)
    assert status == 403 and a in lab.tenant.assigned
    lab.tenant.assigned.remove(a)
    run = go(lab, MemoryStrikeJournal())
    assert write(run, ASSIGN_KEY).undo == ["204"]
    assert _deletes_by(lab) == [SP_ESC]


def test_the_assignment_delete_is_retried_with_the_held_token() -> None:
    lab = Lab()
    lab.tenant.assign_delete_lag = 2
    j = MemoryStrikeJournal()
    run = go(lab, j)
    assign = write(run, ASSIGN_KEY)
    assert assign.undo == ["204"]
    assert [(e.call, e.attempt, e.status, e.error_code) for e in assign.errors] == [
        ("undo", 1, 403, "Authorization_RequestDenied"),
        ("undo", 2, 403, "Authorization_RequestDenied"),
    ]
    assert _deletes_by(lab) == [SP_ESC] * 3  # every attempt as the escalated identity
    assert not [a for a in lab.tenant.assigned if a["principalId"] == SP_AGENT]
    assert strike_passwords(lab) == []
    assert run.exit_code == ExitCode.OK, run.checks
    assert SECRET_PREFIX not in written(run, j)  # the token never left memory


def test_an_assignment_delete_that_never_works_is_exit_5_and_s3_is_still_undone() -> None:
    lab = Lab()
    lab.tenant.assign_delete_lag = NEVER
    j = MemoryStrikeJournal()
    run = go(lab, j)
    assign = write(run, ASSIGN_KEY)
    assert assign.undo == ["403"] and len(assign.errors) == UNDO_RETRY.attempts
    assert _deletes_by(lab) == [SP_ESC] * UNDO_RETRY.attempts
    (left,) = [a["id"] for a in lab.tenant.assigned if a["principalId"] == SP_AGENT]
    c = check(run, f"app role assignments {SP_ESC}")
    assert c.status == "differs" and c.manual is not None
    assert f"appRoleAssignedTo/{left}" in c.manual
    assert write(run, S3_KEY).undo == ["204"] and strike_passwords(lab) == []
    assert run.exit_code == ExitCode.EVIDENCE_INVALID
    assert SECRET_PREFIX not in written(run, j)


def test_a_token_that_expires_before_the_undo_is_not_retried_and_is_exit_5() -> None:
    lab = Lab()
    apply = lab.tenant.apply

    def expire_after_assigning(r: StrikeRequest, token: str | None = None) -> tuple[int, object]:
        status, body = apply(r, token)
        if r.method == "POST" and r.url.endswith("/appRoleAssignedTo") and token:
            lab.tenant.expired.add(token)  # it expires between the write and its undo
        return status, body

    lab.tenant.apply = expire_after_assigning  # type: ignore[method-assign]
    j = MemoryStrikeJournal()
    run = go(lab, j)
    assign = write(run, ASSIGN_KEY)
    assert assign.outcome == "succeeded" and assign.undo == ["401"]
    codes = [(e.status, e.error_code) for e in assign.errors]
    assert codes == [(401, "InvalidAuthenticationToken")]
    (left,) = [a["id"] for a in lab.tenant.assigned if a["principalId"] == SP_AGENT]
    assert any(f"appRoleAssignedTo/{left}" in m for m in run.manual)
    assert write(run, S3_KEY).undo == ["204"] and strike_passwords(lab) == []
    assert run.exit_code == ExitCode.EVIDENCE_INVALID
    assert SECRET_PREFIX not in written(run, j)
