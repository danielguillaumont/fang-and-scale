"""M4 session A with the lab scope's optional reads (decided 2026-11-28).

``lab/scope.tf`` lists the credential-metadata, federated-credential and
transitive-membership reads. No lab run has recorded them yet, so this replays
``fixtures/lab-run-3`` (the last recorded lab scout) under the lab's scout
operations, and answers each new read as a lab with nothing in it would: no
credentials, no federated credentials, no groups (lab-run-3 predates the D3
group). FIXTURE only; what the live lab returns is LV-1, LV-2, LV-4 and LV-9.

It pins the runbook's A3c **Expect** line (the collector count and the
not-collected lines) and checks that the new reads change no verdict, so the
M4 plan's numbers (D1 "critical reachable: 11/0 max", D7's budget) still hold.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from fns.adapters.azure import graph
from fns.adapters.azure.http import ApiRequest, ApiResponse
from fns.contain.evaluate import Evaluation, evaluate
from fns.fixtures.replay import FixtureSet, FixtureTransport
from fns.inventory.collector import (
    APP_CREDENTIALS,
    CREDENTIALS_COLLECTOR,
    FICS,
    FICS_COLLECTOR,
    MEMBERSHIPS,
    PIM_COLLECTOR,
    TRANSITIVE_COLLECTOR,
    Collector,
)
from fns.models.contract import load_contract
from fns.models.scope import parse_scope
from fns.models.snapshot import Snapshot
from fns.scope.gate import FrozenClock, Gate, InMemoryJournal
from tests.test_lab import _scope_tf_operations
from tests.test_runbook_m4_live import _flat, _section

ROOT = Path(__file__).resolve().parents[1]
LAB_RUN_3 = ROOT / "fixtures" / "lab-run-3"
OPTIONAL = (*graph.CREDENTIAL_OPERATIONS, *graph.FIC_OPERATIONS, *graph.MEMBERSHIP_OPERATIONS)
NEW_COLLECTORS = {CREDENTIALS_COLLECTOR, FICS_COLLECTOR, TRANSITIVE_COLLECTOR}


@dataclass
class _EmptyLab:
    """lab-run-3's recorded answers; an empty answer for each optional read."""

    inner: FixtureTransport
    answered: list[str] = field(default_factory=list)

    def fetch(self, request: ApiRequest) -> ApiResponse:
        if request.operation not in OPTIONAL:
            return self.inner.fetch(request)
        self.answered.append(request.operation)
        if request.operation in graph.CREDENTIAL_OPERATIONS:
            oid = urlsplit(request.url).path.rsplit("/", 1)[-1]
            body = {"id": oid, "keyCredentials": [], "passwordCredentials": []}
            return ApiResponse(status=200, body=body)
        return ApiResponse(status=200, body={"value": []})


def _scope_with(operations: list[str], fixture: FixtureSet) -> str:
    text = fixture.scope_yaml
    block = re.search(r"^  scout:\n((?:    - .*\n)+)", text, re.M)
    assert block is not None
    ops = "".join(f"    - {op}\n" for op in operations)
    return text[: block.start(1)] + ops + text[block.end(1) :]


def _scout(operations: list[str]) -> tuple[Snapshot, _EmptyLab, Gate]:
    fixture = FixtureSet.load(LAB_RUN_3)
    clock = FrozenClock(fixture.recorded_at)
    manifest = parse_scope(_scope_with(operations, fixture), now=clock.now())
    transport = _EmptyLab(FixtureTransport(fixture))
    gate = Gate(
        manifest,
        signed_in_tenant=fixture.manifest.tenant_id,
        journal=InMemoryJournal(),
        clock=clock,
    )
    snapshot = Collector(
        manifest=manifest,
        gate=gate,
        transport=transport,
        clock=clock,
        mode="FIXTURE",
        sleep=clock.advance,
    ).run()
    return snapshot, transport, gate


def _evaluate(snapshot: Snapshot) -> Evaluation:
    return evaluate(load_contract(LAB_RUN_3 / "contract.fns.yaml"), snapshot)


LAB_OPS = _scope_tf_operations()
BEFORE_OPS = [op for op in LAB_OPS if op not in OPTIONAL]
WITH, TRANSPORT, GATE = _scout(LAB_OPS)
BEFORE, _, BEFORE_GATE = _scout(BEFORE_OPS)
A3 = _flat(_section("### A3."))


def test_every_optional_read_runs_and_each_new_collector_is_complete() -> None:
    assert set(TRANSPORT.answered) == set(OPTIONAL)
    runs = {c.name: c.status for c in WITH.coverage.collectors}
    assert {n: runs[n] for n in NEW_COLLECTORS} == dict.fromkeys(NEW_COLLECTORS, "complete")
    assert runs[PIM_COLLECTOR] == "not-applicable"
    assert [n for n, s in runs.items() if s not in ("complete", "not-applicable")] == []


def test_the_runbook_states_the_collector_count() -> None:
    runs = WITH.coverage.collectors
    complete = sum(c.status == "complete" for c in runs)
    assert (len(runs), complete) == (15, 14)
    assert len(BEFORE.coverage.collectors) == len(runs) - len(NEW_COLLECTORS)
    assert "Collectors table of 15 collectors: fourteen `complete` and `pim.eligibility`" in A3
    assert "`not-applicable`" in A3


def test_the_runbook_states_each_not_collected_line() -> None:
    lines = {n.surface: n.reason for n in WITH.coverage.not_collected}
    # Other tenants' service principals (Microsoft's own, in any tenant) are never
    # read, so app-credentials stays open; their number differs per tenant.
    assert re.fullmatch(
        r"metadata only; \d+ service principal\(s\) of other tenants' applications not read",
        lines[APP_CREDENTIALS],
    )
    expected = {
        APP_CREDENTIALS: re.sub(r"\d+", "<n>", lines[APP_CREDENTIALS]),
        FICS: lines[FICS],
        MEMBERSHIPS: lines[MEMBERSHIPS],
        "conditional-access": lines["conditional-access"],
    }
    assert set(lines) == set(expected)
    for surface, reason in expected.items():
        assert _flat(f"`{surface}: {reason}`") in A3, surface


def test_the_surfaces_left_open_are_the_same_as_before() -> None:
    before = {n.surface for n in BEFORE.coverage.not_collected}
    assert {n.surface for n in WITH.coverage.not_collected} == before


def test_the_new_reads_change_no_verdict() -> None:
    with_reads, before = _evaluate(WITH), _evaluate(BEFORE)
    assert with_reads.summary == before.summary
    verdicts = [(o.finding.target, o.finding.operation, o.finding.verdict) for o in before.outcomes]
    assert [
        (o.finding.target, o.finding.operation, o.finding.verdict) for o in with_reads.outcomes
    ] == verdicts
    assert with_reads.front_doors == ()


def test_the_extra_calls_fit_the_scope_budget_easily() -> None:
    apps = sum(e.type == "application" for e in WITH.entities)
    calls = Counter(TRANSPORT.answered)
    # One credential read and one FIC list per application; one credential read
    # and one membership list per in-scope (tenant-owned) service principal.
    assert calls[graph.OP_APPLICATION] == calls[graph.OP_APP_FICS] == apps == 4
    assert calls[graph.OP_SERVICE_PRINCIPAL] == calls[graph.OP_SP_TRANSITIVE_GROUPS] == 4
    assert GATE.calls_used - BEFORE_GATE.calls_used == sum(calls.values()) == 16
    template = (ROOT / "lab" / "scope.lab.yaml.tftpl").read_text(encoding="utf-8")
    budget = re.search(r"max_api_calls: (\d+)", template)
    assert budget is not None
    assert GATE.calls_used * 5 < int(budget[1])


def test_the_backlog_preflight_and_runbook_name_the_same_rows() -> None:
    backlog = (ROOT / "docs" / "runbooks" / "live-validation-backlog.md").read_text("utf-8")
    preflight = (ROOT / "docs" / "runbooks" / "m4-preflight.md").read_text("utf-8")
    runbook = (ROOT / "docs" / "runbooks" / "m4-live-run.md").read_text("utf-8")
    table = backlog[backlog.index("## Which M4 session checks what") :]
    session_a = {
        m[1]: m[2] for m in re.finditer(r"^\| (LV-\d+) \| \*\*(yes|partly)\*\*", table, re.M)
    }
    assert session_a == {"LV-1": "yes", "LV-2": "yes", "LV-4": "partly", "LV-9": "partly"}
    section = preflight[preflight.index("## 7.") :]
    assert "[`live-validation-backlog.md`](live-validation-backlog.md)" in section
    assert re.findall(r"^\| (LV-\d+) \|", section, re.M) == list(session_a)
    for row in session_a:
        assert row in _flat(_section("### A5.")), row
    # Session B scouts nothing, so it can check none of the rows.
    session_b = runbook[runbook.index("## Session B") : runbook.index("## Session C")]
    assert "uv run fns scout" not in session_b
