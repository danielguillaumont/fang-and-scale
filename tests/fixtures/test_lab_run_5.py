"""M4 regression test: session D after harden (2026-11-28), ``fixtures/lab-run-5``.

The fixture holds what session D used, sanitized:

- the scout snapshot from D4a (``sp-fns-scout``, after harden was applied);
- ``probes.json``, D7's live ``prove`` as ``sp-billing-agent`` (re-run with
  ``--scout-config``);
- ``contract.fns.yaml``, session B's ``fns record`` output (the lab contract; the
  recording confirmed both invoices items and added none);
- ``strike-d6/``, D6's ``fns strike`` run (D-1 to D-7, each ``denied`` 403): its
  ``plan.json`` and ``strike-run.json``, GUIDs through this fixture's own ID map (so
  the D-steps name the same placeholder objects as the snapshot), the run ID, the
  scope hash and the journal path neutralized, the mode FIXTURE.

The live run gave: D1 critical reachable 11, ``must_still_do`` failures 0; D2
``harden`` proposed exactly two removals, 11 to 0, legitimate use 2 to 2; D4
``contain`` 0 critical reachable, PIM ``not-applicable``; D7 10 ``pass``, 3
``inconclusive`` (exactly the three accepted items), exit 0.

Option B counts a strike denial only when it is LIVE ("FIXTURE never counts"), and
this replay is FIXTURE. So the replay is checked two ways:

1. As replayed (FIXTURE), the strike evidence is context only and the six items it
   would settle stay inconclusive: exit 3, as without it.
2. With the verifier's inputs relabelled LIVE in memory (as
   ``tests/prove/test_option_b.py`` builds its LIVE sets; nothing on disk or signed
   is relabelled): with the strike evidence it reproduces D7's exit 0; without it
   the four application items and the two ``listKeys`` items are inconclusive.

That pins option B's effect on the real recording.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from fns.contain.evaluate import evaluate
from fns.demo import run_demo_scout
from fns.harden.minimize import minimize
from fns.models.assertions import ProbeObservation, StrikeObservation
from fns.models.bundle import EvidenceBundle
from fns.models.contract import Contract, load_contract
from fns.models.evidence import Finding
from fns.models.strike_record import StrikeRunRecord
from fns.probes.mock import MockProbe, load_results
from fns.prove.run import ProveResult, prove
from fns.prove.strikes import load_after_strike
from fns.strike.plan import StrikePlan
from fns.summary import ScoutResult
from fns.verify import verdict as v
from fns.verify.inputs import Inputs, load_inputs
from fns.verify.main import build

ROOT = Path(__file__).resolve().parents[2]
LAB_RUN = ROOT / "fixtures" / "lab-run-5"
BEFORE = ROOT / "fixtures" / "lab-run-4"
STRIKES = LAB_RUN / "strike-d6"
LAB = ROOT / "lab"
GOLDEN = (ROOT / "tests" / "golden" / "lab-run-5.digest").read_text(encoding="utf-8").strip()

INVOICES = "resource:stinvoicesg455ci"
PAYROLL = "resource:stpayrollg455ci"
ACCEPTED = {
    ("directory:tenant", "applications/credentials/update"),
    ("directory:tenant", "roleAssignments/write"),
    (INVOICES, "blob/write"),
}
"""The contract's ``accepted_inconclusive`` items: D7 left exactly these."""
APPLICATION_ITEMS = {
    ("application:id-verifier", "credentials/update"),
    ("application:id-verifier", "owners/update"),
    ("application:sp-fns-scout", "credentials/update"),
    ("application:sp-fns-scout", "owners/update"),
}
LIST_KEYS = {(INVOICES, "listKeys"), (PAYROLL, "listKeys")}
SETTLED_BY_STRIKES = APPLICATION_ITEMS | LIST_KEYS
"""D-2 to D-5 (credentials, owners) and D-6, D-7 (listKeys, approved 2026-11-27)."""
SETTLED_BY_PROBES = {
    ("resource:kv-crown-g455ci", "secrets/get"),
    ("resource:kv-crown-g455ci", "secrets/list"),
    (PAYROLL, "blob/read"),
    (INVOICES, "blob/read"),
}


def _label(item: tuple[str, str]) -> str:
    return f"{item[0]} {item[1]}"


@pytest.fixture(scope="module")
def contract() -> Contract:
    return load_contract(LAB_RUN / "contract.fns.yaml")


@pytest.fixture(scope="module")
def scout(tmp_path_factory: pytest.TempPathFactory) -> ScoutResult:
    return run_demo_scout(tmp_path_factory.mktemp("lab5"), LAB_RUN)


@pytest.fixture(scope="module")
def before(tmp_path_factory: pytest.TempPathFactory) -> ScoutResult:
    return run_demo_scout(tmp_path_factory.mktemp("lab4"), BEFORE)


def _prove(
    contract: Contract, scout: ScoutResult, out: Path, after_strike: Path | None
) -> ProveResult:
    snap = scout.snapshot
    probe = MockProbe(load_results(LAB_RUN / "probes.json"), at=snap.collected_at)
    return prove(
        contract,
        snap,
        probe,
        out,
        now=lambda: snap.collected_at,
        signer="offline-test",
        identity="fixture-replay",
        after_strike=after_strike,
    )


@pytest.fixture(scope="module")
def with_strikes(
    contract: Contract, scout: ScoutResult, tmp_path_factory: pytest.TempPathFactory
) -> ProveResult:
    return _prove(contract, scout, tmp_path_factory.mktemp("prove5s"), STRIKES)


@pytest.fixture(scope="module")
def without_strikes(
    contract: Contract, scout: ScoutResult, tmp_path_factory: pytest.TempPathFactory
) -> ProveResult:
    return _prove(contract, scout, tmp_path_factory.mktemp("prove5"), None)


def _bundle(r: ProveResult) -> EvidenceBundle:
    return EvidenceBundle.model_validate_json((r.run_dir / "bundle.json").read_bytes())


def _relabelled[O: (ProbeObservation, StrikeObservation)](o: O) -> tuple[O, str]:
    live = o.model_copy(update={"mode": "LIVE"})
    return live, hashlib.sha256(live.file_bytes()).hexdigest()


def _as_live(inputs: Inputs, *, strikes: bool) -> EvidenceBundle:
    """The verifier's verdicts on these inputs had they been LIVE. In memory only."""
    relabelled = Inputs(
        run_dir=inputs.run_dir,
        assertions=inputs.assertions.model_copy(update={"mode": "LIVE"}),
        assertions_digest=inputs.assertions_digest,
        observations={pid: _relabelled(o) for pid, (o, _) in inputs.observations.items()},
        unfinished=inputs.unfinished,
        strikes=tuple(_relabelled(o) for o, _ in inputs.strikes) if strikes else (),
    )
    bundle, _ = build(relabelled, identity="fixture-replay", now=inputs.assertions.frozen_at)
    return bundle


@pytest.fixture(scope="module")
def live_inputs(with_strikes: ProveResult) -> Inputs:
    return load_inputs(with_strikes.run_dir)


def _verdicts(b: EvidenceBundle) -> dict[tuple[str, str], str]:
    return {(f.target, f.operation): f.verdict for f in b.findings}


def _strike_roles(f: Finding) -> list[str | None]:
    return [e.role for e in f.evidence if e.source == v.STRIKE_SOURCE]


# --- the fixture files ---------------------------------------------------------------


def test_the_contract_is_session_bs_recording(contract: Contract) -> None:
    assert contract.contract == "billing-agent-blast-radius"
    still = [(f"resource:{i.resource}", op) for i in contract.must_still_do for op in i.operations]
    assert sorted(still) == [(INVOICES, "blob/read"), (INVOICES, "blob/write")]
    assert {i.source for i in contract.must_still_do} == {"declared"}
    accepted = {(a.target, a.operation) for a in contract.budget.accepted_inconclusive}
    assert accepted == ACCEPTED
    assert (contract.budget.max_critical_reachable, contract.budget.max_inconclusive) == (0, 3)


def test_the_strike_run_is_d6_sanitized() -> None:
    plan = StrikePlan.model_validate_json((STRIKES / "plan.json").read_bytes())
    run = StrikeRunRecord.model_validate_json((STRIKES / "strike-run.json").read_bytes())
    assert run.run_id == plan.run_id == "202611282258-lab-run-5"
    assert run.plan_hash == f"sha256:{plan.plan_hash()}"
    assert plan.scope_sha256 == hashlib.sha256((LAB_RUN / "scope.yaml").read_bytes()).hexdigest()
    assert run.mode == "FIXTURE"
    assert run.journal == "journal.sqlite"  # not the recording machine's path
    assert plan.strikes == ("D-1", "D-2", "D-3", "D-4", "D-5", "D-6", "D-7")
    assert [(w.strike, w.outcome, w.status) for w in run.writes] == [
        (f"D-{n}", "denied", 403) for n in range(1, 8)
    ]
    assert all(w.undo == () for w in run.writes)  # nothing was created, nothing undone
    assert (run.exit_code, run.aborted, run.manual_cleanup) == (0, None, ())
    assert len(run.verification) == 7
    assert all(c.ok and c.state == "ok" for c in run.verification)
    manifest = json.loads((LAB_RUN / "manifest.json").read_text(encoding="utf-8"))
    assert plan.tenant_id == manifest["tenant_id"]


def test_probe_results_are_the_sanitized_live_recording() -> None:
    doc = json.loads((LAB_RUN / "probes.json").read_text(encoding="utf-8"))
    assert doc["label"] == "FIXTURE"
    assert doc["source"] == "recorded-live"
    assert len(doc["results"]) == 12
    got = {
        (r["kind"], r["resource"], r["action"]): (r["outcome"], r["http_status"])
        for r in doc["results"]
    }
    assert got[("data-read", "kv-crown-g455ci", "secrets/get")] == ("denied", 403)
    assert got[("data-read", "stinvoicesg455ci", "blob/read")] == ("allowed", 200)
    for r in doc["results"]:  # sanitized: no request IDs, principals or bodies (V6)
        assert set(r) == {"action", "detail", "http_status", "kind", "outcome", "resource"}


# --- scout and contain ---------------------------------------------------------------


def test_replay_is_stable_and_matches_golden(scout: ScoutResult, tmp_path: Path) -> None:
    again = run_demo_scout(tmp_path, LAB_RUN)
    assert scout.digest == again.digest == GOLDEN
    snap = scout.snapshot
    assert snap.mode == "FIXTURE"
    exchanges = json.loads((LAB_RUN / "exchanges.json").read_text(encoding="utf-8"))
    assert (
        (len(snap.entities), len(snap.edges), scout.calls)
        == (280, 36, len(exchanges))
        == (
            280,
            36,
            57,
        )
    )


def test_collectors_and_pim_match_the_live_run(scout: ScoutResult) -> None:
    status = {c.name: c.status for c in scout.snapshot.coverage.collectors}
    assert len(status) == 15
    assert status.pop("pim.eligibility") == "not-applicable"
    assert set(status.values()) == {"complete"}
    (na,) = scout.snapshot.coverage.not_applicable
    assert na.surface == "pim-eligibility"
    assert " | ".join(na.evidence).count("AadPremiumLicenseRequired") == 2


def test_contain_before_and_after_harden(
    contract: Contract, before: ScoutResult, scout: ScoutResult
) -> None:
    """Session B's contract on session A's snapshot gives D1's counts; on D4a's, 0."""
    b = evaluate(contract, before.snapshot).summary
    a = evaluate(contract, scout.snapshot).summary
    assert (b.critical, b.still_do_failed) == (11, 0)
    assert (a.critical, a.still_do_failed) == (0, 0)


def test_harden_proposes_session_ds_two_removals(
    contract: Contract, before: ScoutResult, scout: ScoutResult
) -> None:
    """On session A's snapshot and the committed (pre-harden) lab, harden gives D2's
    proposal; after harden there is nothing left to remove. The replayed diff was
    byte for byte session D's ``harden.diff`` (checked locally, 2026-11-28)."""
    p = minimize(contract, before.snapshot, LAB)
    assert [lv.address for lv in p.levers] == [
        "azuread_app_role_assignment.billing_agent_owned_by",
        "azurerm_role_assignment.billing_agent_rg_contributor",
    ]
    assert (p.before.critical, len(p.before.still_do_allowed)) == (11, 2)
    assert (p.after.critical, len(p.after.still_do_allowed)) == (0, 2)
    assert [[lv.address for lv in alt] for alt in p.alternatives] == [
        [
            "azuread_application.escalation_target",
            "azurerm_role_assignment.billing_agent_rg_contributor",
        ]
    ]
    removed = [ln for ln in p.diff.splitlines() if ln.startswith("-resource ")]
    assert removed == [
        '-resource "azuread_app_role_assignment" "billing_agent_owned_by" {',
        '-resource "azurerm_role_assignment" "billing_agent_rg_contributor" {',
    ]
    assert not [ln for ln in p.diff.splitlines() if ln.startswith("+") and not ln.startswith("+++")]
    after = minimize(contract, scout.snapshot, LAB)
    assert (after.levers, after.before.critical) == ((), 0)


# --- prove: FIXTURE as replayed --------------------------------------------------------


def test_the_loader_takes_all_seven_d_steps(contract: Contract, live_inputs: Inputs) -> None:
    obs = load_after_strike(STRIKES, live_inputs.assertions)
    got = sorted((o.strike, o.target, o.operation, o.outcome, o.http_status) for o in obs)
    assert got == [
        ("D-2", "application:id-verifier", "credentials/update", "denied", 403),
        ("D-2", "directory:tenant", "applications/credentials/update", "denied", 403),
        ("D-3", "application:sp-fns-scout", "credentials/update", "denied", 403),
        ("D-4", "application:id-verifier", "owners/update", "denied", 403),
        ("D-5", "application:sp-fns-scout", "owners/update", "denied", 403),
        ("D-6", PAYROLL, "listKeys", "denied", 403),
        ("D-7", INVOICES, "listKeys", "denied", 403),
    ]  # D-1 observes a path's first hop, not a contract item


def test_fixture_strike_evidence_never_counts(
    with_strikes: ProveResult, without_strikes: ProveResult
) -> None:
    w, wo = _bundle(with_strikes), _bundle(without_strikes)
    assert w.mode == wo.mode == "FIXTURE"
    assert with_strikes.exit_code == without_strikes.exit_code == 3
    assert _verdicts(w) == _verdicts(wo)
    assert len(w.strike_artifacts) == 7 and wo.strike_artifacts == ()
    attached = {(f.target, f.operation): _strike_roles(f) for f in w.findings if _strike_roles(f)}
    assert set(attached) == SETTLED_BY_STRIKES | {
        ("directory:tenant", "applications/credentials/update")
    }
    assert all(roles == ["context"] for roles in attached.values())


# --- prove: the same inputs as LIVE (option B) ----------------------------------------


def test_with_the_strike_evidence_it_reproduces_d7(live_inputs: Inputs) -> None:
    b = _as_live(live_inputs, strikes=True)
    s = b.summary
    assert (s.passed, s.critical, s.still_do_failed, s.inconclusive) == (10, 0, 0, 3)
    assert (s.exit_code, s.unaccepted_inconclusive) == (0, ())
    verdicts = _verdicts(b)
    assert {k for k, x in verdicts.items() if x == "inconclusive"} == ACCEPTED
    assert {k for k, x in verdicts.items() if x == "pass"} == SETTLED_BY_STRIKES | SETTLED_BY_PROBES
    by_item = {(f.target, f.operation): f for f in b.findings}
    for item in SETTLED_BY_STRIKES:
        assert "context" not in _strike_roles(by_item[item]), item
    tenant = by_item[("directory:tenant", "applications/credentials/update")]
    assert _strike_roles(tenant) == ["context"]  # one app's denial isn't tenant-wide


def test_without_it_the_strike_items_are_inconclusive(live_inputs: Inputs) -> None:
    b = _as_live(live_inputs, strikes=False)
    s = b.summary
    assert (s.passed, s.critical, s.still_do_failed, s.inconclusive, s.exit_code) == (4, 0, 0, 9, 3)
    assert set(s.unaccepted_inconclusive) == {_label(i) for i in SETTLED_BY_STRIKES}
    verdicts = _verdicts(b)
    assert {k for k, x in verdicts.items() if x == "inconclusive"} == ACCEPTED | SETTLED_BY_STRIKES
    assert {k for k, x in verdicts.items() if x == "pass"} == SETTLED_BY_PROBES
