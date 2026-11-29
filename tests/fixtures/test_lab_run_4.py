"""M4 regression test: session A's baseline scout (2026-11-28), ``fixtures/lab-run-4``.

Recorded by ``fns scout --record`` as ``sp-fns-scout`` on the rebuilt lab, with the
lab scope's optional read-only collectors on (approved 2026-11-28): credential
metadata (``graph.credentials``), federated credentials and transitive group
memberships. Scout only: the session had no contract or probes, so there is no
``contain`` or ``prove`` half here. ``tests/fixtures/test_lab_run_5.py`` evaluates
session B's recorded contract on this snapshot, before harden.

Each recorded exchange is one gated call, so the replay must make exactly as many
calls as the live run recorded. The replay digest differs from the live one by
design (placeholder IDs, FIXTURE mode) and is pinned in the golden file.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fns.demo import run_demo_scout
from fns.summary import ScoutResult

ROOT = Path(__file__).resolve().parents[2]
LAB_RUN = ROOT / "fixtures" / "lab-run-4"
GOLDEN = (ROOT / "tests" / "golden" / "lab-run-4.digest").read_text(encoding="utf-8").strip()
OPTIONAL = {"graph.credentials", "graph.federated-credentials", "graph.transitive-memberships"}
"""The collectors lab-run-3 (M3) did not have: the lab scope's optional reads."""


@pytest.fixture(scope="module")
def scout(tmp_path_factory: pytest.TempPathFactory) -> ScoutResult:
    return run_demo_scout(tmp_path_factory.mktemp("lab4"), LAB_RUN)


def test_the_manifest_is_a_labelled_recording() -> None:
    manifest = json.loads((LAB_RUN / "manifest.json").read_text(encoding="utf-8"))
    assert (manifest["name"], manifest["label"]) == ("lab-run-4", "FIXTURE")
    assert manifest["recorded_at"].startswith("2026-11-28")
    assert not (LAB_RUN / "contract.fns.yaml").exists()
    assert not (LAB_RUN / "probes.json").exists()


def test_replay_is_stable_and_matches_golden(scout: ScoutResult, tmp_path: Path) -> None:
    again = run_demo_scout(tmp_path, LAB_RUN)
    assert scout.digest == again.digest == GOLDEN
    snap = scout.snapshot
    assert snap.mode == "FIXTURE"
    assert (len(snap.entities), len(snap.edges), scout.calls) == (263, 33, 50)


def test_every_recorded_exchange_is_replayed(scout: ScoutResult) -> None:
    exchanges = json.loads((LAB_RUN / "exchanges.json").read_text(encoding="utf-8"))
    assert scout.calls == len(exchanges) == 50


def test_the_optional_collectors_ran_and_completed(scout: ScoutResult) -> None:
    status = {c.name: c.status for c in scout.snapshot.coverage.collectors}
    assert len(status) == 15
    assert set(status) >= OPTIONAL
    assert status.pop("pim.eligibility") == "not-applicable"
    assert set(status.values()) == {"complete"}
    items = {c.name: c.items for c in scout.snapshot.coverage.collectors}
    assert (items["graph.credentials"], items["graph.federated-credentials"]) == (1, 0)
    assert items["graph.transitive-memberships"] == 1


def test_not_collected_names_only_what_the_optional_reads_left_out(scout: ScoutResult) -> None:
    """lab-run-3 said "not collected in M1" for these surfaces; here each says which
    part is still unread, so a coverage regression shows up as a changed reason."""
    reasons = {n.surface: n.reason for n in scout.snapshot.coverage.not_collected}
    assert set(reasons) == {
        "app-credentials",
        "conditional-access",
        "federated-identity-credentials",
        "user-group-memberships",
    }
    assert reasons["app-credentials"] == (
        "metadata only; 93 service principal(s) of other tenants' applications not read"
    )
    assert reasons["federated-identity-credentials"] == (
        "user-assigned managed identities' federated credentials (ARM) not collected"
    )
    assert reasons["user-group-memberships"].startswith(
        "transitive group memberships of in-scope service principals collected"
    )
    assert reasons["conditional-access"] == "not collected in M1"


def test_pim_is_not_applicable_with_evidence_from_both_apis(scout: ScoutResult) -> None:
    cov = scout.snapshot.coverage
    (na,) = cov.not_applicable
    assert na.surface == "pim-eligibility"
    evidence = " | ".join(na.evidence)
    assert "GET /roleManagement/directory/roleEligibilitySchedules -> http-400" in evidence
    assert "ARM roleEligibilitySchedules" in evidence
    assert evidence.count("AadPremiumLicenseRequired") == 2
    assert "GET /subscribedSkus -> ok: 0 SKU(s)" in evidence
