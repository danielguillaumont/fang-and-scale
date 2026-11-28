"""The M4 live runbook (``docs/runbooks/m4-live-run.md``), sessions A to D.

The owner runs it by hand on the lab tenant. These checks keep the text to what
the plans approved (``docs/milestones/M4-plan.md``, ``M4-strikes-plan.md``):

- nothing real filled in: every ID comes from a Terraform output or ``az``;
- every ``fns`` command and option it uses exists;
- the tool writes only through ``fns strike run``, only S1 to S4 and D-1 to D-5,
  each with an approved hash and two separate CLI profiles; S4 right after S3,
  in the same run (approved 2026-11-27);
- every certificate lasts at most a day and is deleted again;
- one query per strike, whose output names nothing identifying, and rules that
  exist in ``detections/``;
- an emergency cleanup for every write a strike can make, the S4 marker
  assignment included;
- plan counts that match the lab's ``.tf`` files;
- commands that prompt are pasted alone.
"""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path
from typing import Any

import click
import pytest
import typer

from fns.cli import app
from tests.test_runbook_m4_logcheck import _resource_blocks

ROOT = Path(__file__).resolve().parents[1]
RUNBOOK = ROOT / "docs" / "runbooks" / "m4-live-run.md"
TEXT = RUNBOOK.read_text(encoding="utf-8")
BLOCKS = re.findall(r"```powershell\n(.*?)```", TEXT, re.S)


def _code(line: str) -> str:
    """The command without a trailing ``# comment`` (``#`` inside quotes is kept)."""
    return re.sub(r"\s+#\s.*$", "", line).strip()


COMMANDS = [_code(ln) for block in BLOCKS for ln in block.splitlines() if _code(ln)]
GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
PROMPTS = re.compile(r"poe lab-(up|down)\b|terraform -chdir=lab apply")


def _section(heading: str) -> str:
    start = TEXT.index(heading)
    nxt = re.search(r"\n#{2,3} ", TEXT[start + len(heading) :])
    end = start + len(heading) + nxt.start() if nxt else len(TEXT)
    return TEXT[start:end]


def _session(name: str) -> str:
    start = TEXT.index(f"## {name}")
    nxt = TEXT.find("\n## ", start + 4)
    return TEXT[start : nxt if nxt != -1 else len(TEXT)]


# --- nothing real ---------------------------------------------------------------------


def test_nothing_real_is_filled_in() -> None:
    assert GUID.findall(TEXT) == []
    assert re.findall(r"[\w.+-]+@[\w-]+\.[A-Za-z]{2,}", TEXT) == []
    assert "<TENANT_ID>" in TEXT and "<SUBSCRIPTION_ID>" in TEXT
    assert not re.search(r"\b[0-9a-f]{64}\b", TEXT)  # no plan hash typed in


def test_every_terraform_output_it_reads_exists() -> None:
    outputs = set(
        re.findall(r'^output "([a-z_]+)"', (ROOT / "lab" / "outputs.tf").read_text(), re.M)
    )
    used = set(re.findall(r"terraform -chdir=lab output -(?:raw|json) ([a-z_]+)", TEXT))
    assert {"billing_agent", "scout", "resources", "monitoring", "identities"} <= used
    assert used <= outputs, used - outputs


# --- fns commands ---------------------------------------------------------------------


def _fns_lines() -> list[str]:
    return [c for c in COMMANDS if c.startswith("uv run fns ")]


def _resolve(argv: list[str]) -> tuple[Any, list[str]]:
    cmd: Any = typer.main.get_command(app)
    rest = list(argv)
    while hasattr(cmd, "commands") and rest and not rest[0].startswith("-"):
        sub = cmd.get_command(click.Context(cmd), rest[0])
        assert sub is not None, argv
        cmd, rest = sub, rest[1:]
    return cmd, rest


def test_every_fns_command_and_option_exists() -> None:
    assert _fns_lines()
    for line in _fns_lines():
        argv = shlex.split(line.removeprefix("uv run fns "), posix=False)
        cmd, rest = _resolve(argv)
        known = {o for p in cmd.params for o in getattr(p, "opts", [])}
        for flag in (a for a in rest if a.startswith("--")):
            assert flag in known, (line, flag)


def test_the_tool_writes_only_through_strike_run() -> None:
    verbs = {" ".join(shlex.split(c, posix=False)[3:5]) for c in _fns_lines()}
    allowed = {
        "scope check",
        "scout --scope",
        "detections check",
        "detections export",
        "record (Join-Path",
        "contain --contract",
        "harden --contract",
        "strike plan",
        "strike run",
        "strike cleanup",
        "prove --contract",
    }
    assert verbs <= allowed, verbs - allowed
    assert "--apply" not in TEXT.replace("`harden --apply` is not built", "")
    assert "git apply harden.diff" in TEXT


def test_strikes_are_s1_to_s4_then_d1_to_d5() -> None:
    plans = [c for c in _fns_lines() if "strike plan" in c]
    assert [re.search(r"--strikes (\S+)", c)[1] for c in plans] == [  # type: ignore[index]
        "S1,S2,S3,S4",  # S4 only right after S3, in the same run
        "D-1,D-2,D-3,D-4,D-5,D-6,D-7",  # D-6, D-7: listKeys (approved 2026-11-27)
    ]
    runs = [c for c in _fns_lines() if re.search(r"strike (run|cleanup)", c)]
    assert len(runs) == 3
    for c in runs:
        assert "--approve $hash" in c and "--plan $plan" in c
        assert "--agent-config $agentDir" in c and "--scout-config $scoutDir" in c
    assert '$scoutDir = Join-Path $env:TEMP "fns-m4-scout-az"' in TEXT
    assert '$agentDir = Join-Path $env:TEMP "fns-m4-agent-az"' in TEXT


def test_s4_is_reviewed_with_its_conditions() -> None:
    c3, c4 = _section("### C3."), _section("### C4.")
    assert "Expected: five writes, all `allowed`" in c3
    assert (
        "| `S4/token` | `POST https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token`" in c3
    )
    assert "**no secret**" in c3 and "right after `S4/token`" in c3
    assert "`appRoleId` the marker" in c3 and "as the escalated identity" in c3
    assert "| S4/assign       | allowed | succeeded | 201    | 204      |" in c4
    assert "only its `oid` and `roles` claims" in c4
    assert "`needs-emergency-cleanup`" in c4 and 'step 2, "S4"' in c4
    c1 = _section("### C1.")
    assert "`random_uuid.strike_marker[0]`" in c1 and '"Grants nothing"' in c1


def test_the_approval_is_typed_by_the_owner_after_review() -> None:
    for session in ("Session C", "Session D"):
        text = _session(session)
        assert '$hash = "<the 64 hex characters after plan sha256:>"' in text
        review = text.index(".writes | ForEach-Object")
        assert review < text.index("$hash = ") < text.index("uv run fns strike run")


def test_prove_after_harden_carries_the_strike_evidence() -> None:
    (line,) = [c for c in _fns_lines() if " prove " in c]
    assert "--live" in line and "--after-strike $dRun" in line
    assert "--record fixtures/lab-run-5" in line
    # amended V6 (2026-11-28): the secrets/get pre-flight as the scout, after harden
    assert "--scout-config $scoutDir" in line
    d7 = _section("### D7.")
    assert "| Key Vault `secrets/get` | **`pass`**, `verified` | observed denied: the scout's" in d7
    assert "Without `--scout-config` it is **`inconclusive`**" in d7
    assert r"Remove-Item fixtures\lab-run-5\probes.json" in d7  # D7e, before a re-run
    # The lab budget (approved 2026-11-27): exit 0 only with exactly three named items.
    assert "expect **exit 0**, `WITHIN BUDGET`, only if those three are the **only**" in d7
    assert "no surface is open" in d7 and "`max_inconclusive: 3`" in d7
    for reason in ("rung 2 by design", "isn't tenant-wide", "(SD3)"):
        assert reason in d7, reason
    line = "not accepted by the budget: <item>"
    assert line in d7 and "even when the count is 3 or less" in d7
    verify_main = (ROOT / "src" / "fns" / "verify" / "main.py").read_text(encoding="utf-8")
    assert 'f"not accepted by the budget: {item}"' in verify_main
    assert "| payroll `listKeys`, invoices `listKeys` | **`pass`**, `verified`" in d7
    for item in ("credentials/update", "owners/update"):
        assert item in d7
    assert "**`pass`**, `verified`, the D-step's 403" in d7


def test_session_d_checks_the_pim_precondition_before_the_strikes() -> None:
    from fns.inventory.collector import PIM_COLLECTOR, PIM_ELIGIBILITY
    from fns.models.snapshot import CollectorRun, NotApplicable, NotCollected, SnapshotCoverage

    d4 = _section("### D4.")
    assert "Precondition for D6 and D7" in d4
    assert f'Where-Object name -eq "{PIM_COLLECTOR}"' in d4
    assert f'Where-Object surface -eq "{PIM_ELIGIBILITY}"' in d4
    for field, model in (
        ("collectors", SnapshotCoverage),
        ("not_collected", SnapshotCoverage),
        ("not_applicable", SnapshotCoverage),
        ("name", CollectorRun),
        ("status", CollectorRun),
        ("surface", NotCollected),
        ("evidence", NotApplicable),
    ):
        assert field in model.model_fields, field
        assert field in d4, field
    for stop in ("partial", "failed", "skipped", "did not run"):
        assert stop in d4, stop


# --- identities and certificates ------------------------------------------------------


def test_every_certificate_lasts_at_most_a_day_and_none_is_a_secret() -> None:
    resets = [c for c in COMMANDS if "az ad app credential reset" in c]
    assert len(resets) == 6  # A3 scout, B2 agent, C2 both, D1 scout, D6 agent
    for c in resets:
        assert "--create-cert" in c and "--end-date $end" in c and "--append" in c
        assert "--display-name fns-m4-" in c
    ends = [c for c in COMMANDS if c.startswith("$end = ")]
    assert ends and all("AddHours(23)" in c for c in ends)


def test_every_certificate_is_deleted_again() -> None:
    for heading in ("### A4.", "### B2.", "### C5.", "### 3. Delete the certificates"):
        assert "credential delete" in _section(heading) and "--cert" in _section(heading)
    assert "Run C5 again" in _section("### D8.")


def test_credential_lists_are_checked_empty_before_each_reset() -> None:
    for block in BLOCKS:
        if "credential reset" not in block:
            continue
        before = block[: block.index("credential reset")]
        assert "# must print nothing" in before, block[:200]


def test_only_the_listed_commands_run_signed_in_as_the_agent() -> None:
    allowed = (
        "az login --service-principal",
        "az account show",
        "az storage blob download",
        "az storage blob upload",
        "uv run fns prove",
        "$LASTEXITCODE",
        "az logout",
    )
    seen = 0
    for block in BLOCKS:
        as_agent = False
        for line in (_code(x) for x in block.splitlines()):
            if line == "$env:AZURE_CONFIG_DIR = $agentDir":
                as_agent, seen = True, seen + 1
                continue
            if line.startswith(("Remove-Item Env:AZURE_CONFIG_DIR", "$env:AZURE_CONFIG_DIR = ")):
                as_agent = False
            if as_agent and line:
                assert line.startswith(allowed), line
    assert seen == 4  # B2, C2, D6, and D7 (which reuses D6's profile)


# --- detections (D5) ------------------------------------------------------------------

IDENTIFYING = (
    "Caller",
    "IPAddress",
    "CallerIpAddress",
    "UserPrincipalName",
    "AppId",
    "ServicePrincipalId",
    "CorrelationId",
    "TenantId",
    "_ResourceId",
    "ResourceId",
    "InitiatingAppId",
    "TargetObjectId",
)


def _queries() -> dict[str, str]:
    return dict(re.findall(r'^\$(q\w+) = "(.*)"$', "\n".join(COMMANDS), re.M))


def test_one_query_per_strike_and_one_for_alerts() -> None:
    q = _queries()
    assert {"qS1", "qS2", "qS3", "qS4", "qAlerts"} <= set(q)
    assert "Add app role assignment to service principal" in q["qS4"]
    assert "Remove app role assignment from service principal" in q["qS4"]
    assert "LISTKEYS/ACTION" in q["qS1"] and "REGENERATEKEY/ACTION" in q["qS1"]
    assert "VAULTS/WRITE" in q["qS2"]
    assert "app-escalation-target" in q["qS3"] and "Change = case(" in q["qS3"]
    assert q["qAlerts"].startswith("SecurityAlert")


@pytest.mark.parametrize("name", ["qS1", "qS2", "qS3", "qS4", "qAlerts"])
def test_query_output_names_nothing_identifying(name: str) -> None:
    query = _queries()[name]
    output = query[query.rindex("| project ") :] if "| project " in query else query
    if "summarize" in output and "| project " not in output:
        output = query[query.rindex("| summarize ") :]
    for column in IDENTIFYING:
        assert column not in output, (name, column)
    if name in ("qS3", "qS4"):  # only whether an app or a user did it, never which one
        assert (
            "By = iff(isnotempty(tostring(InitiatedBy.app.servicePrincipalId)), 'app', 'user')"
            in output
        )


def test_the_expected_rules_exist_with_their_display_names() -> None:
    rules = json.loads((ROOT / "lab" / "detections.json").read_text(encoding="utf-8"))["rules"]
    table = _section("### C6.")
    for rule in (
        "storage-listkeys-by-workload",
        "keyvault-control-plane-write-by-workload",
        "app-credential-added-by-workload",
        "app-role-assignment-by-workload",
        "workload-sign-in-with-secret",  # S4's token sign-in (fired in session C)
    ):
        assert f"`{rule}`" in table
        assert f'"{rules[rule]["display_name"]}"' in table
        assert (ROOT / "detections" / f"{rule}.yaml").is_file()
    assert "Microsoft.Storage" not in table  # names, not resource IDs


# --- plan counts ----------------------------------------------------------------------


def test_the_monitoring_plan_count_matches_lab_monitoring_tf() -> None:
    text = (ROOT / "lab" / "monitoring.tf").read_text(encoding="utf-8")
    names = re.findall(r'^resource "(\w+)" "(\w+)"', text, re.M)
    rules = len(json.loads((ROOT / "lab" / "detections.json").read_text())["rules"])
    blobs = 2  # payroll and invoices
    expected = len(names) - 2 + blobs + rules
    assert ("azurerm_monitor_diagnostic_setting", "blobs") in names
    assert ("azurerm_sentinel_alert_rule_scheduled", "rules") in names
    assert f"**The plan must be {expected} to add, 0 to change, 0 to destroy**" in TEXT
    assert f"$mon.rules.Count                                 # must print {rules}" in TEXT


def test_the_base_plan_count_is_the_log_path_checks() -> None:
    logcheck = (ROOT / "docs" / "runbooks" / "m4-log-path-check.md").read_text(encoding="utf-8")
    m = re.search(r"\*\*(\d+) to add, 0 to change, 0 to destroy\*\*", logcheck)
    assert m is not None
    assert f"**{m[1]} to add, 0 to change, 0 to destroy** with the defaults" in TEXT
    assert len(_resource_blocks()) > int(m[1]) // 2  # sanity: the helper read the lab


def test_strikes_add_the_expiry_and_the_marker_and_rerender_the_scope() -> None:
    c1 = _section("### C1.")
    assert "`time_offset.strike_expiry[0]` and `random_uuid.strike_marker[0]`" in c1
    assert "`azuread_application.escalation_target` is updated in place" in c1
    assert "`local_file.scope`" in c1
    assert "**3 to add, 1\nto change, 1 to destroy**" in c1
    blocks = _resource_blocks()
    assert "random_uuid.strike_marker" in blocks and "time_offset.strike_expiry" in blocks
    d5 = _section("### D5.")
    assert 'terraform -chdir=lab apply "-replace=time_offset.strike_expiry[0]"' in d5
    readme = (ROOT / "lab" / "README.md").read_text(encoding="utf-8")
    assert '"-replace=time_offset.strike_expiry[0]"' in readme


def test_harden_removes_exactly_the_two_grants() -> None:
    d2 = _section("### D2.")
    for grant in (
        "azurerm_role_assignment.billing_agent_rg_contributor",
        "azuread_app_role_assignment.billing_agent_owned_by",
    ):
        assert grant in d2
        kind, name = grant.split(".")
        assert f"{kind}.{name}" in _resource_blocks()
    assert "**The plan must be 0 to add, 0 to change, 2 to destroy**" in _section("### D3.")


def test_commands_that_prompt_are_pasted_alone() -> None:
    prompting = [b for b in BLOCKS if PROMPTS.search(b)]
    assert len(prompting) >= 7  # A2, B1, C1, D3, D5, Teardown, Emergency cleanup
    for block in prompting:
        lines = [_code(ln) for ln in block.splitlines() if _code(ln)]
        assert len(lines) == 1 and PROMPTS.search(lines[0]), block


# --- emergency cleanup ----------------------------------------------------------------


def test_every_strike_write_has_a_manual_undo() -> None:
    emergency = _session("Emergency cleanup")
    for needed in (
        "uv run fns strike cleanup",
        "starts_with(displayName, 'fns-strike-')",  # S3, D-1 to D-3
        "az ad app owner remove",  # D-4, D-5
        '--operation Delete --tags "fns-strike=$v"',  # S2
        "--key primary",  # S1
        "--key secondary",
        "-n $invoiceAcct --key primary",  # D-7
        "-n $invoiceAcct --key secondary",
        "uv run poe lab-down",
        "from strike_events",
        "appRoles[?value=='fns.strike.marker'].id",  # S4
        "az rest --method delete --url",
        "value[?appRoleId=='$marker']",
    ):
        assert needed in emergency, needed
    assert "It **cannot** undo `S4/assign`" in emergency


def test_the_only_az_rest_writes_are_the_s4_emergency_deletes() -> None:
    writes = [c for c in COMMANDS if c.startswith("az rest") and "--method get" not in c]
    assert writes and all(c.startswith("az rest --method delete --url") for c in writes)
    assert all("/appRoleAssignedTo/$a" in c for c in writes)
    assert all(c in _session("Emergency cleanup") for c in writes)


def test_the_agent_keeps_its_ownership_of_the_escalation_target() -> None:
    emergency = _session("Emergency cleanup")
    loop = re.search(r'foreach \(\$n in ("[^)]*")\) \{\n\s+if \(@\(az ad app owner list', emergency)
    assert loop is not None and loop[1] == '"id-verifier", "sp-fns-scout"'


def test_the_strike_cli_points_here_and_the_plans_link_it() -> None:
    cli = (ROOT / "src" / "fns" / "strike_cli.py").read_text(encoding="utf-8")
    assert "docs/runbooks/m4-live-run.md" in cli
    for doc in ("docs/milestones/M4-plan.md", "docs/milestones/M4-strikes-plan.md", "README.md"):
        assert "docs/runbooks/m4-live-run.md" in (ROOT / doc).read_text(encoding="utf-8"), doc


# --- drift checks against the code (2026-11-27 cross-check) ---------------------------


def _flat(text: str) -> str:
    return " ".join(text.split())


def test_every_fns_command_parses_with_its_option_values() -> None:
    """Parse each line as the CLI would. An option that takes a value must get one:
    ``--terraform --check`` once wrote a file named ``--check``."""
    for line in _fns_lines():
        argv = shlex.split(line.removeprefix("uv run fns "), posix=False)
        cmd, rest = _resolve(argv)
        ctx = cmd.make_context(cmd.name, list(rest), resilient_parsing=True)
        for name, value in ctx.params.items():
            values = value if isinstance(value, list | tuple) else [value]
            for v in values:
                assert not str(v).startswith("-"), (line, name, v)


def test_prove_records_into_a_scout_recording_made_earlier() -> None:
    scouts = [c for c in _fns_lines() if c.startswith("uv run fns scout ")]
    for i, line in enumerate(COMMANDS):
        m = re.search(r"uv run fns prove .*--record (\S+)", line)
        if not m:
            continue
        earlier = [c for c in COMMANDS[:i] if c in scouts and f"--record {m[1]}" in c]
        assert earlier, f"no fns scout --record {m[1]} before {line}"
    from fns.prove import live

    assert "has no scout recording" in Path(live.__file__).read_text(encoding="utf-8")


def test_no_json_array_is_counted_inside_a_subexpression() -> None:
    """Windows PowerShell 5.1's ConvertFrom-Json writes an array as one object, so
    ``@(az ... | ConvertFrom-Json).Count`` is 1 for any number of rows (seen live in
    M4 session C). Every runbook, not only this one: M3's and the log path check's
    "exactly one certificate" checks had it."""
    for book in sorted((ROOT / "docs" / "runbooks").glob("*.md")):
        text = book.read_text(encoding="utf-8")
        assert not re.search(r"@\(az [^\n]*\| ConvertFrom-Json\)", text), book.name
        assert not re.search(r"@\(Get-Content [^\n]*\| ConvertFrom-Json\)", text), book.name


def test_no_query_names_a_column_with_a_reserved_word() -> None:
    """KQL refused ``first`` as a column name in M4 session C: it is ``firstSeen``."""
    for name, query in _queries().items():
        assert not re.search(r"\b[Ff]irst\s*=", query), name
    assert "firstSeen = min(TimeGenerated)" in _queries()["qAlerts"]


def _locals_list(name: str) -> list[str]:
    text = (ROOT / "lab" / "scope.tf").read_text(encoding="utf-8")
    m = re.search(rf"^  {name} = \[\n(.*?)^  \]", text, re.M | re.S)
    assert m is not None, name
    return [x for x in m[1].splitlines() if x.strip() and not x.strip().startswith("#")]


def test_scope_check_counts_match_lab_scope_tf() -> None:
    scout = len(_locals_list("scout_operations"))
    prove = len(_locals_list("prove_operations"))
    strike = len(_locals_list("strike_operations"))
    extra = len(_locals_list("strike_scout_operations"))
    targets = len(_locals_list("strike_arm_targets")) + len(_locals_list("strike_app_targets")) + 1
    a2 = _flat(_section("### A2."))
    assert f"`operations prove {prove}, scout {scout}` (no `strike`)" in a2
    c1 = _flat(_section("### C1."))
    assert f"`operations prove {prove}, scout {scout + extra}, strike {strike}`" in c1
    assert f"and {targets} targets" in c1 and "`escalation` line" in c1


def test_record_expects_what_the_lab_contract_already_declares(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    names = {
        "agent": "sp-billing-agent",
        "vault": "kv-crown-ab12cd",
        "payroll": "stpayrollab12cd",
        "invoices": "stinvoicesab12cd",
        "verifier": "id-verifier",
        "scout": "sp-fns-scout",
    }
    template = (ROOT / "lab" / "contract.lab.fns.yaml.tftpl").read_text(encoding="utf-8")
    contract = tmp_path / "contract.yaml"
    contract.write_text(re.sub(r"\$\{(\w+)\}", lambda m: names[m[1]], template), "utf-8")
    oid = "00000000-0000-4000-8000-000000000100"
    rows = [
        {
            "Type": "StorageBlobLogs",
            "OperationName": op,
            "AccountName": names["invoices"],
            "RequesterObjectId": oid,
            "StatusCode": status,
        }
        for op, status in (
            ("GetBlob", "200"),
            ("PutBlob", "201"),
            ("GetContainerProperties", "200"),
        )
    ]
    blob, activity = tmp_path / "blob.json", tmp_path / "activity.json"
    blob.write_text(json.dumps(rows), "utf-8")
    activity.write_text("[]", "utf-8")
    out = tmp_path / "recorded.fns.yaml"
    result = CliRunner().invoke(
        app,
        [
            "record",
            str(blob),
            str(activity),
            "--identity",
            oid,
            "--contract",
            str(contract),
            "--out",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    b4 = _section("### B4.")
    for line in result.output.splitlines():
        if line.startswith("  already declared "):
            shown = line.replace(names["invoices"], "stinvoices<suffix>")
            assert shown in b4, shown
    assert "2 recorded resource operation(s), 0 failed" in result.output
    assert "2 recorded resource operation(s), 0 failed" in b4
    assert "added" not in result.output and "source: recorded" not in out.read_text("utf-8")
    assert "`resource: st-invoices`" not in b4


def test_teardown_destroys_everything_the_sessions_added() -> None:
    logcheck = (ROOT / "docs" / "runbooks" / "m4-log-path-check.md").read_text(encoding="utf-8")
    base = re.search(r"\*\*(\d+) to add, 0 to change, 0 to destroy\*\*", logcheck)
    monitoring = re.search(
        r"\*\*The plan must be (\d+) to add, 0 to change, 0 to destroy\*\*", TEXT
    )
    assert base and monitoring
    strikes, harden = 2, 2  # C1: the expiry and the marker; D3: the two grants
    total = int(base[1]) + int(monitoring[1]) + strikes - harden
    teardown = _session("Teardown")
    assert f"**{total} to destroy** with the defaults" in _flat(teardown)
    assert f"({base[1]} + {monitoring[1]} + {strikes} - {harden};" in _flat(teardown)
    # D3's git apply is never committed: undo it before switching back to main.
    assert "git restore lab/identities.tf lab/resources.tf" in teardown


def test_strike_help_names_s4_and_the_listkeys_d_steps() -> None:
    from typer.testing import CliRunner

    out = CliRunner().invoke(app, ["strike", "plan", "--help"], env={"COLUMNS": "200"}).output
    assert "S1,S2,S3,S4" in out and "D-1,...,D-7" in out


def test_emergency_cleanup_works_from_a_new_window() -> None:
    step1 = _section("### 1. Let the tool undo")
    assert "first, and set `$hash` again" in _flat(step1)
    assert ".plan_hash" in step1 and "strike-run.json" in step1


def test_report_back_asks_for_ids_to_be_replaced() -> None:
    report = _session("Report back")
    assert "Replace every GUID" in report and "m4-preflight.md" in report


# --- per-session copy-paste blocks ----------------------------------------------------

BLOCK_HEADING = re.compile(r"^#### ([A-DTE])(\d+)([a-z]?)\b(.*)$", re.M)
FENCE = re.compile(r"```powershell\n(.*?)```\n", re.S)
SESSION_ORDER = "ABCDTE"  # sessions A to D, Teardown, Emergency cleanup


def _blocks() -> list[tuple[str, str, str]]:
    """``(id, heading text after the id, code)`` for every PowerShell block, in order."""
    out = []
    for m in FENCE.finditer(TEXT):
        heads = list(BLOCK_HEADING.finditer(TEXT, 0, m.start()))
        assert heads, TEXT[m.start() : m.start() + 80]
        h = heads[-1]
        assert "```powershell" not in TEXT[h.end() : m.start()], f"{h[0]}: two blocks"
        out.append((f"{h[1]}{h[2]}{h[3]}", h[4], m[1]))
    return out


def test_every_block_has_one_id_and_an_expect_line_after_it() -> None:
    ids = [i for i, _, _ in _blocks()]
    assert len(ids) == len(BLOCKS)
    assert len(ids) == len(set(ids)), sorted(i for i in ids if ids.count(i) > 1)
    for m in FENCE.finditer(TEXT):
        after = TEXT[m.end() :].lstrip("\n")
        assert after.startswith("**Expect"), TEXT[m.start() : m.start() + 80]


def test_block_ids_run_in_order() -> None:
    keys = []
    for m in BLOCK_HEADING.finditer(TEXT):
        keys.append((SESSION_ORDER.index(m[1]), int(m[2]), m[3]))
    assert keys == sorted(keys), keys


def test_blocks_that_prompt_are_marked_alone_and_hold_one_line() -> None:
    for block_id, heading, code in _blocks():
        lines = [_code(ln) for ln in code.splitlines() if _code(ln)]
        prompts = any(PROMPTS.search(ln) or ln.startswith("az login --tenant") for ln in lines)
        assert prompts == ("· alone" in heading), block_id
        if prompts:
            assert len(lines) == 1, block_id


def test_each_session_starts_with_the_same_blocks() -> None:
    code = {i: c for i, _, c in _blocks()}
    assert code["A0a"].strip() == "az login --tenant <TENANT_ID>"
    for s in "BCD":
        assert code[f"{s}0a"] == code["A0a"]
        assert code[f"{s}0b"] == code["B0b"] and code[f"{s}0c"] == code["B0c"]
    assert code["B0b"].startswith(code["A0b"])  # B to D also read the lab's outputs
    last = [_code(ln) for ln in code["B0b"].splitlines() if _code(ln)][-1]
    assert last == "uv run fns scope check scope.lab.yaml"


def test_the_scope_is_checked_each_session_and_renewed_alone() -> None:
    variables = (ROOT / "lab" / "variables.tf").read_text(encoding="utf-8")
    days = re.search(r'variable "scope_valid_days" \{.*?default\s+=\s+(\d+)', variables, re.S)
    assert days is not None
    start = _flat(_section("## Start of every session"))
    assert f"valid for {days[1]} days from A2" in start
    assert "Never run 0c between a strike plan and its run" in start
    code = {i: c for i, _, c in _blocks()}
    for s in "BCD":
        assert "uv run fns scope check scope.lab.yaml" in code[f"{s}0b"]
        assert code[f"{s}0c"].strip() == (
            'terraform -chdir=lab apply "-replace=time_offset.scope_expiry"'
        )
    renew = _flat(_section("#### B0c"))
    assert "**2 to add, 0 to change, 2 to destroy**" in renew
    scope_tf = (ROOT / "lab" / "scope.tf").read_text(encoding="utf-8")
    assert '"-replace=time_offset.scope_expiry"' in scope_tf


def test_each_session_ends_with_what_to_paste_back() -> None:
    for heading in (
        "### A5. Paste back",
        "### B5. Paste back",
        "### C7. Paste back",
        "### D9. Paste back",
    ):
        assert heading in TEXT, heading
    report = _session("Report back")
    for anchor in (
        "#a5-paste-back-session-a",
        "#b5-paste-back-session-b",
        "#c7-paste-back-session-c",
        "#d9-paste-back-session-d",
    ):
        assert anchor in report, anchor


def test_d7d_adds_the_scout_preflight_line_once_to_an_old_scope(tmp_path: Path) -> None:
    """D7d's one-liner, run on a scope rendered before the fix: one line, idempotent."""
    import subprocess
    import sys

    from fns.models.scope import parse_scope
    from fns.probes.data_read import METADATA_READ
    from tests.factories import NOW
    from tests.test_lab import STRIKE_IF, _render_template, _scope_tf_operations

    (line,) = [c for c in COMMANDS if c.startswith('uv run python -I -c "import pathlib,re;')]
    code = line.removeprefix('uv run python -I -c "').removesuffix('"')
    template = (ROOT / "lab" / "scope.lab.yaml.tftpl").read_text(encoding="utf-8")
    fixed = f"    - {METADATA_READ}\n"
    assert template.count(fixed) == 1  # the scout's; prove's comes from its loop
    old_template = template.replace(fixed, "")
    old = _render_template(STRIKE_IF.sub("", old_template), _scope_tf_operations())
    assert METADATA_READ not in parse_scope(old, now=NOW).allowed_operations["scout"]
    scope = tmp_path / "scope.lab.yaml"
    scope.write_text(old, encoding="utf-8", newline="\n")
    outs = []
    for _ in range(2):
        r = subprocess.run(  # noqa: S603 - our own interpreter on our own runbook text
            [sys.executable, "-I", "-c", code], cwd=tmp_path, capture_output=True, text=True
        )
        assert r.returncode == 0, r.stderr
        outs.append(r.stdout.strip())
    assert outs == ["scout line: added", "scout line: already there"]
    text = scope.read_text(encoding="utf-8")
    assert text.count(fixed) == 2 and len(text.splitlines()) == len(old.splitlines()) + 1
    m = parse_scope(text, now=NOW)
    assert METADATA_READ in m.allowed_operations["scout"]
    assert set(m.allowed_operations["prove"]) == set(
        parse_scope(old, now=NOW).allowed_operations["prove"]
    )
