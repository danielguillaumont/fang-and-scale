"""v0.1 release prep: the release workflow, version metadata, changelog, install path.

Nothing here tags or publishes. The checks keep the workflow to what was asked:
it runs only on a ``v*`` tag, refuses a tag that disagrees with the package
version and changelog, builds and writes an SBOM, attests the build provenance of
every release file (approved 2026-11-27), and makes a *draft* release that a
person publishes. It never uploads to PyPI.
"""

from __future__ import annotations

import importlib.util
import re
import shlex
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from fns import __version__
from fns.cli import app
from tests.test_runbook_m4_live import _resolve

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
RELEASE = WORKFLOWS / "release.yml"
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
VERSION: str = PYPROJECT["project"]["version"]
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
QUICKSTART = (ROOT / "docs" / "QUICKSTART.md").read_text(encoding="utf-8")
runner = CliRunner()

_spec = importlib.util.spec_from_file_location(
    "release_check", ROOT / "scripts" / "release_check.py"
)
assert _spec is not None and _spec.loader is not None
release_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release_check)


def _workflow() -> dict[Any, Any]:
    data: dict[Any, Any] = yaml.safe_load(RELEASE.read_text(encoding="utf-8"))
    return data


JOBS = ("build", "attest", "draft")
"""In order: each job needs the one before it."""


def _job(name: str) -> dict[str, Any]:
    job: dict[str, Any] = _workflow()["jobs"][name]
    return job


def _steps() -> list[dict[str, Any]]:
    """Every step, in run order (the jobs run one after another)."""
    assert tuple(_workflow()["jobs"]) == JOBS
    return [s for name in JOBS for s in _job(name)["steps"]]


def _run_text() -> str:
    return "\n".join(str(s.get("run", "")) for s in _steps())


# --- the workflow ---------------------------------------------------------------------


def test_it_runs_only_on_a_version_tag() -> None:
    on = _workflow()[True]  # YAML 1.1 reads the key `on` as True
    assert on == {"push": {"tags": ["v*"]}}


ATTEST = "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8"
UPLOAD = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
DOWNLOAD = "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333"
NEW_PINS = {ATTEST: "v4.2.2", DOWNLOAD: "v8.0.2"}
"""Pins used only here, each with its version comment."""


def test_permissions_are_read_only_except_the_draft_and_the_attestation() -> None:
    wf = _workflow()
    assert wf["permissions"] == {"contents": "read"}
    assert {name: _job(name)["permissions"] for name in JOBS} == {
        "build": {"contents": "read"},
        "attest": {"contents": "read", "id-token": "write", "attestations": "write"},
        "draft": {"contents": "write"},
    }
    assert [_job(name).get("needs") for name in JOBS] == [None, "build", "attest"]


def test_only_the_attestation_step_can_mint_a_signing_token() -> None:
    """id-token: write is per job, so the attest job runs two pinned actions and
    nothing else: no shell step, no checkout, no container, no environment."""
    attest = _job("attest")
    assert [s.get("uses") for s in attest["steps"]] == [DOWNLOAD, ATTEST]
    assert all("run" not in s and "env" not in s for s in attest["steps"])
    assert set(attest) == {"name", "needs", "runs-on", "permissions", "steps"}
    download, step = attest["steps"]
    assert download["with"] == {"name": "release-files", "path": "dist"}
    assert step["with"] == {"subject-path": "dist/*"}
    # The full check, the build and the draft run where no token can be minted.
    assert "poe check" in "\n".join(str(s.get("run", "")) for s in _job("build")["steps"])
    assert _job("draft")["steps"][0]["uses"] == DOWNLOAD


def test_every_action_is_pinned_like_the_other_workflows() -> None:
    uses = [s["uses"] for s in _steps() if "uses" in s]
    assert uses
    others = "\n".join(
        p.read_text(encoding="utf-8") for p in WORKFLOWS.glob("*.yml") if p != RELEASE
    )
    text = RELEASE.read_text(encoding="utf-8")
    for u in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u), u
        if u in NEW_PINS:
            assert f"{u} # {NEW_PINS[u]}" in text, u
            continue
        assert u in others, f"{u} is pinned nowhere else; reuse an existing pin"
    for s in _steps():
        if s.get("uses", "").startswith("actions/checkout@"):
            assert s["with"]["persist-credentials"] is False


def test_it_checks_builds_writes_an_sbom_and_drafts_only() -> None:
    text = _run_text()
    order = [
        "scripts/release_check.py",
        "uv sync --locked",
        "poe check",
        "uv build",
        "--format cyclonedx1.5",
        "SHA256SUMS",
        "gh release create",
    ]
    positions = [text.index(needle) for needle in order]
    assert positions == sorted(positions)
    names = [s.get("name", "") for s in _steps()]
    attest = next(s for s in _steps() if s.get("uses") == ATTEST)
    assert attest["with"] == {"subject-path": "dist/*"}  # wheel, sdist, SBOM and SHA256SUMS
    assert names.index("Checksums") < names.index(attest["name"]) < names.index("Draft release")
    upload = next(s for s in _steps() if s.get("uses") == UPLOAD)
    assert names.index("Checksums") < names.index(upload["name"])
    assert upload["with"]["path"] == "dist/" and upload["with"]["if-no-files-found"] == "error"
    assert "--draft" in text and "--verify-tag" in text
    for publish in ("uv publish", "twine", "pypa/gh-action-pypi-publish", "--latest"):
        assert publish not in RELEASE.read_text(encoding="utf-8"), publish


def test_the_tag_is_passed_through_the_environment_not_inline() -> None:
    for s in _steps():
        assert "${{" not in str(s.get("run", "")), s.get("name")


# --- version, changelog, lock ---------------------------------------------------------


def test_the_installed_version_is_the_package_version() -> None:
    assert __version__ == VERSION == "0.3.0"
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0 and f"fns {VERSION}" in result.output


def test_version_changelog_and_lock_agree() -> None:
    assert release_check.problems(None) == []


def test_the_release_is_dated_and_ready_to_tag() -> None:
    # The date goes in right before the tag (0.3.0: 2026-11-28); the tag is Daniel's.
    assert re.search(rf"^## \[{re.escape(VERSION)}\] - \d{{4}}-\d{{2}}-\d{{2}}$", CHANGELOG, re.M)
    assert release_check.problems(f"v{VERSION}") == []
    assert any("does not match" in p for p in release_check.problems("v9.9.9"))


def test_tagging_needs_the_release_date_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("pyproject.toml", "uv.lock"):
        (tmp_path / name).write_bytes((ROOT / name).read_bytes())
    undated = re.sub(
        rf"^## \[{re.escape(VERSION)}\] - .+$",
        f"## [{VERSION}] - not tagged yet",
        CHANGELOG,
        count=1,
        flags=re.M,
    )
    (tmp_path / "CHANGELOG.md").write_text(undated, encoding="utf-8")
    monkeypatch.setattr(release_check, "ROOT", tmp_path)
    assert release_check.problems(f"v{VERSION}") == [
        f"CHANGELOG.md's [{VERSION}] section needs its release date, not 'not tagged yet'"
    ]
    assert release_check.problems(None) == []  # the no-tag check still passes undated


def _section(version: str) -> str:
    start = CHANGELOG.index(f"## [{version}]")
    nxt = CHANGELOG.find("\n## [", start + 1)
    return CHANGELOG[start : nxt if nxt != -1 else len(CHANGELOG)]


def test_the_changelog_says_what_did_not_run_live() -> None:
    for version in ("0.2.0", "0.1.0"):
        section = _section(version)
        assert f"### Not in {version}" in section, version
        for needed in ("have not run live", "S4", "`harden --apply` is not built", "Not published"):
            assert needed in section, (version, needed)
    assert "Conditional access is not collected" in _section("0.2.0")
    # 0.3.0: M4 (S4 included) ran live; what is left is the backlog and the test-only relabel.
    section = " ".join(_section(VERSION).split())
    assert f"### Not in {VERSION}" in section
    for needed in (
        "have not run live",
        "live-validation-backlog.md",
        "LV-15",
        "in memory, in a test only",
        "Incident grouping",
        "Conditional access is not collected",
        "`harden --apply` is not built",
        "Not published",
    ):
        assert needed in section, needed
    for attribution in ("Co-Authored-By", "Generated with", "Claude", "AI-generated"):
        assert attribution not in CHANGELOG


LAST_PR_IN_0_1_0 = 86
"""v0.1.0 was tagged on #86's merge commit (2026-11-27)."""
LAST_PR_IN_0_2_0 = 107
"""#107 prepared v0.2.0 (2026-11-28); the tag went on its merge commit on ``main``."""
LAST_PR_IN_0_3_0 = 123
"""#123 prepares v0.3.0 (2026-11-28); the tag goes on its merge commit on ``main``."""


def _entries(section: str) -> list[str]:
    return [e for e in re.split(r"\n(?=- )", section) if e.startswith("- ")]


def _prs(entry: str) -> list[int]:
    return [int(n) for n in re.findall(r"#(\d+)", entry)]


def test_everything_built_is_in_the_release_the_tag_ships() -> None:
    """Approved 2026-11-27 (0.1.0), decided 2026-11-28 (0.2.0, 0.3.0): the tag goes on
    ``main``, so a release folds in every PR since the one before it, and
    "Unreleased" holds only what merged after the newest tag."""
    unreleased = CHANGELOG[CHANGELOG.index("## [Unreleased]") : CHANGELOG.index(f"## [{VERSION}]")]
    for entry in _entries(unreleased):
        assert min(_prs(entry), default=0) > LAST_PR_IN_0_3_0, entry
    for version, after, last in (
        (VERSION, LAST_PR_IN_0_2_0, LAST_PR_IN_0_3_0),
        ("0.2.0", LAST_PR_IN_0_1_0, LAST_PR_IN_0_2_0),
    ):
        entries = _entries(_section(version).split("### Not in")[0])
        assert entries, version
        for entry in entries:
            prs = _prs(entry)
            assert prs and min(prs) > after and max(prs) <= last, (version, entry)
    cited = {n for e in _entries(_section(VERSION).split("### Not in")[0]) for n in _prs(e)}
    assert cited == set(range(LAST_PR_IN_0_2_0 + 1, LAST_PR_IN_0_3_0 + 1))  # every PR folded in
    section = _section("0.1.0")
    for needed in ("option B", "D-6 and D-7", "accepted_inconclusive", "in its own job"):
        assert needed in section, needed


def test_poe_has_the_release_tasks() -> None:
    tasks = PYPROJECT["tool"]["poe"]["tasks"]
    assert "release_check.py" in tasks["release-check"]["cmd"]
    assert "--format cyclonedx1.5" in tasks["sbom"]["cmd"]
    assert "--format cyclonedx1.5 --no-dev --all-extras" in _run_text()


# --- the install path -----------------------------------------------------------------


def test_the_quickstart_commands_exist() -> None:
    lines = [
        re.sub(r"\s+#\s.*$", "", ln).strip()
        for block in re.findall(r"```\n(.*?)```", QUICKSTART, re.S)
        for ln in block.splitlines()
    ]
    fns = [ln.removeprefix("uv run ") for ln in lines if re.match(r"(uv run )?fns ", ln)]
    assert len(fns) >= 9
    for line in fns:
        argv = shlex.split(line.removeprefix("fns "), posix=False)
        cmd, rest = _resolve(argv)
        known = {o for p in cmd.params for o in getattr(p, "opts", [])} | {"--version"}
        for flag in (a for a in rest if a.startswith("--")):
            assert flag in known, (line, flag)


def test_the_install_commands_pin_the_supported_python() -> None:
    assert PYPROJECT["project"]["requires-python"] == ">=3.12,<3.13"
    installs = [ln for ln in QUICKSTART.splitlines() if re.match(r"(pipx|uv tool) install", ln)]
    assert len(installs) == 2
    for ln in installs:
        assert "--python 3.12" in ln and f"@v{VERSION}" in ln
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "docs/QUICKSTART.md" in readme and "--python 3.12" in readme


@pytest.mark.parametrize("command", ["scout", "contain", "prove", "report"])
def test_bundled_replays_the_packaged_set_outside_a_checkout(
    command: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["demo", command, "--bundled", "--out", str(tmp_path / "o")])
    assert result.exit_code in {0, 1}, result.output  # contain and prove: the demo contract fails
    lines = [ln for ln in result.output.splitlines() if ln.strip()]
    assert lines and all(ln.startswith("FIXTURE") for ln in lines)
    assert lines[0].endswith("replaying the bundled hand-written demo set (not a recorded lab run)")


def test_without_bundled_nothing_changes_outside_a_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["demo", "contain"])
    assert result.exit_code == 2 and "or --bundled" in result.output
    missing = runner.invoke(app, ["demo", "contain", "--fixture", "fixtures/nope"])
    assert missing.exit_code == 2 and "no fixture set at fixtures/nope" in missing.output


def test_bundled_and_fixture_together_are_a_usage_error(tmp_path: Path) -> None:
    result = runner.invoke(app, ["demo", "contain", "--bundled", "--fixture", str(tmp_path)])
    assert result.exit_code == 2 and "not both" in result.output
