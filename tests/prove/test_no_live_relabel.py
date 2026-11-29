"""The in-memory LIVE relabel stays test-only (Daniel's review, 2026-11-28).

``tests/fixtures/test_lab_run_5.py`` relabels a FIXTURE replay's verifier inputs LIVE
in memory, to check option B on the real recording. Product code must never do
that: FIXTURE evidence is never LIVE evidence (CLAUDE.md rule 4, option B's "FIXTURE
never counts"). This scans every module under ``src/fns`` and fails on:

- a function or variable named like the relabel helper (``relabel``, ``as_live``);
- a ``model_copy(update=...)`` that sets ``mode`` (a copy never changes its mode);
- a dict literal mapping ``"mode"`` to ``"LIVE"`` (e.g. ``{**x.model_dump(), "mode":
  "LIVE"}``, then validated);
- ``mode="LIVE"`` passed anywhere but where LIVE evidence starts from real calls: the
  scout's ``Collector`` and live prove's ``RoutedProbe``;
- an import of test code.

The one mode change product code makes is a downgrade, LIVE to FIXTURE
(``fns.prove.run``: fixture probe results make the whole run FIXTURE); it is
allowed. A new place that creates LIVE evidence must be added to ``ORIGINS`` on
purpose.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "fns"
ORIGINS = frozenset({("scout.py", "Collector"), ("prove/live.py", "RoutedProbe")})
"""(module under ``src/fns``, callee) where ``mode="LIVE"`` starts from real calls."""
RELABEL_NAME = re.compile(r"relabel|as_live", re.IGNORECASE)


def _callee(call: ast.Call) -> str:
    f = call.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""


def _is_live(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value == "LIVE"


def _sets_mode(node: ast.AST) -> bool:
    return isinstance(node, ast.Dict) and any(
        isinstance(k, ast.Constant) and k.value == "mode" for k in node.keys
    )


def problems(source: str, where: str) -> list[str]:
    out: list[str] = []
    for node in ast.walk(ast.parse(source)):
        line = f"{where}:{getattr(node, 'lineno', '?')}"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if RELABEL_NAME.search(node.name):
                out.append(f"{line}: a relabel helper ({node.name})")
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            if RELABEL_NAME.search(node.id):
                out.append(f"{line}: a relabel name ({node.id})")
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values, strict=True):
                if isinstance(k, ast.Constant) and k.value == "mode" and _is_live(v):
                    out.append(f'{line}: "mode": "LIVE" in a dict')
        elif isinstance(node, ast.Call):
            name = _callee(node)
            for kw in node.keywords:
                if name == "model_copy" and kw.arg == "update" and _sets_mode(kw.value):
                    out.append(f"{line}: model_copy changes mode")
                if kw.arg == "mode" and _is_live(kw.value) and (where, name) not in ORIGINS:
                    out.append(f'{line}: mode="LIVE" passed to {name or "a call"}')
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
            module = (node.module or "") if isinstance(node, ast.ImportFrom) else ""
            if any(n == "tests" or n.startswith("tests.") for n in [*names, module]):
                out.append(f"{line}: imports test code")
    return out


def test_no_product_module_relabels_evidence_live() -> None:
    files = sorted(SRC.rglob("*.py"))
    assert len(files) > 50  # the scan really covers the package
    found = [
        p
        for path in files
        for p in problems(path.read_text(encoding="utf-8"), path.relative_to(SRC).as_posix())
    ]
    assert found == []


def test_the_live_origins_are_still_there() -> None:
    """If an origin moves, ``ORIGINS`` must follow it, not silently allow nothing."""
    for module, callee in sorted(ORIGINS):
        tree = ast.parse((SRC / module).read_text(encoding="utf-8"))
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and _callee(n) == callee]
        assert any(kw.arg == "mode" and _is_live(kw.value) for c in calls for kw in c.keywords), (
            module,
            callee,
        )


def test_the_scan_catches_the_test_only_relabel() -> None:
    """The helper ``test_lab_run_5.py`` uses would fail this scan in product code."""
    helper = (ROOT / "tests" / "fixtures" / "test_lab_run_5.py").read_text(encoding="utf-8")
    found = problems(helper, "tests/fixtures/test_lab_run_5.py")
    assert any("relabel helper (_relabelled)" in p for p in found)
    assert any("relabel helper (_as_live)" in p for p in found)
    assert any("model_copy changes mode" in p for p in found)


def test_each_relabel_form_is_caught() -> None:
    for code, why in (
        ('o.model_copy(update={"mode": "LIVE"})', "model_copy changes mode"),
        ('o.model_copy(update={"mode": m})', "model_copy changes mode"),
        ('Obs.model_validate({**o.model_dump(), "mode": "LIVE"})', '"mode": "LIVE" in a dict'),
        ('StrikeObservation(mode="LIVE", **f)', 'mode="LIVE" passed to StrikeObservation'),
        ('Collector(mode="LIVE")', 'mode="LIVE" passed to Collector'),  # only in scout.py
        ("def make_live(o): ...\nrelabelled = 1", "a relabel name (relabelled)"),
        ("def as_live(o): ...", "a relabel helper (as_live)"),
        ("from tests.fixtures import test_lab_run_5", "imports test code"),
        ("import tests.factories", "imports test code"),
    ):
        assert any(why in p for p in problems(code, "x.py")), code


def test_the_fixture_downgrade_is_allowed() -> None:
    code = 'aset = AssertionSet.model_validate({**aset.model_dump(), "mode": "FIXTURE"})'
    assert problems(code, "prove/run.py") == []
    assert problems('Collector(mode="LIVE")', "scout.py") == []
