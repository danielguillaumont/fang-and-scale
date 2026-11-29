"""CLAUDE.md rule 6: no real tenant identifiers or secrets in any fixture.

Scans every file under both fixture roots (recorded lab runs in ``fixtures/``
and the bundled demo in ``src/fns/fixtures/data/``) plus test data.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from fns.fixtures.sanitize import EMAIL_RE, GUID_RE, JWT_RE, PLACEHOLDER_RE, SAFE_EMAIL_SUFFIX
from fns.fixtures.wellknown import WELL_KNOWN_GUIDS

ROOT = Path(__file__).resolve().parents[2]
SCANNED = [
    ROOT / "fixtures",
    ROOT / "src" / "fns" / "fixtures" / "data",
    ROOT / "contracts",
    ROOT / "detections",
    ROOT / "docs" / "scenarios",
]
SCANNED_FILES = [ROOT / "scope.example.yaml"]
SECRET_KEY_RE = re.compile(
    r'"(secretText|clientSecret|client_secret|password|access_token|refresh_token)"\s*:\s*"(?!REDACTED)'
)
STRIKE_WRITE_KEYS = (
    r"(?:S1/list-keys|S2/vault-tag|S3/add-password|S4/token|S4/assign"
    r"|D-[1-3]/add-password|D-[45]/add-owner|D-[67]/list-keys)"
)
"""Every write key the strike engine plans, exactly (``fns.strike.strikes``). They are
the ``key`` field of a strike ``plan.json`` and ``strike-run.json``, not credentials.
A new strike must be added here deliberately: see
``test_every_write_key_the_strike_engine_plans_is_allowlisted``."""
CREDENTIAL_FIELD_RE = re.compile(
    r'"(?:(?:customKeyIdentifier|hint)"\s*:\s*"(?!REDACTED")'
    rf'|key"\s*:\s*"(?!REDACTED"|{STRIKE_WRITE_KEYS}"))'
)
"""Fields of a Graph keyCredential/passwordCredential the recorder redacts
(``fns.fixtures.sanitize.REDACT_KEYS``). The lab scope reads credential metadata
since 2026-11-28, so M4 session A's A4b relies on this scan (LV-1).

``key`` may also be a whole strike write key from :data:`STRIKE_WRITE_KEYS`, and
nothing else (Daniel's decision, 2026-11-28). ``hint`` and ``customKeyIdentifier``
are unchanged."""


def _files() -> list[Path]:
    out = list(SCANNED_FILES)
    for root in SCANNED:
        out.extend(p for p in root.rglob("*") if p.is_file() and p.name != "_idmap.json")
    return sorted(out)


FILES = _files()


def test_scan_covers_the_demo_fixture() -> None:
    names = {p.name for p in FILES}
    assert {"exchanges.json", "manifest.json", "scope.yaml"} <= names


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_fixture_file_has_no_real_identifiers(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    bad_guids = sorted(
        {
            g
            for g in GUID_RE.findall(text)
            if g.lower() not in WELL_KNOWN_GUIDS and not PLACEHOLDER_RE.match(g.lower())
        }
    )
    assert bad_guids == [], f"non-placeholder GUIDs: {bad_guids}"
    emails = [e for e in EMAIL_RE.findall(text) if not e.lower().endswith(SAFE_EMAIL_SUFFIX)]
    assert emails == []
    assert "onmicrosoft.com" not in text.lower()
    assert not JWT_RE.search(text)
    assert not SECRET_KEY_RE.search(text)
    assert not CREDENTIAL_FIELD_RE.search(text)


def test_the_credential_field_scan_catches_an_unredacted_value() -> None:
    from fns.fixtures.sanitize import REDACT_KEYS

    assert {"key", "customKeyIdentifier", "hint"} <= REDACT_KEYS
    for field in ("key", "customKeyIdentifier", "hint"):
        assert CREDENTIAL_FIELD_RE.search(f'{{"{field}": "MIIC"}}'), field
        assert not CREDENTIAL_FIELD_RE.search(f'{{"{field}": "REDACTED"}}'), field
        assert not CREDENTIAL_FIELD_RE.search(f'{{"{field}": null}}'), field
    assert CREDENTIAL_FIELD_RE.search('{"hint": "REDACTEDabc"}')


ENGINE_WRITE_KEYS = frozenset(
    {
        "S1/list-keys",
        "S2/vault-tag",
        "S3/add-password",
        "S4/token",
        "S4/assign",
        "D-1/add-password",
        "D-2/add-password",
        "D-3/add-password",
        "D-4/add-owner",
        "D-5/add-owner",
        "D-6/list-keys",
        "D-7/list-keys",
    }
)


def test_only_an_exact_strike_write_key_is_not_a_credential() -> None:
    for key in sorted(ENGINE_WRITE_KEYS):
        assert re.fullmatch(STRIKE_WRITE_KEYS, key), key
        assert not CREDENTIAL_FIELD_RE.search(f'{{"key": "{key}"}}'), key
    for value in (
        "D-1/MIICxjCCAa4gAwIBAgIQ",  # base64 after a valid strike prefix
        "S5/abc",  # not a strike
        "D-8/list-keys",
        "D-1/add-password/MIIC",  # a valid key with more after it
        "D-1/add-passwordMIIC",
        "D-1/abcdef0123456789",  # a valid prefix, a random lowercase suffix
        "D-4/add-password",  # a real action, not that strike's
        "D-1/add-owner",
        "S4/list-keys",
        "x D-1/add-password",
    ):
        assert CREDENTIAL_FIELD_RE.search(f'{{"key": "{value}"}}'), value
    for field in ("hint", "customKeyIdentifier"):  # unchanged: no allowlist
        assert CREDENTIAL_FIELD_RE.search(f'{{"{field}": "D-1/add-password"}}'), field


def test_every_write_key_the_strike_engine_plans_is_allowlisted() -> None:
    """Plans every strike the engine knows on the fake lab (D-steps after harden). A new
    strike, or a renamed write, fails here until :data:`STRIKE_WRITE_KEYS` and
    :data:`ENGINE_WRITE_KEYS` are updated on purpose."""
    from typing import get_args

    from fns.strike.plan import AFTER_HARDEN, BEFORE_HARDEN, StrikeId
    from fns.strike.strikes import build_plan
    from tests.factories import NOW
    from tests.scope.writekit import TARGETS_D7, strike_dict
    from tests.strike.faketenant import SCOPE_SHA, Lab, manifest

    assert set(get_args(StrikeId)) == {*BEFORE_HARDEN, *AFTER_HARDEN}
    before = Lab()
    hardened = Lab(m=manifest(strike=strike_dict(targets=TARGETS_D7)))
    hardened.tenant.hardened = True
    keys: set[str] = set()
    for lab, strikes in ((before, BEFORE_HARDEN), (hardened, AFTER_HARDEN)):
        plan = build_plan(strikes, lab.m, SCOPE_SHA, lab.reader(), NOW, run_id="202611281200-scan")
        assert set(plan.strikes) == set(strikes)
        keys |= {w.key for w in plan.writes}
    assert keys == ENGINE_WRITE_KEYS
    assert all(re.fullmatch(STRIKE_WRITE_KEYS, k) for k in keys)


def test_idmap_files_are_gitignored() -> None:
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "**/_idmap.json" in gitignore.splitlines()
