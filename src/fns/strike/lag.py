"""Replication lag in Entra: retry limits, and the error codes a strike records.

M4 session C (FINDINGS 2026-11-28) ran S3 and S4 against a password Entra had
just created: the token endpoint refused it (401), ``removePassword`` refused it
(400), and the scout's read-back did not list it, so verification called the app
"as before" while the password was still there. The likely cause is replication
lag on a brand-new credential. Three places now wait for it, each with a fixed
limit (DECISIONS 2026-11-28, approved 2026-11-28):

- S4's token request, only on :data:`TOKEN_RETRY_AADSTS` and never past the plan's
  expiry (:data:`TOKEN_RETRY`);
- S3's undo, ``removePassword``, on 400 or 404 (:data:`UNDO_RETRY`);
- S4's undo, the escalated ``DELETE`` of its assignment, on 403 or 404, with the
  token still held in memory (:data:`UNDO_RETRY`, :data:`ASSIGN_UNDO_RETRY_STATUSES`);
- verification of the objects a strike created: a password's ``keyId`` and S4's
  assignment ``id`` (:data:`VERIFY_RETRY`).

Nothing here sleeps by itself. The engine takes a ``clock`` and a ``sleep``: live,
the system clock and :func:`real_sleep`; with a frozen clock (tests, fixture
replays) the default sleep only advances that clock. ``tests/conftest.py``
replaces :func:`real_sleep` with one that fails, so no test can wait for real.

:func:`error_info` reads the error code out of an answer: Graph and ARM's
``error.code``, the token endpoint's ``error`` and its first ``error_codes``
entry (the AADSTS number). Codes only: never a message, a body or a secret.
"""

from __future__ import annotations

import re
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any, Final


@dataclass(frozen=True, slots=True)
class Retry:
    """Wait ``interval`` seconds between attempts, ``limit`` seconds in all."""

    interval: float
    limit: float

    def waits(self) -> Iterator[float]:
        """The waits, in order; none unless both ``interval`` and ``limit`` are
        positive (a zero interval would otherwise never end)."""
        if self.interval <= 0 or self.limit <= 0:
            return
        waited = 0.0
        while waited + self.interval <= self.limit:
            waited += self.interval
            yield self.interval

    @property
    def attempts(self) -> int:
        """The most attempts it allows: the first one, then one after each wait."""
        return 1 + sum(1 for _ in self.waits())


def real_sleep(seconds: float) -> None:
    """The live wait between retries. The engine looks it up at call time."""
    time.sleep(seconds)


TOKEN_RETRY: Final = Retry(interval=10.0, limit=120.0)
UNDO_RETRY: Final = Retry(interval=10.0, limit=120.0)
VERIFY_RETRY: Final = Retry(interval=10.0, limit=120.0)

TOKEN_RETRY_AADSTS: Final = frozenset({7000215})
"""AADSTS7000215, "Invalid client secret provided": what a password Entra has not
replicated yet gets. Any other code (expired secret, disabled app, consent) won't
change with time, so it is not retried."""
UNDO_RETRY_STATUSES: Final = frozenset({400, 404})
"""``removePassword`` on a keyId the answering replica can't see yet."""
ASSIGN_UNDO_RETRY_STATUSES: Final = frozenset({403, 404})
"""S4's ``DELETE .../appRoleAssignedTo/{id}`` as the escalated identity, one second
after its own 201: M4 session C's re-run got 403 ``Authorization_RequestDenied``
with a token holding ``AppRoleAssignment.ReadWrite.All``, which Microsoft Learn
documents as enough (FINDINGS 2026-11-28). Likely lag on the new assignment, not
confirmed. A 401 (an expired or refused token) is not retried: it won't change."""

_CODE: Final = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_AADSTS: Final = re.compile(r"^AADSTS(\d{1,9})\b")


def error_info(body: Mapping[str, Any]) -> tuple[str | None, int | None]:
    """``(error code, AADSTS number)`` from an error answer, or ``None`` for each."""
    err = body.get("error")
    raw = err.get("code") if isinstance(err, Mapping) else err
    code = raw if isinstance(raw, str) and _CODE.fullmatch(raw) else None
    aadsts: int | None = None
    codes = body.get("error_codes")
    first = codes[0] if isinstance(codes, list) and codes else None
    if isinstance(first, int) and not isinstance(first, bool) and first >= 0:
        aadsts = first
    else:
        desc = body.get("error_description")
        m = _AADSTS.match(desc) if isinstance(desc, str) else None
        aadsts = int(m[1]) if m else None
    return code, aadsts


@dataclass(frozen=True, slots=True)
class CallError:
    """One non-2xx (or unanswered) call: what ``strike-run.json`` records."""

    call: str
    """``write``, ``token``, ``undo`` or ``read``."""
    attempt: int
    status: int | None
    error_code: str | None = None
    aadsts: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "call": self.call,
            "attempt": self.attempt,
            "status": self.status,
            "error_code": self.error_code,
            "aadsts": self.aadsts,
        }
