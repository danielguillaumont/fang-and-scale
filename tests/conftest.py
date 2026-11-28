"""Shared test configuration.

Hypothesis profiles: ``dev`` (default) for fast local runs, ``ci`` for deeper
search. Select with ``HYPOTHESIS_PROFILE=ci``. Deadlines are off because
Windows runners have noisy timing.

Two guards against a hang (the strike retries wait up to 120 s each live):

- no test may sleep for real between strike retries: ``fns.strike.lag.real_sleep``
  raises. A test passes the lab's fake clock and ``Lab.sleep``, which only
  advances it;
- a test that runs past its time limit (``FNS_TEST_TIMEOUT`` seconds, default
  300; 30 under ``tests/strike``) is interrupted, and pytest stops with its
  traceback, instead of blocking. ``pytest-timeout`` is not a dependency, so this
  uses the standard library (a timer thread, ``faulthandler`` as the backstop).
"""

from __future__ import annotations

import _thread
import faulthandler
import os
import sys
import threading
from collections.abc import Iterator

import pytest
from hypothesis import HealthCheck, settings

from fns.journal import sqlite as journal_sqlite
from fns.strike import lag

settings.register_profile("dev", max_examples=100, deadline=None)
settings.register_profile(
    "ci",
    max_examples=1000,
    deadline=None,
    print_blob=True,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "dev"))


@pytest.fixture(scope="session", autouse=True)
def _journals_without_fsync() -> Iterator[None]:
    """In-process test journals skip fsync (``PRAGMA synchronous = OFF``).

    The product always uses FULL (``tests/journal/test_durability.py``). No test can
    observe an fsync, and on Windows the commits were most of the suite's time.
    Set ``FNS_TEST_JOURNAL_FSYNC=1`` to run the suite with FULL.
    """
    if os.environ.get("FNS_TEST_JOURNAL_FSYNC") == "1":
        yield
        return
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(journal_sqlite, "SYNCHRONOUS", "OFF")
        yield


STRIKE_TEST_TIMEOUT = 30.0


@pytest.fixture(autouse=True)
def _no_real_strike_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(seconds: float) -> None:
        raise AssertionError(
            f"a strike retry tried to sleep {seconds}s for real: "
            "pass the lab's fake clock and Lab.sleep"
        )

    monkeypatch.setattr(lag, "real_sleep", refuse)


@pytest.fixture(autouse=True)
def _time_limit(request: pytest.FixtureRequest) -> Iterator[None]:
    """Past the limit, interrupt the test (pytest prints where it was); if even
    that does not stop it, the faulthandler ends the process 30 s later."""
    limit = float(os.environ.get("FNS_TEST_TIMEOUT", "300"))
    if "strike" in request.node.path.parts:
        limit = min(limit, STRIKE_TEST_TIMEOUT)

    def interrupt() -> None:
        msg = f"{request.node.nodeid} ran past {limit:.0f}s: interrupted"
        print(msg, file=sys.__stderr__)
        _thread.interrupt_main()

    watchdog = threading.Timer(limit, interrupt)
    watchdog.daemon = True
    watchdog.start()
    faulthandler.dump_traceback_later(limit + 30, exit=True, file=sys.__stderr__ or sys.stderr)
    try:
        yield
    finally:
        watchdog.cancel()
        faulthandler.cancel_dump_traceback_later()
