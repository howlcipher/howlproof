"""Test runs in parallel share one machine: its fixed ports, and its browser."""

import fcntl
import os
import subprocess
import tempfile
from pathlib import Path

import pytest

from howlproof.evaluators.web import BROWSER_PROBE

#: The fixture applications declare fixed ports, 8731 and 8732.
USES_FIXED_PORTS = {"test_cli", "test_evaluators", "test_handoff"}


@pytest.fixture(scope="module", autouse=True)
def fixed_ports(request):
    """One module at a time, also across processes, may start a fixture application."""
    if request.module.__name__.rpartition(".")[2] not in USES_FIXED_PORTS:
        yield
        return
    path = Path(tempfile.gettempdir()) / f"howlproof-fixture-ports-{os.getuid()}.lock"
    with path.open("w") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def pytest_terminal_summary(terminalreporter):
    """A missing browser fails the browser tests on purpose. This says why."""
    if not terminalreporter.stats.get("failed"):
        return
    probe = subprocess.run(BROWSER_PROBE, capture_output=True, text=True, check=False, timeout=60)
    if probe.returncode:
        terminalreporter.write_line(f"browser: {probe.stderr.strip()[:200]}")
