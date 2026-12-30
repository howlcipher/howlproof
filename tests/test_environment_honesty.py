"""What could not run is named with its cause: a browser that is missing, a service that ended."""

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from howlproof.evaluators.web import BROWSER_PROBE
from howlproof.evidence import environment_probe

CLEAN = Path(__file__).parent / "fixtures" / "clean_app"


def test_doctor_does_not_call_a_browser_available_that_cannot_start(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "howlproof.cli", "doctor"],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "PLAYWRIGHT_BROWSERS_PATH": str(tmp_path)},
    )
    row = json.loads(result.stdout)["tools"]["playwright"]
    assert row["available"] is False
    assert "playwright install chromium" in row["reason"]


def test_a_browser_that_starts_is_available():
    row = environment_probe({"playwright": BROWSER_PROBE})["tools"]["playwright"]
    assert row["available"] is True, row["reason"]
    assert row["version"].startswith("chromium ")


@pytest.mark.parametrize(
    "start, cause",
    [
        ("import sys; sys.exit('no database')", "no database"),
        ("raise OSError(98, 'Address already in use')", "Address already in use"),
    ],
)
def test_a_service_that_ends_before_it_answers_is_reported_with_its_cause(tmp_path, start, cause):
    from types import SimpleNamespace

    from howlproof.service import ServiceRunner

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    config = SimpleNamespace(
        start=[sys.executable, "-c", start],
        base_url=f"http://127.0.0.1:{port}",
        ready_path="/",
        ready_method="GET",
        ready_timeout_seconds=20,
        workdir=".",
        seed=None,
    )
    context = SimpleNamespace(
        config=SimpleNamespace(service=config),
        target=SimpleNamespace(working_directory=lambda _: tmp_path),
    )
    with ServiceRunner(context) as service:
        assert not service.running
        assert "ended with exit code 1 before it answered" in service.note
        assert cause in service.note
