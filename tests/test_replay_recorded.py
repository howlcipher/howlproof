"""Contract tests for the replay of HowlBoard's recorded fixes. Synthetic and offline."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from howlproof.config import read_config

ROOT = Path(__file__).resolve().parents[1]
BOARD = ROOT / "dogfood" / "howlboard"
PREPARE = ROOT / "scripts" / "prepare_howlboard.sh"
CURRENT_SHA = "c" * 40
IDS = ("HP-SEC-0006", "HP-SEC-0007")


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "replay_recorded", ROOT / "scripts" / "replay_recorded.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # dataclass looks its module up by name while the class is being created.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


rr = _load()


class _Stub:
    """Stands in for replay-fixed and answers with the statuses a test asks for."""

    def __init__(self) -> None:
        self.statuses: dict[str, dict[str, str]] = {
            rr.DEFECTIVE_REVISION: dict.fromkeys(IDS, "REGRESSED"),
            rr.FIXED_REVISION: dict.fromkeys(IDS, "STILL_FIXED"),
            CURRENT_SHA: dict.fromkeys(IDS, "STILL_FIXED"),
        }
        self.requests: list[Any] = []
        self.prepared: list[tuple[bytes, bool]] = []
        self.mutate: Path | None = None
        self.fail = False
        self.current: tuple[int, dict[str, Any] | None] | None = None

    def __call__(self, request: Any) -> tuple[int, dict[str, Any] | None]:
        self.requests.append(request)
        self.prepared.append((request.prepare.read_bytes(), os.access(request.prepare, os.X_OK)))
        if self.mutate is not None:
            self.mutate.write_text("changed", encoding="utf-8")
        if self.fail:
            raise RuntimeError("simulated replay crash")
        is_control = len(request.revisions) == 2
        if not is_control and self.current is not None:
            return self.current
        revisions = list(request.revisions) if is_control else [CURRENT_SHA]
        results = [
            {"revision": sha, "finding_id": finding, "status": status, "reason": "stub | why\nx"}
            for sha in revisions
            for finding, status in self.statuses[sha].items()
        ]
        found = {row["status"] for row in results}
        code = 30 if "REGRESSED" in found else 40 if "INCONCLUSIVE" in found else 0
        return code, {"revisions": revisions, "results": results}


def _ledger(directory: Path, states: dict[str, str]) -> None:
    directory.mkdir(parents=True)
    findings = {
        finding: {"id": finding, "fingerprint": finding, "state": state}
        for finding, state in states.items()
    }
    (directory / "ledger.json").write_text(
        json.dumps(
            {
                "schema": "howlproof.ledger/v1",
                "artifacts": {"howlboard": {"counters": {}, "findings": findings}},
            }
        ),
        encoding="utf-8",
    )


@pytest.fixture
def board(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "dogfood"
    _ledger(directory, {**dict.fromkeys(IDS, "VERIFIED_FIXED"), "HP-SEC-0001": "FOUND"})
    monkeypatch.setattr(rr, "DOGFOOD", directory)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    return directory


@pytest.fixture
def stub(monkeypatch: pytest.MonkeyPatch) -> _Stub:
    fake = _Stub()
    monkeypatch.setattr(rr, "run_replay", fake)
    return fake


def _run(tmp_path: Path, *extra: str) -> int:
    code = rr.main(
        [
            "--howlboard",
            str(tmp_path / "howlboard"),
            "--period-compiler",
            str(tmp_path / "period"),
            "--current-compiler",
            str(tmp_path / "current"),
            "--output-root",
            str(tmp_path / "out"),
            *extra,
        ]
    )
    assert isinstance(code, int)
    return code


def test_all_good_replays_controls_then_current(
    tmp_path: Path, board: Path, stub: _Stub, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(tmp_path) == 0

    control, current = stub.requests
    assert control.revisions == (
        "56246a9b47b0fe0b829756069fa70764a42c7213",
        "82358ffd18b4e74532c86a24e04988428a10dc26",
    )
    assert control.config == board / "howlproof.yaml"
    assert control.compiler == tmp_path / "period"
    assert control.output_root == tmp_path / "out" / "control"
    assert current.revisions == ("origin/main",)
    assert current.config == board / "howlproof.current.yaml"
    assert current.compiler == tmp_path / "current"
    assert current.output_root == tmp_path / "out" / "current"
    for request in stub.requests:
        assert request.ledger == board
        assert request.howlboard == tmp_path / "howlboard"
    assert stub.prepared == [(PREPARE.read_bytes(), True)] * 2

    out = capsys.readouterr().out
    rows = [line for line in out.splitlines() if "HP-SEC-" in line and line.startswith("|")]
    assert len(rows) == 6
    assert "| control | 56246a9b47b0 | HP-SEC-0006 | REGRESSED | stub \\| why x |" in rows
    assert "| current | cccccccccccc | HP-SEC-0007 | STILL_FIXED | stub \\| why x |" in rows


def test_current_revision_can_be_chosen(tmp_path: Path, board: Path, stub: _Stub) -> None:
    assert _run(tmp_path, "--current-revision", "v1.2.0") == 0
    assert stub.requests[1].revisions == ("v1.2.0",)


@pytest.mark.parametrize(
    ("revision", "status"),
    [
        ("DEFECTIVE_REVISION", "STILL_FIXED"),
        ("DEFECTIVE_REVISION", "INCONCLUSIVE"),
        ("FIXED_REVISION", "REGRESSED"),
        ("FIXED_REVISION", "INCONCLUSIVE"),
    ],
)
def test_failed_control_stops_before_current_code(
    tmp_path: Path,
    board: Path,
    stub: _Stub,
    capsys: pytest.CaptureFixture[str],
    revision: str,
    status: str,
) -> None:
    stub.statuses[getattr(rr, revision)]["HP-SEC-0007"] = status
    assert _run(tmp_path) == 1
    assert len(stub.requests) == 1
    assert "result for current code means nothing" in capsys.readouterr().out


@pytest.mark.parametrize(("status", "code"), [("REGRESSED", 30), ("INCONCLUSIVE", 40)])
def test_current_code_keeps_replay_fixed_exit_code(
    tmp_path: Path,
    board: Path,
    stub: _Stub,
    capsys: pytest.CaptureFixture[str],
    status: str,
    code: int,
) -> None:
    stub.statuses[CURRENT_SHA]["HP-SEC-0007"] = status
    assert _run(tmp_path) == code
    out = capsys.readouterr().out
    assert f"| current | cccccccccccc | HP-SEC-0007 | {status} |" in out
    assert "Current code: every" not in out


def test_inconclusive_row_is_never_a_pass(tmp_path: Path, board: Path, stub: _Stub) -> None:
    results = [
        {"revision": CURRENT_SHA, "finding_id": finding, "status": "INCONCLUSIVE", "reason": ""}
        for finding in IDS
    ]
    stub.current = (0, {"revisions": [CURRENT_SHA], "results": results})
    assert _run(tmp_path) == 40


@pytest.mark.parametrize("revision", ["DEFECTIVE_REVISION", "CURRENT"])
@pytest.mark.parametrize("case", ["missing", "unexpected"])
def test_replayed_ids_must_be_the_ledgers(
    tmp_path: Path,
    board: Path,
    stub: _Stub,
    capsys: pytest.CaptureFixture[str],
    revision: str,
    case: str,
) -> None:
    sha = CURRENT_SHA if revision == "CURRENT" else getattr(rr, revision)
    if case == "missing":
        del stub.statuses[sha]["HP-SEC-0007"]
    else:
        stub.statuses[sha]["HP-SEC-0001"] = stub.statuses[sha]["HP-SEC-0006"]
    assert _run(tmp_path) == 1
    out = capsys.readouterr().out
    assert case in out
    if case == "missing":
        assert f"| {sha[:12]} | HP-SEC-0007 | MISSING |" in out


def test_duplicate_row_is_refused(tmp_path: Path, board: Path, stub: _Stub) -> None:
    row = {"revision": CURRENT_SHA, "status": "STILL_FIXED", "reason": ""}
    results = [{**row, "finding_id": finding} for finding in (*IDS, IDS[0])]
    stub.current = (0, {"revisions": [CURRENT_SHA], "results": results})
    assert _run(tmp_path) == 1


@pytest.mark.parametrize(("state", "code"), [("VERIFIED_FIXED", 1), ("FOUND", 0)])
def test_fix_in_another_committed_ledger_fails_before_any_replay(
    tmp_path: Path,
    board: Path,
    stub: _Stub,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    state: str,
    code: int,
) -> None:
    dogfood = tmp_path / "all"
    dogfood.mkdir()
    board.rename(dogfood / "howlboard")
    monkeypatch.setattr(rr, "DOGFOOD", dogfood / "howlboard")
    _ledger(dogfood / "other", {"HP-SEC-0042": state})

    assert _run(tmp_path) == code
    out = capsys.readouterr().out
    assert (stub.requests == []) is bool(code)
    assert ("HP-SEC-0042" in out and "other/ledger.json" in out) is bool(code)


def test_ledger_without_fixed_findings_fails(tmp_path: Path, board: Path, stub: _Stub) -> None:
    (board / "ledger.json").unlink()
    assert _run(tmp_path) == 1
    assert stub.requests == []


@pytest.mark.parametrize(
    ("states", "message"),
    [
        ({IDS[0]: "VERIFIED_FIXED", IDS[1]: "REGRESSED"}, f"missing {IDS[1]}"),
        (
            {**dict.fromkeys(IDS, "VERIFIED_FIXED"), "HP-SEC-0008": "VERIFIED_FIXED"},
            "new HP-SEC-0008",
        ),
    ],
)
def test_ledger_ids_that_differ_fail_before_any_replay(
    tmp_path: Path,
    board: Path,
    stub: _Stub,
    capsys: pytest.CaptureFixture[str],
    states: dict[str, str],
    message: str,
) -> None:
    (board / "ledger.json").unlink()
    board.rmdir()
    _ledger(board, states)
    assert _run(tmp_path) == 1
    assert stub.requests == []
    assert message in capsys.readouterr().out


@pytest.mark.parametrize(("code", "expected"), [(2, 2), (4, 4), (0, 1)])
def test_current_replay_without_a_report(
    tmp_path: Path, board: Path, stub: _Stub, code: int, expected: int
) -> None:
    stub.current = (code, None)
    assert _run(tmp_path) == expected


@pytest.mark.parametrize("crash", [False, True])
def test_changed_ledger_directory_exits_4(
    tmp_path: Path, board: Path, stub: _Stub, crash: bool
) -> None:
    stub.mutate = board / "new-file"
    stub.fail = crash
    assert _run(tmp_path) == 4


def test_replay_crash_is_a_failure(tmp_path: Path, board: Path, stub: _Stub) -> None:
    stub.fail = True
    assert _run(tmp_path) == 1


def test_step_summary_gets_the_printed_table(
    tmp_path: Path,
    board: Path,
    stub: _Stub,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    summary = tmp_path / "summary.md"
    summary.write_text("earlier\n", encoding="utf-8")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    assert _run(tmp_path) == 0
    assert summary.read_text(encoding="utf-8") == "earlier\n" + capsys.readouterr().out


@pytest.mark.parametrize(
    ("stdout", "report"),
    [('{"status": "STILL_FIXED"}', {"status": "STILL_FIXED"}), ("", None), ("[1]", None)],
)
def test_run_replay_calls_replay_fixed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stdout: str,
    report: dict[str, str] | None,
) -> None:
    seen: dict[str, Any] = {}

    def fake(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen["command"], seen["env"] = command, kwargs["env"]
        return subprocess.CompletedProcess(command, 30, stdout, "")

    monkeypatch.setattr(rr.subprocess, "run", fake)
    request = rr.ReplayRequest(
        ledger=tmp_path / "ledger",
        howlboard=tmp_path / "repo",
        revisions=("a", "b"),
        config=tmp_path / "contract.yaml",
        compiler=tmp_path / "compiler",
        prepare=tmp_path / "prepare.sh",
        output_root=tmp_path / "out",
    )
    assert rr.run_replay(request) == (30, report)
    assert seen["command"][1:] == [
        "-m",
        "howlproof.cli",
        "replay-fixed",
        "--ledger",
        str(tmp_path / "ledger"),
        "--repo",
        str(tmp_path / "repo"),
        "--revision=a",
        "--revision=b",
        "--config",
        str(tmp_path / "contract.yaml"),
        "--prepare",
        str(tmp_path / "prepare.sh"),
        "--output-root",
        str(tmp_path / "out"),
        "--json",
    ]
    assert seen["env"]["HOWLFRAME_BIN"] == str(tmp_path / "compiler")


def test_run_replay_command_line_is_accepted_by_the_real_cli(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    for args in (["init", "-q"], [*identity, "commit", "-q", "--allow-empty", "-m", "c"]):
        subprocess.run(["git", "-C", str(repo), *args], check=True)
    prepare = tmp_path / "prepare.sh"
    prepare.write_text("#!/bin/sh\n", encoding="utf-8")
    prepare.chmod(0o700)
    (tmp_path / "ledger").mkdir()

    code, report = rr.run_replay(
        rr.ReplayRequest(
            ledger=tmp_path / "ledger",
            howlboard=repo,
            revisions=("HEAD",),
            config=BOARD / "howlproof.current.yaml",
            compiler=tmp_path / "compiler",
            prepare=prepare,
            output_root=tmp_path / "out",
        )
    )

    # An empty ledger: the command parses and replay-fixed reports there was nothing to replay.
    assert code == 40
    assert report is not None and report["status"] == "INSUFFICIENT_EVIDENCE"


def test_current_contract_differs_only_where_current_howlboard_needs_it() -> None:
    recorded = read_config(BOARD / "howlproof.yaml")
    current = read_config(BOARD / "howlproof.current.yaml")

    assert current.artifact == recorded.artifact
    assert current.markup == recorded.markup
    assert current.injection is not None and recorded.injection is not None
    assert current.injection.payloads == recorded.injection.payloads

    before, after = recorded.model_dump(), current.model_dump()
    for data in (before, after):
        del data["service"]
        del data["injection"]["site_port"]
        del data["injection"]["seed_headers"]
    assert after == before

    token = "0" * 64
    origin = "http://127.0.0.1:38211"
    assert current.injection.site_port == 38211
    assert current.injection.seed_headers == {"Authorization": f"Bearer {token}"}
    service = current.service
    assert service is not None and recorded.service is not None
    assert service.base_url == recorded.service.base_url
    assert service.start == [
        "env",
        f"HOWLBOARD_WRITE_TOKEN={token}",
        f"HOWLBOARD_FRONTEND_ORIGINS={origin}",
        "./howlframe_bin",
        "-run-bc",
        "-allow-caps",
        (
            "network,database,filesystem,environment,"
            "network:fetch=raw.githubusercontent.com,network:fetch=github.com"
        ),
        "backend/server.hfbc",
    ]
    assert (service.ready_method, service.ready_path) == ("GET", "/api/missions")
    assert service.seed == []
    text = (BOARD / "howlproof.current.yaml").read_text(encoding="utf-8")
    assert len(re.findall("# Differs:", text)) >= 5


def _prepare(tmp_path: Path, version: str, *, build_exit: int = 0) -> tuple[int, list[str], str]:
    compiler = tmp_path / "compiler"
    compiler.write_text(
        "#!/bin/sh\n"
        f'if [ "$1" = --version ]; then echo "{version}"; echo "HFBC format: 1"; exit 0; fi\n'
        f'echo "$*" >> calls\nexit {build_exit}\n',
        encoding="utf-8",
    )
    compiler.chmod(0o755)
    revision = tmp_path / "revision"
    revision.mkdir()
    completed = subprocess.run(
        [str(PREPARE)],
        cwd=revision,
        env={**os.environ, "HOWLFRAME_BIN": str(compiler)},
        capture_output=True,
        text=True,
        check=False,
    )
    copy = revision / "howlframe_bin"
    assert copy.read_bytes() == compiler.read_bytes() and os.access(copy, os.X_OK)
    calls = revision / "calls"
    lines = calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []
    return completed.returncode, lines, completed.stderr


@pytest.mark.parametrize(
    ("version", "frontend"),
    [
        ("HowlFrame 0.1.0", "frontend/app.howl -o frontend"),
        ("HowlFrame 0.2.0", "build frontend/app.howl --target=js -o frontend"),
    ],
)
def test_prepare_picks_the_command_form(tmp_path: Path, version: str, frontend: str) -> None:
    code, calls, _ = _prepare(tmp_path, version)
    assert code == 0
    assert calls == [frontend, "-compile-bc backend/server.howl -o backend/server.hfbc"]


@pytest.mark.parametrize("version", ["HowlFrame 0.3.0", "HowlFrame 0.2.01", ""])
def test_prepare_fails_on_an_unknown_version(tmp_path: Path, version: str) -> None:
    code, calls, error = _prepare(tmp_path, version)
    assert code != 0
    assert calls == []
    assert "unknown HowlFrame version" in error


def test_prepare_fails_when_the_build_fails(tmp_path: Path) -> None:
    code, calls, _ = _prepare(tmp_path, "HowlFrame 0.2.0", build_exit=3)
    assert code == 3
    assert len(calls) == 1
