"""A damaged ledger is named and refused when it is opened, not found halfway through a run."""

import json
import multiprocessing
import os
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import howlproof.ledger as ledger_module
from howlproof.cli import main
from howlproof.ledger import LEDGER_SCHEMA, Ledger, LedgerError
from howlproof.model import Adversary, Confidence, Finding, Severity

ROOT = Path(__file__).resolve().parents[1]


def _make_finding(title: str = "defect") -> Finding:
    return Finding(
        check_id="fixture.check",
        adversary=Adversary.SECURITY,
        category="security",
        title=title,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        summary=title,
        evidence="fixture observation",
        recommended_remediation="correct the fixture",
    )


def _open_ledger_worker(root: Path, queue: Any) -> None:
    try:
        Ledger.open(root)
    except LedgerError as error:
        queue.put((type(error).__name__, str(error)))
    else:
        queue.put(("ok", ""))


def _assign_ledger_worker(root: Path, queue: Any) -> None:
    try:
        Ledger.open(root).assign("fixture", _make_finding("one"), "run-1", "sha")
    except LedgerError as error:
        queue.put((type(error).__name__, str(error)))
    else:
        queue.put(("ok", ""))


def _run_in_child(target: Any, root: Path, timeout: float = 5.0) -> tuple[str, str]:
    context = multiprocessing.get_context("spawn")
    queue: Any = context.Queue()
    worker = context.Process(target=target, args=(root, queue))
    worker.start()
    try:
        worker.join(timeout=timeout)
        assert not worker.is_alive(), "child process blocked on FIFO"
        assert worker.exitcode == 0
        return queue.get(timeout=2.0)
    finally:
        if worker.is_alive():
            worker.terminate()
            worker.join(timeout=5.0)


def _write_ledger(root: Path, artifacts: dict[str, Any]) -> None:
    document = {"schema": LEDGER_SCHEMA, "artifacts": artifacts}
    (root / "ledger.json").write_text(json.dumps(document), encoding="utf-8")


@pytest.mark.parametrize(
    "record",
    [
        [],
        "text",
        {"findings": []},
        {"findings": {"f": "text"}},
        {"findings": {"f": None}},
        {"findings": {"f": {"id": "HP-SEC-\udcff"}}},
        {"findings": {"\udcff": {"id": "HP-SEC-0001"}}},
        {"findings": {"f": {"history": [{"note": "\ud800"}]}}},
    ],
)
def test_damaged_artifact_is_refused_by_name(tmp_path, record):
    _write_ledger(tmp_path, {"fixture": record})

    with pytest.raises(LedgerError, match="'fixture'") as raised:
        Ledger.open(tmp_path)

    message = str(raised.value)
    assert "\n" not in message
    message.encode("utf-8")


@pytest.mark.parametrize(
    "counters", [[1], {"SEC": "x"}, {"SEC": 1.5}, {"SEC": True}, {"SEC": None}, None, "text"]
)
def test_counters_of_the_wrong_kind_are_refused(tmp_path, counters):
    _write_ledger(tmp_path, {"fixture": {"counters": counters, "findings": {}}})

    with pytest.raises(LedgerError, match="'fixture'.*counters"):
        Ledger.open(tmp_path)


def test_evaluate_refuses_bad_counters_without_a_traceback(tmp_path, capsys):
    proof = tmp_path / "proof"
    proof.mkdir()
    _write_ledger(proof, {"fixture": {"counters": [1], "findings": {}}})
    artifact = tmp_path / "artifact"
    artifact.mkdir()
    (artifact / "a.txt").write_text("x", encoding="utf-8")

    assert main(["evaluate", str(artifact), "--evidence-root", str(proof)]) == 2
    assert "counters" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("finding", "field"),
    [
        ({}, "id"),
        ({"id": 1}, "id"),
        ({"id": None}, "id"),
        ({"id": "a", "state": 1}, "state"),
        ({"id": "a", "severity": None}, "severity"),
        ({"id": "a", "adversary": []}, "adversary"),
        ({"id": "a", "first_seen_run": 1}, "first_seen_run"),
        ({"id": "a", "last_seen_run": {}}, "last_seen_run"),
        ({"id": "a", "first_seen_commit": False}, "first_seen_commit"),
        ({"id": "a", "history": {}}, "history"),
        ({"id": "a", "history": ["text"]}, "history"),
        ({"id": "a", "history": None}, "history"),
    ],
)
def test_finding_field_of_the_wrong_kind_is_refused(tmp_path, finding, field):
    _write_ledger(tmp_path, {"fixture": {"findings": {"ok": {"id": "b"}, "f": finding}}})

    with pytest.raises(LedgerError, match=f"'fixture'.*{field}"):
        Ledger.open(tmp_path)


@pytest.mark.parametrize("name", ["howlboard", "self"])
def test_committed_dogfood_ledger_still_loads(name):
    assert Ledger.open(ROOT / "dogfood" / name).entries()


def test_unencodable_artifact_name_is_refused_with_a_printable_message(tmp_path):
    _write_ledger(tmp_path, {"bad-\udcff": {"findings": {}}})

    with pytest.raises(LedgerError, match="bad-") as raised:
        Ledger.open(tmp_path)

    str(raised.value).encode("utf-8")


@pytest.mark.parametrize("extra", [{"note": "\udcff"}, {"\udcff": 1}, {"a": [{"b": "\ud800"}]}])
def test_unencodable_text_outside_the_artifacts_is_refused(tmp_path, extra):
    document = {"schema": LEDGER_SCHEMA, "artifacts": {}, **extra}
    (tmp_path / "ledger.json").write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(LedgerError, match="ledger holds text"):
        Ledger.open(tmp_path)


def test_too_deeply_nested_ledger_is_refused(tmp_path):
    (tmp_path / "ledger.json").write_text("[" * 200_000, encoding="utf-8")

    with pytest.raises(LedgerError, match="not readable JSON"):
        Ledger.open(tmp_path)


@pytest.mark.parametrize(
    "artifacts",
    [{}, {"x": {}}, {"x": {"counters": {}, "findings": {"f": {"id": "HP-SEC-0001 é"}}}}],
)
def test_valid_ledger_loads_unchanged(tmp_path, artifacts):
    _write_ledger(tmp_path, artifacts)

    assert Ledger.open(tmp_path).data["artifacts"] == artifacts


@pytest.mark.parametrize("name", ["howlboard", "self"])
def test_committed_ledger_loads_unchanged(name):
    root = ROOT / "dogfood" / name
    stored = json.loads((root / "ledger.json").read_text(encoding="utf-8"))

    assert Ledger.open(root).data == stored


def test_absent_ledger_opens_empty(tmp_path):
    ledger = Ledger.open(tmp_path / "missing")

    assert ledger.data == {"schema": LEDGER_SCHEMA, "artifacts": {}}
    assert ledger.entries() == []


def test_live_symlink_ledger_is_refused(tmp_path):
    target = tmp_path / "elsewhere.json"
    original = json.dumps({"schema": LEDGER_SCHEMA, "artifacts": {}})
    target.write_text(original, encoding="utf-8")
    (tmp_path / "ledger.json").symlink_to(target)

    with pytest.raises(LedgerError, match="symlink"):
        Ledger.open(tmp_path)

    assert target.read_text(encoding="utf-8") == original


def test_dangling_symlink_ledger_is_refused(tmp_path):
    target = tmp_path / "does-not-exist.json"
    (tmp_path / "ledger.json").symlink_to(target)

    with pytest.raises(LedgerError, match="symlink"):
        Ledger.open(tmp_path)

    assert not target.exists()


@pytest.mark.parametrize("dangling", [False, True])
def test_symlink_appearing_after_check_is_refused_by_nofollow(tmp_path, monkeypatch, dangling):
    target = tmp_path / "target.json"
    if not dangling:
        target.write_text(json.dumps({"schema": LEDGER_SCHEMA, "artifacts": {}}), encoding="utf-8")
    (tmp_path / "ledger.json").symlink_to(target)
    monkeypatch.setattr(Path, "is_symlink", lambda self: False)

    with pytest.raises(LedgerError, match="symlink"):
        Ledger.open(tmp_path)


def test_directory_at_ledger_is_refused(tmp_path):
    (tmp_path / "ledger.json").mkdir()

    with pytest.raises(LedgerError, match="regular file"):
        Ledger.open(tmp_path)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires POSIX mkfifo")
def test_fifo_at_ledger_is_refused_without_blocking(tmp_path):
    os.mkfifo(tmp_path / "ledger.json")

    exc_name, message = _run_in_child(_open_ledger_worker, tmp_path)

    assert exc_name == "LedgerError"
    assert "regular file" in message


def test_oversized_ledger_is_refused_and_exact_limit_loads(tmp_path, monkeypatch):
    payload = json.dumps({"schema": LEDGER_SCHEMA, "artifacts": {}}).encode("utf-8")
    (tmp_path / "ledger.json").write_bytes(payload)

    monkeypatch.setattr(ledger_module, "MAX_LEDGER_BYTES", len(payload))
    assert Ledger.open(tmp_path).data == {"schema": LEDGER_SCHEMA, "artifacts": {}}

    monkeypatch.setattr(ledger_module, "MAX_LEDGER_BYTES", len(payload) - 1)
    with pytest.raises(LedgerError, match="maximum size"):
        Ledger.open(tmp_path)


def test_ledger_growing_after_fstat_is_refused_by_bounded_read(tmp_path, monkeypatch):
    payload = json.dumps({"schema": LEDGER_SCHEMA, "artifacts": {}}).encode("utf-8")
    (tmp_path / "ledger.json").write_bytes(payload)
    limit = len(payload) - 1
    monkeypatch.setattr(ledger_module, "MAX_LEDGER_BYTES", limit)

    real_fstat = os.fstat
    real_read = os.read
    bytes_read = 0

    def fake_fstat(fd: int) -> Any:
        info = real_fstat(fd)
        return SimpleNamespace(st_mode=info.st_mode, st_size=1)

    def tracking_read(fd: int, size: int) -> bytes:
        nonlocal bytes_read
        chunk = real_read(fd, size)
        bytes_read += len(chunk)
        return chunk

    monkeypatch.setattr(os, "fstat", fake_fstat)
    monkeypatch.setattr(os, "read", tracking_read)

    with pytest.raises(LedgerError, match="maximum size"):
        Ledger.open(tmp_path)

    assert bytes_read <= limit + 1


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity", "1e999", "-1e999"])
def test_non_finite_json_numbers_are_refused(tmp_path, literal):
    raw = f'{{"schema": "{LEDGER_SCHEMA}", "artifacts": {{}}, "value": {literal}}}'
    (tmp_path / "ledger.json").write_text(raw, encoding="utf-8")

    with pytest.raises(LedgerError, match="non-finite"):
        Ledger.open(tmp_path)


def test_invalid_utf8_bytes_in_ledger_are_refused(tmp_path):
    (tmp_path / "ledger.json").write_bytes(b'{"schema": "\xff"}')

    with pytest.raises(LedgerError, match="UTF-8"):
        Ledger.open(tmp_path)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires POSIX mkfifo")
def test_fifo_at_ledger_lock_is_refused_without_blocking(tmp_path):
    fifo = tmp_path / "ledger.lock"
    os.mkfifo(fifo)

    exc_name, message = _run_in_child(_assign_ledger_worker, tmp_path)

    assert exc_name == "LedgerError"
    assert "lock" in message
    assert "regular file" in message
    assert not (tmp_path / "ledger.json").exists()
    assert stat.S_ISFIFO(fifo.lstat().st_mode)


def test_live_and_dangling_symlink_lock_are_refused(tmp_path):
    live_root = tmp_path / "live"
    live_root.mkdir()
    target = live_root / "elsewhere"
    target.write_text("untouched", encoding="utf-8")
    (live_root / "ledger.lock").symlink_to(target)

    with pytest.raises(LedgerError, match="lock"):
        Ledger.open(live_root).assign("fixture", _make_finding("one"), "run-1", "sha")
    assert target.read_text(encoding="utf-8") == "untouched"

    dangling_root = tmp_path / "dangling"
    dangling_root.mkdir()
    missing = dangling_root / "missing"
    (dangling_root / "ledger.lock").symlink_to(missing)

    with pytest.raises(LedgerError, match="lock"):
        Ledger.open(dangling_root).assign("fixture", _make_finding("one"), "run-1", "sha")
    assert not missing.exists()


@pytest.mark.parametrize("bad_value", [float("nan"), float("inf"), float("-inf")])
def test_write_atomic_refuses_non_finite_values_and_preserves_prior_ledger(tmp_path, bad_value):
    ledger = Ledger.open(tmp_path)
    ledger.assign("fixture", _make_finding("one"), "run-1", "sha")
    before = (tmp_path / "ledger.json").read_bytes()

    ledger.data["bad"] = bad_value
    with pytest.raises(LedgerError, match="valid JSON") as raised:
        ledger._write_atomic()
    assert isinstance(raised.value.__cause__, ValueError)

    assert (tmp_path / "ledger.json").read_bytes() == before
    assert list(tmp_path.glob(".ledger-*")) == []


def _circular_list() -> list[Any]:
    cyclic: list[Any] = []
    cyclic.append(cyclic)
    return cyclic


@pytest.mark.parametrize(
    ("make_value", "cause"),
    [(_circular_list, ValueError), (object, TypeError)],
    ids=["circular-reference", "unserializable-object"],
)
def test_write_atomic_refuses_unserializable_data_and_preserves_prior_ledger(
    tmp_path, make_value, cause
):
    ledger = Ledger.open(tmp_path)
    ledger.assign("fixture", _make_finding("one"), "run-1", "sha")
    before = (tmp_path / "ledger.json").read_bytes()

    ledger.data["bad"] = make_value()
    with pytest.raises(LedgerError, match="valid JSON") as raised:
        ledger._write_atomic()
    assert type(raised.value.__cause__) is cause

    assert (tmp_path / "ledger.json").read_bytes() == before
    assert list(tmp_path.glob(".ledger-*")) == []


def test_write_atomic_converts_recursion_error_and_preserves_prior_ledger(tmp_path, monkeypatch):
    # Whether deep nesting exhausts recursion depends on the interpreter, so inject the error.
    ledger = Ledger.open(tmp_path)
    ledger.assign("fixture", _make_finding("one"), "run-1", "sha")
    before = (tmp_path / "ledger.json").read_bytes()
    failure = RecursionError("maximum recursion depth exceeded")

    def exhausted(*args: Any, **kwargs: Any) -> str:
        raise failure

    with monkeypatch.context() as patch:
        patch.setattr(ledger_module.json, "dumps", exhausted)
        with pytest.raises(LedgerError, match="valid JSON") as raised:
            ledger._write_atomic()
    assert raised.value.__cause__ is failure

    assert (tmp_path / "ledger.json").read_bytes() == before
    assert list(tmp_path.glob(".ledger-*")) == []


def test_directory_at_ledger_lock_is_refused(tmp_path):
    lock_dir = tmp_path / "ledger.lock"
    lock_dir.mkdir()

    with pytest.raises(LedgerError, match="lock"):
        Ledger.open(tmp_path).assign("fixture", _make_finding("one"), "run-1", "sha")

    assert lock_dir.is_dir()
    assert not (tmp_path / "ledger.json").exists()


def test_findings_ledger_pointing_at_file_exits_two(tmp_path, capsys):
    ledger_file = tmp_path / "ledger.json"
    _write_ledger(tmp_path, {})

    assert main(["findings", "--ledger", str(ledger_file)]) == 2
    assert "ledger" in capsys.readouterr().err


def test_findings_ledger_with_directory_at_ledger_json_exits_two(tmp_path, capsys):
    (tmp_path / "ledger.json").mkdir()

    assert main(["findings", "--ledger", str(tmp_path)]) == 2
    assert "regular file" in capsys.readouterr().err


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0,
    reason="requires non-root POSIX permissions",
)
def test_unreadable_regular_ledger_is_refused(tmp_path):
    ledger_file = tmp_path / "ledger.json"
    _write_ledger(tmp_path, {})
    ledger_file.chmod(0o000)
    try:
        with pytest.raises(LedgerError, match="could not be opened"):
            Ledger.open(tmp_path)
    finally:
        ledger_file.chmod(0o600)


def test_write_exceeding_limit_is_refused_and_preserves_prior_ledger(tmp_path, monkeypatch):
    ledger = Ledger.open(tmp_path)
    first = ledger.assign("fixture", _make_finding("one"), "run-1", "sha")
    before = (tmp_path / "ledger.json").read_bytes()

    monkeypatch.setattr(ledger_module, "MAX_LEDGER_BYTES", len(before))
    with pytest.raises(LedgerError, match="maximum size"):
        ledger.assign("fixture", _make_finding("second finding"), "run-2", "sha")

    assert (tmp_path / "ledger.json").read_bytes() == before
    assert list(tmp_path.glob(".ledger-*")) == []
    assert Ledger.open(tmp_path).get("fixture", first.id)["title"] == "one"


def test_symlinked_parent_directory_works_end_to_end(tmp_path):
    real_home = tmp_path / "var" / "home"
    real_home.mkdir(parents=True)
    link_home = tmp_path / "home"
    link_home.symlink_to(real_home)
    evidence_root = link_home / "proof"

    ledger = Ledger.open(evidence_root)
    assigned = ledger.assign("fixture", _make_finding("one"), "run-1", "sha")
    ledger.save()

    real_ledger = real_home / "proof" / "ledger.json"
    assert real_ledger.is_file()
    assert not real_ledger.is_symlink()

    reopened = Ledger.open(evidence_root)
    assert reopened.get("fixture", assigned.id)["title"] == "one"
