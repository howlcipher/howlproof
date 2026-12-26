"""Calibration reports labelled misses, false positives and unavailable coverage."""

import json
import os
import signal
from pathlib import Path

import pytest
from pydantic import ValidationError

import howlproof.calibration as calibration_module
from howlproof.calibration import MAX_CORPUS_BYTES, calibrate, read_corpus, score
from howlproof.evaluators import build_registry
from howlproof.model import digest_bytes

ROOT = Path(__file__).resolve().parents[1]


def test_scoring_keeps_false_positives_and_missed_defects():
    rows = [
        {
            "evaluator": "fixture.check",
            "expected_rules": ["a"],
            "observed_rules": [],
            "conclusive": True,
        },
        {
            "evaluator": "fixture.check",
            "expected_rules": [],
            "observed_rules": ["a"],
            "conclusive": True,
        },
        {
            "evaluator": "fixture.check",
            "expected_rules": [],
            "observed_rules": [],
            "conclusive": False,
        },
    ]
    result = score(rows)["fixture.check"]["a"]
    assert result == {
        "true_positive": 0,
        "false_negative": 1,
        "false_positive": 1,
        "true_negative": 0,
    }


def test_repository_corpus_matches_its_labels(tmp_path):
    report = calibrate(ROOT / "calibration.json", tmp_path / "proof", build_registry())
    assert report["passed"]
    assert len(report["cases"]) == 10
    assert len(report["by_evaluator"]) == 4
    assert all(row["conclusive"] and row["matched"] for row in report["cases"])
    assert report["corpus_hash"]
    assert "synthetic" in report["limitation"]


@pytest.mark.parametrize(
    "change",
    [
        {"extra": True},
        {"schema_version": 2},
        {
            "cases": [
                {
                    "id": "x",
                    "target": "../outside",
                    "evaluator": "secrets.scan",
                    "expected_rules": [],
                }
            ]
        },
    ],
)
def test_invalid_corpus_is_refused(tmp_path, change):
    manifest = {"schema_version": 1, "name": "fixture", "cases": []}
    manifest.update(change)
    path = tmp_path / "corpus.json"
    path.write_text(json.dumps(manifest))
    with pytest.raises((ValueError, ValidationError)):
        read_corpus(path)


def paired_manifest(tmp_path):
    for name in ("bad", "good"):
        (tmp_path / name).mkdir()
    manifest = {
        "schema_version": 1,
        "name": "fixture",
        "cases": [
            {
                "id": "bad",
                "target": "bad",
                "evaluator": "secrets.scan",
                "expected_rules": ["secrets.github_token"],
            },
            {"id": "good", "target": "good", "evaluator": "secrets.scan", "expected_rules": []},
        ],
    }
    path = tmp_path / "corpus.json"
    path.write_text(json.dumps(manifest))
    return path, manifest


@pytest.mark.parametrize("version", [True, 1.0])
def test_corpus_version_does_not_accept_bool_or_float(tmp_path, version):
    path, data = paired_manifest(tmp_path)
    data["schema_version"] = version
    path.write_text(json.dumps(data))
    with pytest.raises(ValidationError):
        read_corpus(path)


def test_unavailable_cases_cannot_count_as_true_negatives(tmp_path):
    from howlproof.model import Adversary
    from howlproof.registry import Evaluator, Outcome, Registry

    class Unavailable(Evaluator):
        id = "secrets.scan"
        adversary = Adversary.SECURITY

        def evaluate(self, context):
            return Outcome(checks=[self.unavailable("fixture tool cannot run")])

    path, _ = paired_manifest(tmp_path)
    for name in ("bad", "good"):
        (tmp_path / name / "README.md").write_text("# Fixture\n", encoding="utf-8")
    registry = Registry()
    registry.register(Unavailable())
    result = calibrate(path, tmp_path / "proof", registry)
    assert not result["passed"]
    assert result["inconclusive_cases"] == 2
    counts = result["by_evaluator"]["secrets.scan"]["secrets.github_token"]
    assert sum(counts.values()) == 0


def test_corpus_symlink_target_cannot_escape_its_directory(tmp_path):
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()
    path, _ = paired_manifest(corpus_dir)
    (corpus_dir / "bad").rmdir()
    (corpus_dir / "bad").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(ValueError, match="escapes"):
        calibrate(path, tmp_path / "proof", build_registry())


def test_missing_corpus_target_is_a_usage_error(tmp_path):
    path, _ = paired_manifest(tmp_path)
    (tmp_path / "bad").rmdir()
    with pytest.raises(ValueError, match="directory"):
        calibrate(path, tmp_path / "proof", build_registry())


def _paired_with_files(root: Path):
    path, manifest = paired_manifest(root)
    for name in ("bad", "good"):
        (root / name / "README.md").write_text("# Fixture\n", encoding="utf-8")
    return path, manifest


def _stub_registry(on_evaluate=None):
    from howlproof.model import Adversary
    from howlproof.registry import Evaluator, Outcome, Registry

    class Stub(Evaluator):
        id = "secrets.scan"
        adversary = Adversary.SECURITY

        def evaluate(self, context):
            if on_evaluate is not None:
                on_evaluate(context)
            return Outcome(checks=[self.unavailable("fixture tool cannot run")])

    registry = Registry()
    registry.register(Stub())
    return registry


def test_oversize_corpus_is_rejected_by_read_corpus_and_calibrate(tmp_path):
    path = tmp_path / "corpus.json"
    path.write_bytes(b" " * (MAX_CORPUS_BYTES + 1))
    with pytest.raises(ValueError, match=f"exceeds {MAX_CORPUS_BYTES} bytes"):
        read_corpus(path)
    with pytest.raises(ValueError, match=f"exceeds {MAX_CORPUS_BYTES} bytes"):
        calibrate(path, tmp_path / "proof", _stub_registry())


def test_large_sparse_corpus_is_bounded_and_skips_path_read_helpers(tmp_path, monkeypatch):
    path = tmp_path / "sparse.json"
    with path.open("wb") as handle:
        handle.truncate(10 * 1024 * 1024)

    real_read = os.read
    bytes_read = 0

    def recording_read(fd: int, length: int) -> bytes:
        nonlocal bytes_read
        chunk = real_read(fd, length)
        bytes_read += len(chunk)
        return chunk

    def forbid_unbounded(self: Path, *args, **kwargs):
        raise AssertionError(f"unbounded Path read called on {self}")

    with monkeypatch.context() as mp:
        mp.setattr(os, "read", recording_read)
        mp.setattr(Path, "read_bytes", forbid_unbounded)
        mp.setattr(Path, "read_text", forbid_unbounded)

        with pytest.raises(ValueError, match=f"exceeds {MAX_CORPUS_BYTES} bytes"):
            read_corpus(path)
        read_corpus_bytes = bytes_read

        bytes_read = 0
        with pytest.raises(ValueError, match=f"exceeds {MAX_CORPUS_BYTES} bytes"):
            calibrate(path, tmp_path / "proof", _stub_registry())
        calibrate_bytes = bytes_read

    assert 0 < read_corpus_bytes <= MAX_CORPUS_BYTES + 1
    assert 0 < calibrate_bytes <= MAX_CORPUS_BYTES + 1


def test_exact_max_corpus_bytes_is_accepted(tmp_path):
    path, _ = _paired_with_files(tmp_path)
    raw = path.read_bytes()
    padded = raw + (b" " * (MAX_CORPUS_BYTES - len(raw)))
    path.write_bytes(padded)
    assert len(path.read_bytes()) == MAX_CORPUS_BYTES

    corpus = read_corpus(path)
    assert corpus.name == "fixture"
    report = calibrate(path, tmp_path / "proof", _stub_registry())
    assert report["corpus"] == "fixture"
    assert report["corpus_hash"] == digest_bytes(padded)


def test_read_corpus_handles_short_os_reads(tmp_path, monkeypatch):
    path, _ = paired_manifest(tmp_path)
    real_read = os.read
    calls = 0

    def short_read(fd: int, length: int) -> bytes:
        nonlocal calls
        calls += 1
        return real_read(fd, min(length, 7))

    monkeypatch.setattr(os, "read", short_read)
    corpus = read_corpus(path)
    assert corpus.name == "fixture"
    assert len(corpus.cases) == 2
    assert calls > 1


def test_fifo_and_directory_corpus_are_rejected_without_blocking(tmp_path):
    fifo = tmp_path / "corpus.fifo"
    os.mkfifo(fifo)

    def _timeout(_signum, _frame):
        raise TimeoutError("corpus read blocked on FIFO")

    previous = signal.signal(signal.SIGALRM, _timeout)
    try:
        signal.alarm(2)
        with pytest.raises(ValueError, match="regular file"):
            read_corpus(fifo)
        signal.alarm(2)
        with pytest.raises(ValueError, match="regular file"):
            calibrate(fifo, tmp_path / "proof", _stub_registry())
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)

    directory = tmp_path / "corpus_dir"
    directory.mkdir()
    with pytest.raises(ValueError, match="regular file"):
        read_corpus(directory)
    with pytest.raises(ValueError, match="regular file"):
        calibrate(directory, tmp_path / "proof", _stub_registry())


def test_leaf_symlink_corpus_live_and_dangling_are_rejected(tmp_path):
    real_path, _ = _paired_with_files(tmp_path)
    live_link = tmp_path / "live.json"
    live_link.symlink_to(real_path)
    with pytest.raises(ValueError, match="symbolic link"):
        read_corpus(live_link)
    with pytest.raises(ValueError, match="symbolic link"):
        calibrate(live_link, tmp_path / "proof", _stub_registry())

    dangling_link = tmp_path / "dangling.json"
    dangling_link.symlink_to(tmp_path / "missing.json")
    with pytest.raises(ValueError, match="symbolic link"):
        read_corpus(dangling_link)
    with pytest.raises(ValueError, match="symbolic link"):
        calibrate(dangling_link, tmp_path / "proof", _stub_registry())


def test_symlinked_parent_directory_is_allowed(tmp_path):
    real_dir = tmp_path / "var" / "home" / "corpus"
    real_dir.mkdir(parents=True)
    real_path, _ = _paired_with_files(real_dir)
    expected_hash = digest_bytes(real_path.read_bytes())

    link_dir = tmp_path / "home"
    link_dir.symlink_to(real_dir, target_is_directory=True)
    corpus_via_link = link_dir / "corpus.json"

    assert read_corpus(corpus_via_link).name == "fixture"
    report = calibrate(corpus_via_link, tmp_path / "proof", _stub_registry())
    assert report["corpus"] == "fixture"
    assert report["corpus_hash"] == expected_hash


def test_missing_corpus_raises_file_not_found(tmp_path):
    missing = tmp_path / "missing.json"
    with pytest.raises(FileNotFoundError):
        read_corpus(missing)
    with pytest.raises(FileNotFoundError):
        calibrate(missing, tmp_path / "proof", _stub_registry())


@pytest.mark.parametrize(
    ("payload", "match"),
    [
        (b"\xff\xfe", "UTF-8"),
        (b"{", "valid JSON"),
        (b'{"schema_version": 1, "name": "fixture", "cases": [], "x": NaN}', "JSON constant"),
        (
            b'{"schema_version": 1, "name": "fixture", "cases": [], "x": Infinity}',
            "JSON constant",
        ),
        (
            b'{"schema_version": 1, "name": "fixture", "cases": [], "x": -Infinity}',
            "JSON constant",
        ),
        (b"[]", "JSON object"),
        (b'"fixture"', "JSON object"),
        (b"null", "JSON object"),
    ],
)
def test_invalid_corpus_content_raises_value_error(tmp_path, payload, match):
    path = tmp_path / "corpus.json"
    path.write_bytes(payload)
    with pytest.raises(ValueError, match=match) as exc_info:
        read_corpus(path)
    assert not isinstance(exc_info.value, ValidationError)


def test_json_recursion_error_is_reported_as_invalid_json(tmp_path, monkeypatch):
    # Whether deep nesting exhausts the decoder depends on the Python version,
    # so raise the error directly instead of relying on a nesting depth.
    path, _ = paired_manifest(tmp_path)

    def exhausted(*_args, **_kwargs):
        raise RecursionError("maximum recursion depth exceeded")

    with monkeypatch.context() as mp:
        mp.setattr(calibration_module.json, "loads", exhausted)
        with pytest.raises(ValueError, match="valid JSON") as exc_info:
            read_corpus(path)

    assert not isinstance(exc_info.value, ValidationError)
    assert isinstance(exc_info.value.__cause__, RecursionError)


def test_case_target_with_nul_byte_is_rejected(tmp_path):
    path, data = paired_manifest(tmp_path)
    data["cases"][0]["target"] = "bad\x00"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValidationError, match="NUL"):
        read_corpus(path)


@pytest.mark.parametrize("mode", ["rewrite", "symlink_identical", "oversize", "delete", "fifo"])
def test_mid_run_corpus_change_is_caught_by_calibrate(tmp_path, mode):
    path, _ = _paired_with_files(tmp_path)
    original = path.read_bytes()
    mutated = False

    def mutate_once(_context):
        nonlocal mutated
        if mutated:
            return
        mutated = True
        if mode == "rewrite":
            path.write_bytes(original + b"\n")
        elif mode == "symlink_identical":
            copy = tmp_path / "identical.json"
            copy.write_bytes(original)
            path.unlink()
            path.symlink_to(copy)
        elif mode == "oversize":
            path.write_bytes(b" " * (MAX_CORPUS_BYTES + 1))
        elif mode == "delete":
            path.unlink()
        elif mode == "fifo":
            path.unlink()
            os.mkfifo(path)

    def _timeout(_signum, _frame):
        raise TimeoutError("final corpus check blocked on FIFO")

    previous = signal.signal(signal.SIGALRM, _timeout)
    try:
        signal.alarm(2)
        with pytest.raises(ValueError, match="changed during calibration"):
            calibrate(path, tmp_path / "proof", _stub_registry(mutate_once))
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def test_calibrate_reads_corpus_once_at_start_and_rechecks_at_end(tmp_path, monkeypatch):
    path, _ = _paired_with_files(tmp_path)
    expected_hash = digest_bytes(path.read_bytes())
    real_reader = calibration_module._read_corpus_bytes
    calls: list[Path] = []

    def counting_reader(target_path: Path) -> bytes:
        calls.append(target_path)
        return real_reader(target_path)

    monkeypatch.setattr(calibration_module, "_read_corpus_bytes", counting_reader)
    report = calibrate(path, tmp_path / "proof", _stub_registry())
    resolved = path.parent.resolve() / path.name
    assert calls == [resolved, resolved]
    assert report["corpus_hash"] == expected_hash
