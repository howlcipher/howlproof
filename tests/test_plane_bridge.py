"""The CLI bridge preserves verdicts and fails closed before external ingestion."""

import json
import os
import stat
import sys

import pytest

from howlproof.plane import ingest


def _sample_result(verdict: str = "REJECT") -> dict:
    return {
        "verdict": verdict,
        "run_id": "hp-test",
        "findings": [],
        "artifact": "test",
        "version": "test",
        "target": {},
    }


def test_missing_plane_is_an_error(tmp_path):
    with pytest.raises(ValueError, match="could not start"):
        ingest(
            {
                "verdict": "REJECT",
                "run_id": "hp-test",
                "findings": [],
                "artifact": "test",
                "version": "test",
                "target": {},
            },
            tmp_path / "run",
            executable=str(tmp_path / "absent"),
        )
    record = json.loads((tmp_path / "run" / "plane-ingestion.json").read_text())
    assert record["status"] == "ERROR"
    assert record["authority"] == "ADVISORY"


def test_timeout_is_recorded(tmp_path):
    tool = tmp_path / "slow"
    tool.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(30)\n")
    tool.chmod(0o700)
    with pytest.raises(ValueError, match="timed out"):
        ingest(
            {
                "verdict": "REJECT",
                "run_id": "hp-test",
                "findings": [],
                "artifact": "test",
                "version": "test",
                "target": {},
            },
            tmp_path / "run",
            executable=str(tool),
            timeout=0.05,
        )
    assert json.loads((tmp_path / "run" / "plane-ingestion.json").read_text())["status"] == "ERROR"


def test_reject_survives_successful_reconciliation(tmp_path):
    tool = tmp_path / "plane"
    tool.write_text(
        f"#!{sys.executable}\nfrom pathlib import Path\n"
        "Path('reconciliation.md').write_text('reconciled')\n"
    )
    tool.chmod(0o700)
    result = {
        "verdict": "REJECT",
        "run_id": "hp-test",
        "findings": [],
        "artifact": "test",
        "version": "test",
        "target": {},
    }
    record = ingest(result, tmp_path / "run", executable=str(tool))
    assert record["proof_exit_code"] == 30
    assert record["plane_exit_code"] == 0
    assert record["exit_code"] == 30
    with pytest.raises(FileExistsError):
        ingest(result, tmp_path / "run", executable=str(tool))


def test_real_plane_reject_missing_tool_and_repaired_artifact(tmp_path):
    """Opt-in cross-repository contract test; CI provides an isolated Plane install."""
    import os

    from howlproof.cli import main
    from howlproof.config import ProofConfig, ToolRequired
    from howlproof.engine import evaluate
    from howlproof.evaluators import build_registry

    executable = os.environ.get("HOWLPROOF_PLANE")
    if not executable:
        pytest.skip("set HOWLPROOF_PLANE to run the real Plane CLI contract")
    target = tmp_path / "target"
    target.mkdir()
    source = target / "config.py"
    source.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    config = ProofConfig.model_validate(
        {
            "schema_version": 1,
            "artifact": "plane-contract",
            "profiles": ["secrets.scan"],
            "acceptance": [
                {"id": "AC-1", "requirement": "checks_pass", "checks": ["secrets.scan"]}
            ],
        }
    )
    registry = build_registry()
    rejected = evaluate(target, config, registry, tmp_path / "evidence")
    assert rejected["verdict"] == "REJECT"
    # Resolve the exact generated bundle; there is only one in this fresh test root.
    bundle = next(
        p
        for p in (tmp_path / "evidence").iterdir()
        if p.is_dir() and (p / "manifest.json").exists()
    )
    assert (
        main(
            [
                "plane",
                str(bundle),
                "--run-dir",
                str(tmp_path / "reject"),
                "--executable",
                executable,
            ]
        )
        == 30
    )
    source.write_text('AWS_KEY = "from-environment"\n')
    repaired = evaluate(target, config, registry, tmp_path / "repaired-evidence")
    assert repaired["verdict"] != "REJECT"
    record = ingest(repaired, tmp_path / "repaired", executable=executable)
    assert record["proof_exit_code"] != 30
    missing = config.model_copy(
        update={
            "acceptance": [
                ToolRequired(
                    id="AC-2",
                    requirement="tool_required",
                    tools=["howlproof-deliberately-absent-tool"],
                )
            ]
        }
    )
    unavailable = evaluate(target, missing, registry, tmp_path / "missing-evidence")
    assert unavailable["verdict"] != "PROVEN"
    record = ingest(unavailable, tmp_path / "missing", executable=executable)
    assert record["exit_code"] != 0
    (bundle / "result.json").write_text("{}")
    assert (
        main(
            [
                "plane",
                str(bundle),
                "--run-dir",
                str(tmp_path / "tampered"),
                "--executable",
                executable,
            ]
        )
        != 0
    )
    assert not (tmp_path / "tampered").exists()


@pytest.mark.parametrize("timeout", [0, -1, float("nan"), float("inf")])
def test_invalid_deadline_creates_no_run(tmp_path, timeout):
    with pytest.raises(ValueError, match="finite positive"):
        ingest({}, tmp_path / "run", timeout=timeout)
    assert not (tmp_path / "run").exists()


def test_success_without_report_is_not_ingestion(tmp_path):
    tool = tmp_path / "pretend-plane"
    tool.write_text(f"#!{sys.executable}\n")
    tool.chmod(0o700)
    result = {
        "verdict": "PROVEN",
        "run_id": "hp-test",
        "findings": [],
        "artifact": "test",
        "version": "test",
        "target": {},
    }
    with pytest.raises(ValueError, match="without a reconciliation report"):
        ingest(result, tmp_path / "run", executable=str(tool))
    record = json.loads((tmp_path / "run" / "plane-ingestion.json").read_text())
    assert record["status"] == "ERROR"


@pytest.mark.parametrize("timeout", [True, False, "5", None])
def test_bool_and_non_numeric_timeout_rejected(tmp_path, timeout):
    with pytest.raises(ValueError, match="finite positive"):
        ingest(
            _sample_result(),
            tmp_path / "run",
            executable=str(tmp_path / "absent"),
            timeout=timeout,
        )
    assert not (tmp_path / "run").exists()


def test_dangling_leaf_symlink_run_dir_refused(tmp_path):
    missing_target = tmp_path / "missing-target"
    link = tmp_path / "run"
    link.symlink_to(missing_target)
    ran = tmp_path / "tool-ran"
    tool = tmp_path / "plane"
    tool.write_text(
        f"#!{sys.executable}\nfrom pathlib import Path\nPath({str(ran)!r}).write_text('ran')\n"
    )
    tool.chmod(0o700)
    with pytest.raises(FileExistsError):
        ingest(_sample_result(), link, executable=str(tool))
    assert not missing_target.exists()
    assert link.is_symlink()
    assert os.readlink(link) == str(missing_target)
    assert not ran.exists()


def test_live_leaf_symlink_run_dir_refused(tmp_path):
    target_dir = tmp_path / "real-dir"
    target_dir.mkdir()
    if os.name == "posix":
        target_dir.chmod(0o755)
    before_mode = stat.S_IMODE(target_dir.stat().st_mode)
    link = tmp_path / "run"
    link.symlink_to(target_dir)
    ran = tmp_path / "tool-ran"
    tool = tmp_path / "plane"
    tool.write_text(
        f"#!{sys.executable}\nfrom pathlib import Path\nPath({str(ran)!r}).write_text('ran')\n"
    )
    tool.chmod(0o700)
    with pytest.raises(FileExistsError):
        ingest(_sample_result(), link, executable=str(tool))
    assert list(target_dir.iterdir()) == []
    assert stat.S_IMODE(target_dir.stat().st_mode) == before_mode
    assert not ran.exists()


def test_symlinked_parent_dir_and_missing_intermediates_work(tmp_path):
    real_home = tmp_path / "var" / "home"
    real_home.mkdir(parents=True)
    home = tmp_path / "home"
    home.symlink_to(real_home)
    tool = tmp_path / "plane"
    tool.write_text(
        f"#!{sys.executable}\nfrom pathlib import Path\n"
        "Path('reconciliation.md').write_text('reconciled')\n"
    )
    tool.chmod(0o700)

    record = ingest(_sample_result("PROVEN"), home / "run", executable=str(tool))
    assert record["status"] == "RECONCILED"
    assert (real_home / "run" / "plane-ingestion.json").is_file()
    assert (real_home / "run" / "reconciliation.md").is_file()

    nested_record = ingest(
        _sample_result("PROVEN"), home / "nested" / "deep" / "run", executable=str(tool)
    )
    assert nested_record["status"] == "RECONCILED"
    assert (real_home / "nested" / "deep" / "run" / "plane-ingestion.json").is_file()
    assert (real_home / "nested" / "deep" / "run" / "reconciliation.md").is_file()


def test_symlinked_reconciliation_report_rejected(tmp_path):
    outside = tmp_path / "outside.md"
    outside.write_text("outside-report\n", encoding="utf-8")
    if os.name == "posix":
        outside.chmod(0o644)
    before_mode = stat.S_IMODE(outside.stat().st_mode)
    tool = tmp_path / "plane"
    tool.write_text(
        f"#!{sys.executable}\nfrom pathlib import Path\n"
        f"Path('reconciliation.md').symlink_to({str(outside)!r})\n"
    )
    tool.chmod(0o700)

    with pytest.raises(ValueError, match="without a reconciliation report"):
        ingest(_sample_result("PROVEN"), tmp_path / "run", executable=str(tool))

    record = json.loads((tmp_path / "run" / "plane-ingestion.json").read_text(encoding="utf-8"))
    assert record["status"] == "ERROR"
    assert outside.read_text(encoding="utf-8") == "outside-report\n"
    assert stat.S_IMODE(outside.stat().st_mode) == before_mode


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes only")
def test_planted_symlink_in_run_dir_does_not_chmod_outside_target(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("keep-me\n", encoding="utf-8")
    outside.chmod(0o644)
    tool = tmp_path / "plane"
    tool.write_text(
        f"#!{sys.executable}\nfrom pathlib import Path\n"
        "Path('reconciliation.md').write_text('reconciled')\n"
        f"Path('extra').symlink_to({str(outside)!r})\n"
    )
    tool.chmod(0o700)

    record = ingest(_sample_result("PROVEN"), tmp_path / "run", executable=str(tool))
    assert record["status"] == "RECONCILED"
    assert stat.S_IMODE(outside.stat().st_mode) == 0o644
    assert outside.read_text(encoding="utf-8") == "keep-me\n"


@pytest.mark.parametrize("kind", ["live_symlink", "dangling_symlink", "hard_link"])
def test_planted_plane_ingestion_link_does_not_overwrite_outside_target(tmp_path, kind):
    if kind == "dangling_symlink":
        outside = tmp_path / "never-created.json"
        link_stmt = f"Path('plane-ingestion.json').symlink_to({str(outside)!r})"
    else:
        outside = tmp_path / "outside.json"
        outside.write_text("original-outside\n", encoding="utf-8")
        if os.name == "posix":
            outside.chmod(0o644)
        if kind == "live_symlink":
            link_stmt = f"Path('plane-ingestion.json').symlink_to({str(outside)!r})"
        else:
            link_stmt = f"os.link({str(outside)!r}, 'plane-ingestion.json')"

    tool = tmp_path / "plane"
    tool.write_text(
        f"#!{sys.executable}\nimport os\nfrom pathlib import Path\n"
        "Path('reconciliation.md').write_text('reconciled')\n"
        f"{link_stmt}\n"
    )
    tool.chmod(0o700)

    record = ingest(_sample_result("PROVEN"), tmp_path / "run", executable=str(tool))
    assert record["status"] == "RECONCILED"

    if kind == "dangling_symlink":
        assert not outside.exists()
    else:
        assert outside.read_text(encoding="utf-8") == "original-outside\n"
        if os.name == "posix":
            assert stat.S_IMODE(outside.stat().st_mode) == 0o644

    record_path = tmp_path / "run" / "plane-ingestion.json"
    record_stat = record_path.lstat()
    assert stat.S_ISREG(record_stat.st_mode)
    if os.name == "posix":
        assert stat.S_IMODE(record_stat.st_mode) == 0o600
    written = json.loads(record_path.read_text(encoding="utf-8"))
    assert written["status"] == "RECONCILED"


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes only")
def test_private_permissions_under_zero_umask(tmp_path):
    observed = tmp_path / "observed-modes.json"
    tool = tmp_path / "plane"
    tool.write_text(
        f"#!{sys.executable}\nimport json, os, stat\nfrom pathlib import Path\n"
        "names = ['.', 'proof-result.json', 'findings.yaml', 'stdout.txt', 'stderr.txt']\n"
        "modes = {n: stat.S_IMODE(os.lstat(n).st_mode) for n in names}\n"
        f"Path({str(observed)!r}).write_text(json.dumps(modes), encoding='utf-8')\n"
        "Path('reconciliation.md').write_text('reconciled', encoding='utf-8')\n"
    )
    tool.chmod(0o700)

    previous_umask = os.umask(0)
    try:
        record = ingest(_sample_result("PROVEN"), tmp_path / "run", executable=str(tool))
    finally:
        os.umask(previous_umask)

    assert record["status"] == "RECONCILED"
    during_run = json.loads(observed.read_text(encoding="utf-8"))
    assert during_run["."] == 0o700
    for name in ("proof-result.json", "findings.yaml", "stdout.txt", "stderr.txt"):
        assert during_run[name] == 0o600, name

    run_dir = tmp_path / "run"
    assert stat.S_IMODE(run_dir.lstat().st_mode) == 0o700
    for name in (
        "proof-result.json",
        "findings.yaml",
        "stdout.txt",
        "stderr.txt",
        "plane-ingestion.json",
        "reconciliation.md",
    ):
        assert stat.S_IMODE((run_dir / name).lstat().st_mode) == 0o600, name
