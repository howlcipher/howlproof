"""Contract tests for scheduled regression replay of VERIFIED_FIXED findings."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import pytest
import yaml

from howlproof.cli import main
from howlproof.evaluators.supplychain import PINNED, USES


def _snapshot_tree(root: Path) -> dict[str, str]:
    """Recursive SHA-256 snapshot of every file, symlink, and empty directory under root."""
    snapshot: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        current = Path(dirpath)
        rel_dir = current.relative_to(root).as_posix()
        if rel_dir != ".":
            snapshot[f"dir:{rel_dir}"] = "dir"
        for name in filenames:
            path = current / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                snapshot[f"link:{rel}"] = os.readlink(path)
            else:
                snapshot[f"file:{rel}"] = hashlib.sha256(path.read_bytes()).hexdigest()
    return snapshot


def _git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "HowlProof Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "HowlProof Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }
    completed = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    return completed.stdout.strip()


def _synthetic_token() -> str:
    return "gh" + "p_" + "A" * 36


def _build_three_commit_fixture(tmp_path: Path) -> dict[str, Any]:
    """Create a 3-commit Git repo and a historical ledger with one VERIFIED_FIXED finding.

    Commit 1: introduces a synthetic credential pattern -> evaluated into historical_ledger.
    Commit 2: removes the credential pattern -> verify-fix records VERIFIED_FIXED.
    Commit 3: re-introduces the exact same credential pattern.
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "howlproof.yaml").write_text(
        "schema_version: 1\n"
        "artifact: replay-fixture\n"
        "profiles:\n"
        "  - secrets.scan\n"
        "exclusions:\n"
        "  - check: deps.audit\n"
        "    reason: Offline local test fixture exclusion.\n"
        "    expires: 2027-01-01\n",
        encoding="utf-8",
    )
    (repo / "app.py").write_text(f'TOKEN_VALUE = "{_synthetic_token()}"\n', encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "commit 1: defective")
    commit1 = _git(repo, "rev-parse", "HEAD")

    historical_ledger = tmp_path / "historical-ledger"
    eval_code = main(
        [
            "evaluate",
            str(repo),
            "--evidence-root",
            str(historical_ledger),
            "--json",
        ]
    )
    assert eval_code in {10, 20, 30, 40}

    bundles = sorted(p for p in historical_ledger.glob("hp-*") if p.is_dir())
    assert len(bundles) == 1
    first_bundle = bundles[0]
    first_result = json.loads((first_bundle / "result.json").read_text(encoding="utf-8"))
    assert len(first_result["findings"]) == 1
    finding_id = first_result["findings"][0]["id"]
    fingerprint = first_result["findings"][0]["fingerprint"]

    (repo / "app.py").write_text("TOKEN_VALUE = None\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "commit 2: fixed")
    commit2 = _git(repo, "rev-parse", "HEAD")

    verify_code = main(
        [
            "verify-fix",
            finding_id,
            "--bundle",
            str(first_bundle),
            "--target",
            str(repo),
            "--evidence-root",
            str(historical_ledger),
            "--json",
        ]
    )
    assert verify_code == 0

    (repo / "app.py").write_text(f'TOKEN_VALUE = "{_synthetic_token()}"\n', encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "commit 3: regressed")
    commit3 = _git(repo, "rev-parse", "HEAD")

    return {
        "repo": repo,
        "ledger": historical_ledger,
        "first_bundle": first_bundle,
        "finding_id": finding_id,
        "fingerprint": fingerprint,
        "commit1": commit1,
        "commit2": commit2,
        "commit3": commit3,
    }


def test_replay_fixed_still_fixed_leaves_ledger_and_repo_unchanged(tmp_path, capsys):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()

    ledger_before = _snapshot_tree(fixture["ledger"])
    repo_before = _snapshot_tree(fixture["repo"])
    output_root = tmp_path / "replay-out"

    code = main(
        [
            "replay-fixed",
            "--ledger",
            str(fixture["ledger"]),
            "--repo",
            str(fixture["repo"]),
            "--revision",
            fixture["commit2"],
            "--output-root",
            str(output_root),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0, captured.err

    report = json.loads(captured.out)
    assert report["schema"] == "howlproof.replay_fixed/v1"
    assert report["authority"] == "ADVISORY"
    assert report["status"] == "STILL_FIXED"
    assert report["revisions"] == [fixture["commit2"]]
    assert report["counts"] == {"still_fixed": 1, "regressed": 0, "inconclusive": 0}
    assert len(report["results"]) == 1

    item = report["results"][0]
    assert item["revision"] == fixture["commit2"]
    assert item["artifact"] == "replay-fixture"
    assert item["finding_id"] == fixture["finding_id"]
    assert item["fingerprint"] == fixture["fingerprint"]
    assert item["check_id"] == "secrets.scan"
    assert item["status"] == "STILL_FIXED"
    assert item["replay_outcome"] == "NOT_REPRODUCED"
    assert item["evidence_bundle"] is not None
    assert Path(item["evidence_bundle"]).resolve().is_relative_to(output_root.resolve())
    assert item["reason"]
    assert item["limitation"]

    report_path = output_root / report["run_id"] / "replay-report.json"
    assert report_path.is_file()
    assert stat.S_IMODE(report_path.stat().st_mode) == 0o600
    assert json.loads(report_path.read_text(encoding="utf-8"))["status"] == "STILL_FIXED"

    assert _snapshot_tree(fixture["ledger"]) == ledger_before
    assert _snapshot_tree(fixture["repo"]) == repo_before


def test_replay_fixed_detects_regression_across_revisions(tmp_path, capsys):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()

    ledger_before = _snapshot_tree(fixture["ledger"])
    repo_before = _snapshot_tree(fixture["repo"])
    output_root = tmp_path / "replay-out"

    code = main(
        [
            "replay-fixed",
            "--ledger",
            str(fixture["ledger"]),
            "--repo",
            str(fixture["repo"]),
            "--revision",
            fixture["commit2"],
            "--revision",
            fixture["commit3"],
            "--output-root",
            str(output_root),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 30, captured.err

    report = json.loads(captured.out)
    assert report["status"] == "REGRESSED"
    assert report["revisions"] == [fixture["commit2"], fixture["commit3"]]
    assert report["counts"] == {"still_fixed": 1, "regressed": 1, "inconclusive": 0}

    by_rev = {row["revision"]: row for row in report["results"]}
    assert by_rev[fixture["commit2"]]["status"] == "STILL_FIXED"
    assert by_rev[fixture["commit3"]]["status"] == "REGRESSED"
    assert by_rev[fixture["commit3"]]["replay_outcome"] == "CONFIRMED"
    assert by_rev[fixture["commit3"]]["replay_steps"]
    assert by_rev[fixture["commit3"]]["evidence_bundle"] is not None
    assert (
        Path(by_rev[fixture["commit3"]]["evidence_bundle"])
        .resolve()
        .is_relative_to(output_root.resolve())
    )

    assert _snapshot_tree(fixture["ledger"]) == ledger_before
    assert _snapshot_tree(fixture["repo"]) == repo_before


def test_replay_fixed_tampered_historical_bundle_is_inconclusive(tmp_path, capsys):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()

    # Tamper an indexed file inside the historical bundle.
    target_json = fixture["first_bundle"] / "result.json"
    target_json.write_text(target_json.read_text(encoding="utf-8") + "\n", encoding="utf-8")

    output_root = tmp_path / "replay-out"
    code = main(
        [
            "replay-fixed",
            "--ledger",
            str(fixture["ledger"]),
            "--repo",
            str(fixture["repo"]),
            "--revision",
            fixture["commit2"],
            "--output-root",
            str(output_root),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 40
    report = json.loads(captured.out)
    assert report["status"] == "INSUFFICIENT_EVIDENCE"
    assert report["counts"] == {"still_fixed": 0, "regressed": 0, "inconclusive": 1}
    item = report["results"][0]
    assert item["status"] == "INCONCLUSIVE"
    assert "integrity" in item["reason"].lower() or "tamper" in item["reason"].lower()
    assert item["limitation"]


def test_replay_fixed_missing_historical_bundle_is_inconclusive(tmp_path, capsys):
    import shutil

    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()

    shutil.rmtree(fixture["first_bundle"])

    output_root = tmp_path / "replay-out"
    code = main(
        [
            "replay-fixed",
            "--ledger",
            str(fixture["ledger"]),
            "--repo",
            str(fixture["repo"]),
            "--revision",
            fixture["commit2"],
            "--output-root",
            str(output_root),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 40
    report = json.loads(captured.out)
    assert report["status"] == "INSUFFICIENT_EVIDENCE"
    assert report["counts"] == {"still_fixed": 0, "regressed": 0, "inconclusive": 1}
    item = report["results"][0]
    assert item["status"] == "INCONCLUSIVE"
    assert "missing" in item["reason"].lower() or "no intact" in item["reason"].lower()
    assert item["limitation"]


def test_replay_fixed_zero_verified_fixed_findings_returns_40(tmp_path, capsys):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()

    empty_ledger = tmp_path / "empty-ledger"
    empty_ledger.mkdir()
    output_root = tmp_path / "replay-out"

    code = main(
        [
            "replay-fixed",
            "--ledger",
            str(empty_ledger),
            "--repo",
            str(fixture["repo"]),
            "--revision",
            fixture["commit2"],
            "--output-root",
            str(output_root),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 40
    report = json.loads(captured.out)
    assert report["schema"] == "howlproof.replay_fixed/v1"
    assert report["authority"] == "ADVISORY"
    assert report["status"] == "INSUFFICIENT_EVIDENCE"
    assert report["results"] == []
    assert report["counts"] == {"still_fixed": 0, "regressed": 0, "inconclusive": 0}
    assert report["reason"]
    assert (output_root / report["run_id"] / "replay-report.json").is_file()


def test_replay_fixed_artifact_filter(tmp_path, capsys):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()

    output_root = tmp_path / "replay-out"
    code = main(
        [
            "replay-fixed",
            "--ledger",
            str(fixture["ledger"]),
            "--repo",
            str(fixture["repo"]),
            "--revision",
            fixture["commit2"],
            "--output-root",
            str(output_root),
            "--artifact",
            "other-artifact",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 40
    report = json.loads(captured.out)
    assert report["artifact_filter"] == "other-artifact"
    assert report["status"] == "INSUFFICIENT_EVIDENCE"
    assert report["results"] == []


@pytest.mark.parametrize(
    "case",
    [
        "equal_ledger",
        "inside_ledger",
        "parent_of_ledger",
        "equal_repo",
        "inside_repo",
        "parent_of_repo",
        "symlink_output",
        "symlink_output_ancestor",
        "symlink_ledger",
        "symlink_repo",
    ],
)
def test_replay_fixed_rejects_path_overlaps_and_symlinks(tmp_path, capsys, case):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()

    ledger = fixture["ledger"]
    repo = fixture["repo"]
    output_root = tmp_path / "clean-out"

    if case == "equal_ledger":
        output_root = ledger
    elif case == "inside_ledger":
        output_root = ledger / "nested"
    elif case == "parent_of_ledger":
        output_root = ledger.parent
    elif case == "equal_repo":
        output_root = repo
    elif case == "inside_repo":
        output_root = repo / "nested"
    elif case == "parent_of_repo":
        output_root = repo.parent
    elif case == "symlink_output":
        real_out = tmp_path / "real-out"
        real_out.mkdir()
        output_root = tmp_path / "link-out"
        output_root.symlink_to(real_out)
    elif case == "symlink_output_ancestor":
        real_out = tmp_path / "real-out"
        real_out.mkdir()
        link_parent = tmp_path / "link-parent"
        link_parent.symlink_to(real_out)
        output_root = link_parent / "nested-new-out"
    elif case == "symlink_ledger":
        link_ledger = tmp_path / "link-ledger"
        link_ledger.symlink_to(ledger)
        ledger = link_ledger
    elif case == "symlink_repo":
        link_repo = tmp_path / "link-repo"
        link_repo.symlink_to(repo)
        repo = link_repo

    code = main(
        [
            "replay-fixed",
            "--ledger",
            str(ledger),
            "--repo",
            str(repo),
            "--revision",
            fixture["commit2"],
            "--output-root",
            str(output_root),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert json.loads(captured.err)["error"]


@pytest.mark.parametrize("bad_rev", ["nonexistent-ref-xyz", "--all", ""])
def test_replay_fixed_rejects_invalid_revision(tmp_path, capsys, bad_rev):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()

    output_root = tmp_path / "replay-out"
    code = main(
        [
            "replay-fixed",
            "--ledger",
            str(fixture["ledger"]),
            "--repo",
            str(fixture["repo"]),
            f"--revision={bad_rev}",
            "--output-root",
            str(output_root),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert json.loads(captured.err)["error"]


def test_replay_fixed_exits_4_on_integrity_violation(tmp_path, monkeypatch, capsys):
    from howlproof.reproduce import NOT_SUPPORTED, ReplayResult

    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()

    monkeypatch.setattr(
        "howlproof.regression_replay.replay",
        lambda *args, **kwargs: ReplayResult(
            NOT_SUPPORTED, "simulated mutation", [], integrity_violation=True
        ),
    )
    output_root = tmp_path / "replay-out"
    code = main(
        [
            "replay-fixed",
            "--ledger",
            str(fixture["ledger"]),
            "--repo",
            str(fixture["repo"]),
            "--revision",
            fixture["commit2"],
            "--output-root",
            str(output_root),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 4
    assert "mutat" in json.loads(captured.err)["error"].lower()


def test_replay_fixed_exits_4_on_evaluate_integrity_violation(tmp_path, monkeypatch, capsys):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()

    monkeypatch.setattr(
        "howlproof.regression_replay.evaluate",
        lambda **kwargs: {
            "run_id": "hp-mutated",
            "path": str(kwargs["evidence_root"] / "hp-mutated"),
            "deciding_rule": "integrity",
            "findings": [],
            "checks": [{"check_id": "secrets.scan", "status": "VERIFIED"}],
            "target": {
                "tree_digest_before": "aaa",
                "tree_digest_after": "bbb",
            },
        },
    )
    output_root = tmp_path / "replay-out"
    code = main(
        [
            "replay-fixed",
            "--ledger",
            str(fixture["ledger"]),
            "--repo",
            str(fixture["repo"]),
            "--revision",
            fixture["commit2"],
            "--output-root",
            str(output_root),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 4
    assert "mutat" in json.loads(captured.err)["error"].lower()


def test_replay_fixed_unavailable_check_is_inconclusive_not_still_fixed(
    tmp_path, monkeypatch, capsys
):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()

    monkeypatch.setattr(
        "howlproof.regression_replay.evaluate",
        lambda **kwargs: {
            "run_id": "hp-unavail",
            "path": str(kwargs["evidence_root"] / "hp-unavail"),
            "deciding_rule": "coverage",
            "findings": [],
            "checks": [
                {
                    "check_id": "secrets.scan",
                    "status": "UNAVAILABLE",
                    "reason": "simulated missing scanner",
                }
            ],
            "target": {
                "tree_digest_before": "same",
                "tree_digest_after": "same",
            },
        },
    )
    output_root = tmp_path / "replay-out"
    code = main(
        [
            "replay-fixed",
            "--ledger",
            str(fixture["ledger"]),
            "--repo",
            str(fixture["repo"]),
            "--revision",
            fixture["commit2"],
            "--output-root",
            str(output_root),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 40
    report = json.loads(captured.out)
    assert report["status"] == "INSUFFICIENT_EVIDENCE"
    assert report["results"][0]["status"] == "INCONCLUSIVE"
    assert "UNAVAILABLE" in report["results"][0]["reason"]


def test_replay_fixed_human_summary_output(tmp_path, capsys):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()

    output_root = tmp_path / "replay-out"
    code = main(
        [
            "replay-fixed",
            "--ledger",
            str(fixture["ledger"]),
            "--repo",
            str(fixture["repo"]),
            "--revision",
            fixture["commit2"],
            "--output-root",
            str(output_root),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert "STILL_FIXED" in captured.out
    assert "replay-report.json" in captured.out


@pytest.mark.parametrize(
    "member_kind",
    ["absolute", "traversal", "symlink", "hardlink", "fifo"],
)
def test_safe_extract_tar_rejects_unsafe_members(tmp_path, member_kind):
    from howlproof.regression_replay import _safe_extract_tar

    tar_path = tmp_path / "bad.tar"
    with tarfile.open(tar_path, "w") as archive:
        if member_kind == "absolute":
            info = tarfile.TarInfo("/etc/evil.txt")
            data = b"x"
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        elif member_kind == "traversal":
            info = tarfile.TarInfo("../escape.txt")
            data = b"x"
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        elif member_kind == "symlink":
            info = tarfile.TarInfo("link.txt")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            archive.addfile(info)
        elif member_kind == "hardlink":
            info = tarfile.TarInfo("hard.txt")
            info.type = tarfile.LNKTYPE
            info.linkname = "other.txt"
            archive.addfile(info)
        elif member_kind == "fifo":
            info = tarfile.TarInfo("pipe")
            info.type = tarfile.FIFOTYPE
            archive.addfile(info)

    dest = tmp_path / "dest"
    with pytest.raises(ValueError):
        _safe_extract_tar(tar_path, dest)


def test_workflow_replay_fixed_static_validation():
    workflow_path = Path(__file__).resolve().parents[1] / ".github/workflows/replay-fixed.yml"
    assert workflow_path.is_file()
    content = workflow_path.read_text(encoding="utf-8")
    doc = yaml.safe_load(content)
    assert isinstance(doc, dict)
    assert doc.get("permissions") == {"contents": "read"}
    triggers = doc.get("on") or doc.get(True)
    assert isinstance(triggers, dict)
    assert "schedule" in triggers
    assert "workflow_dispatch" in triggers

    uses = [match.group(1).strip().strip("\"'") for match in USES.finditer(content)]
    assert uses, "workflow must reference pinned actions"
    for ref in uses:
        _, sep, sha = ref.partition("@")
        assert sep == "@" and PINNED.match(sha), f"action not commit-pinned: {ref}"


def test_interop_lists_replay_fixed(capsys):
    code = main(["interop", "--json"])
    assert code == 0
    descriptor = json.loads(capsys.readouterr().out)
    commands = {tuple(item["path"]): item for item in descriptor["commands"]}
    assert ("replay-fixed",) in commands
    entry = commands[("replay-fixed",)]
    assert entry["json"] is True
    assert entry.get("emits") == ["howlproof.replay_fixed/v1"]
    for flag in (
        "--ledger",
        "--repo",
        "--revision",
        "--output-root",
        "--artifact",
        "--config",
        "--allow-network",
        "--json",
    ):
        assert flag in entry["flags"]


@pytest.mark.parametrize("member_kind", ["chr", "blk"])
def test_safe_extract_tar_rejects_device_nodes(tmp_path, member_kind):
    from howlproof.regression_replay import _safe_extract_tar

    tar_path = tmp_path / "device.tar"
    with tarfile.open(tar_path, "w") as archive:
        info = tarfile.TarInfo("devnode")
        info.type = tarfile.CHRTYPE if member_kind == "chr" else tarfile.BLKTYPE
        archive.addfile(info)

    with pytest.raises(ValueError, match="unsafe tar member"):
        _safe_extract_tar(tar_path, tmp_path / "dest")


def test_safe_extract_tar_enforces_member_and_byte_caps(tmp_path, monkeypatch):
    from howlproof import regression_replay as rr

    dir_tar = tmp_path / "dirs.tar"
    with tarfile.open(dir_tar, "w") as archive:
        for i in range(4):
            info = tarfile.TarInfo(f"d{i}")
            info.type = tarfile.DIRTYPE
            archive.addfile(info)
    monkeypatch.setattr(rr, "MAX_TAR_MEMBERS", 3)
    with pytest.raises(ValueError, match="tar members"):
        rr._safe_extract_tar(dir_tar, tmp_path / "dest-dirs")

    monkeypatch.setattr(rr, "MAX_TAR_MEMBERS", 100)
    monkeypatch.setattr(rr, "MAX_EXTRACTED_BYTES", 5)
    bytes_tar = tmp_path / "bytes.tar"
    with tarfile.open(bytes_tar, "w") as archive:
        for i in range(2):
            data = b"abcd"
            info = tarfile.TarInfo(f"f{i}.txt")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    with pytest.raises(ValueError, match="cumulative"):
        rr._safe_extract_tar(bytes_tar, tmp_path / "dest-bytes")


def test_reject_symlink_ancestor_with_existing_child(tmp_path, capsys):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()

    real_parent = tmp_path / "real-parent"
    existing_child = real_parent / "existing-out"
    existing_child.mkdir(parents=True)
    link_parent = tmp_path / "link-parent"
    link_parent.symlink_to(real_parent)

    code = main(
        [
            "replay-fixed",
            "--ledger",
            str(fixture["ledger"]),
            "--repo",
            str(fixture["repo"]),
            "--revision",
            fixture["commit2"],
            "--output-root",
            str(link_parent / "existing-out"),
            "--json",
        ]
    )
    err = capsys.readouterr().err
    assert code == 2
    assert "symlink" in err.lower()


def test_replay_fixed_stdout_is_scrubbed_like_report(tmp_path, capsys, monkeypatch):
    from howlproof import regression_replay as rr
    from howlproof.reproduce import ReplayResult, StepOutcome

    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()
    secret = _synthetic_token()

    monkeypatch.setattr(rr, "_has_supported_reproduction", lambda _finding: True)
    monkeypatch.setattr(
        rr,
        "replay",
        lambda *_args, **_kwargs: ReplayResult(
            "NOT_REPRODUCED",
            f"checked with {secret}",
            [StepOutcome("probe", "command", False, {"stdout": f"token={secret}"})],
        ),
    )

    output_root = tmp_path / "replay-out"
    code = main(
        [
            "replay-fixed",
            "--ledger",
            str(fixture["ledger"]),
            "--repo",
            str(fixture["repo"]),
            "--revision",
            fixture["commit2"],
            "--output-root",
            str(output_root),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert secret not in captured.out
    assert "[REDACTED]" in captured.out
    report = json.loads(captured.out)
    disk_report = json.loads(Path(report["report_path"]).read_text(encoding="utf-8"))
    assert report == disk_report
