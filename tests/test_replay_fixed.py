"""Contract tests for scheduled regression replay of VERIFIED_FIXED findings."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import time
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from howlproof import regression_replay as rr
from howlproof.cli import main
from howlproof.evaluators.supplychain import PINNED, USES
from howlproof.target import Target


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


def _git(repo: Path, *args: str, stdin: str | None = None) -> str:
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
        input=stdin,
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
    expires = (date.today() + timedelta(days=365)).isoformat()
    (repo / "howlproof.yaml").write_text(
        "schema_version: 1\n"
        "artifact: replay-fixture\n"
        "profiles:\n"
        "  - secrets.scan\n"
        "exclusions:\n"
        "  - check: deps.audit\n"
        "    reason: Offline local test fixture exclusion.\n"
        f"    expires: {expires}\n",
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
    [row] = report["materialized"]
    assert (row["revision"], row["files"]) == (fixture["commit2"], 0)
    assert "no finding" in row["error"]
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


def _plain_repo(tmp_path: Path, files: dict[str, str]) -> tuple[Path, str]:
    repo = tmp_path / "plain-repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    for name, content in files.items():
        (repo / name).write_text(content, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "plain")
    return repo, _git(repo, "rev-parse", "HEAD")


@pytest.mark.parametrize(
    ("mode", "name"),
    [
        (b"100644", b"/etc/evil.txt"),
        (b"100644", b"../escape.txt"),
        (b"100644", b"a/./b"),
        (b"100644", b"a//b"),
        (b"100644", b""),
        (b"100644", b".git/config"),
        (b"100644", b"sub/.GiT/config"),
        (b"120000", b"../link"),
        (b"100644", b"bad-\xff-name"),
        (b"010644", b"pipe"),
        (b"060000", b"devnode"),
        (b"020000", b"chardev"),
    ],
)
def test_materialiser_rejects_unsafe_entries(tmp_path, monkeypatch, mode, name):
    repo, sha = _plain_repo(tmp_path, {"ok.txt": "ok\n"})
    oid = _git(repo, "rev-parse", f"{sha}:ok.txt").encode()
    listing = mode + b" blob " + oid + b"\t" + name + b"\0"
    monkeypatch.setattr(rr, "_read_listing", lambda *_args: listing)

    with pytest.raises(ValueError, match="refusing"):
        rr._materialise_revision(repo, sha, tmp_path / "dest", rr._Materialised())
    assert not (tmp_path / "escape.txt").exists()
    assert not (tmp_path / "dest").exists()


def test_materialiser_enforces_entry_file_and_byte_caps(tmp_path, monkeypatch):
    repo, sha = _plain_repo(tmp_path, {"f0.txt": "abcd", "f1.txt": "abcd"})

    for constant, limit, message in (
        ("MAX_TREE_ENTRIES", 1, "tree entries"),
        ("MAX_FILES", 1, "files"),
        ("MAX_EXTRACTED_BYTES", 5, "cumulative"),
        ("MAX_LISTING_BYTES", 5, "listing"),
    ):
        with monkeypatch.context() as patch:
            patch.setattr(rr, constant, limit)
            with pytest.raises(ValueError, match=message):
                rr._materialise_revision(repo, sha, tmp_path / constant, rr._Materialised())


@pytest.mark.parametrize("case", ["committed", "info", "replace"])
def test_replay_fixed_attributes_and_replace_refs_cannot_hide_defect(tmp_path, capsys, case):
    fixture = _build_three_commit_fixture(tmp_path)
    repo = fixture["repo"]
    revision = fixture["commit3"]
    if case == "committed":
        (repo / ".gitattributes").write_text("app.py export-ignore\n", encoding="utf-8")
        _git(repo, "add", ".gitattributes")
        _git(repo, "commit", "-m", "hide")
        revision = _git(repo, "rev-parse", "HEAD")
    elif case == "info":
        (repo / ".git" / "info").mkdir(exist_ok=True)
        (repo / ".git" / "info" / "attributes").write_text(
            "app.py export-ignore\n", encoding="utf-8"
        )
    else:
        _git(repo, "replace", fixture["commit3"], fixture["commit2"])
    capsys.readouterr()

    code, report = _replay_cli(fixture, tmp_path, capsys, revision)
    assert code == 30
    assert report["results"][0]["status"] == "REGRESSED"


def test_replay_fixed_never_runs_target_repo_filters(tmp_path, capsys):
    fixture = _build_three_commit_fixture(tmp_path)
    repo = fixture["repo"]
    marker = tmp_path / "filter-ran"
    _git(repo, "config", "filter.evil.smudge", f"touch '{marker}'; cat")
    (repo / ".git" / "info").mkdir(exist_ok=True)
    (repo / ".git" / "info" / "attributes").write_text("* filter=evil\n", encoding="utf-8")
    capsys.readouterr()

    code, _report = _replay_cli(fixture, tmp_path, capsys, fixture["commit3"])
    assert code == 30
    assert not marker.exists()


def test_replay_fixed_skips_links_submodules_and_oversized_files(tmp_path, capsys, monkeypatch):
    fixture = _build_three_commit_fixture(tmp_path)
    repo = fixture["repo"]
    _git(repo, "checkout", "-b", "extras", fixture["commit2"])
    (repo / "link").symlink_to("app.py")
    (repo / "run.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    (repo / "run.sh").chmod(0o755)
    (repo / "big.bin").write_bytes(b"a" * 5000)
    _git(repo, "add", "link", "run.sh", "big.bin")
    _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{fixture['commit1']},vendor/sub")
    _git(repo, "commit", "-m", "extras")
    revision = _git(repo, "rev-parse", "HEAD")
    capsys.readouterr()
    monkeypatch.setattr("howlproof.target.MAX_FILE_BYTES", 4096)

    code, report = _replay_cli(fixture, tmp_path, capsys, revision)
    assert code == 0
    row = report["materialized"][0]
    assert row["revision"] == revision
    assert row["files"] == 4
    assert row["skipped_count"] == 2
    assert row["skipped"] == [
        {"path": "link", "kind": "symlink"},
        {"path": "vendor/sub", "kind": "submodule"},
    ]
    assert row["error"] == ""

    dest = tmp_path / "dest"
    rr._materialise_revision(repo, revision, dest, rr._Materialised())
    assert stat.S_IMODE((dest / "run.sh").stat().st_mode) == 0o700
    assert stat.S_IMODE((dest / "app.py").stat().st_mode) == 0o600
    assert (dest / "big.bin").read_bytes() == b"a" * 5000
    assert not os.path.lexists(dest / "link")
    assert not os.path.lexists(dest / "vendor" / "sub")


def test_replay_fixed_limits_listed_skipped_entries(tmp_path, capsys):
    fixture = _build_three_commit_fixture(tmp_path)
    repo = fixture["repo"]
    _git(repo, "checkout", "-b", "links", fixture["commit2"])
    for index in range(55):
        (repo / f"link{index:02d}").symlink_to("app.py")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "links")
    capsys.readouterr()

    code, report = _replay_cli(fixture, tmp_path, capsys, _git(repo, "rev-parse", "HEAD"))
    assert code == 0
    assert report["materialized"][0]["skipped_count"] == 55
    assert len(report["materialized"][0]["skipped"]) == 50


@pytest.mark.parametrize("unsafe", [".git", ".GIT"])
def test_replay_fixed_bad_revision_does_not_abort_run(tmp_path, capsys, unsafe):
    fixture = _build_three_commit_fixture(tmp_path)
    repo = fixture["repo"]
    blob = _git(repo, "hash-object", "-w", "--stdin", stdin="[core]\n")
    inner = _git(repo, "mktree", stdin=f"100644 blob {blob}\tconfig\n")
    root = _git(repo, "mktree", stdin=f"040000 tree {inner}\t{unsafe}\n")
    bad = _git(repo, "commit-tree", root, "-m", "crafted")
    capsys.readouterr()

    code, report = _replay_cli(fixture, tmp_path, capsys, bad, fixture["commit2"])
    assert code == 40
    assert [row["status"] for row in report["results"]] == ["INCONCLUSIVE", "STILL_FIXED"]
    assert "unsafe" in report["results"][0]["reason"]
    assert "unsafe" in report["materialized"][0]["error"]
    assert report["materialized"][1]["error"] == ""
    assert Path(report["report_path"]).is_file()


def _fake_git(
    tmp_path: Path,
    monkeypatch,
    cat_file_script: str,
    rev_parse_script: str = ":",
    other: str = "",
) -> None:
    real = shutil.which("git")
    assert real is not None
    bin_dir = tmp_path / "fake-bin"
    bin_dir.mkdir()
    fake = bin_dir / "git"
    fake.write_text(
        "#!/bin/sh\n"
        'case " $* " in\n'
        f'*" cat-file "*) {cat_file_script} ;;\n'
        f'*" rev-parse --verify "*) {rev_parse_script} ;;\n'
        f"{other}"
        "esac\n"
        f'exec "{real}" "$@"\n',
        encoding="utf-8",
    )
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")


def _is_running(pid: int) -> bool:
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0]
    except OSError:
        return False
    return state != "Z"


def test_replay_fixed_hanging_git_hits_deadline_and_leaves_no_child(tmp_path, capsys, monkeypatch):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()
    pids = tmp_path / "pids"
    _fake_git(tmp_path, monkeypatch, f"sleep 30 & echo $$ $! > '{pids}'; wait; exit 1")
    monkeypatch.setattr(rr, "GIT_DEADLINE_SECONDS", 1.0)

    started = time.monotonic()
    code, report = _replay_cli(fixture, tmp_path, capsys, fixture["commit2"])
    assert time.monotonic() - started < 10
    assert code == 40
    assert report["results"][0]["status"] == "INCONCLUSIVE"
    assert "deadline" in report["results"][0]["reason"]
    recorded = [int(value) for value in pids.read_text().split()]
    assert len(recorded) == 2
    for _ in range(100):
        if not any(_is_running(pid) for pid in recorded):
            break
        time.sleep(0.02)
    assert not any(_is_running(pid) for pid in recorded)


def test_replay_fixed_hanging_rev_parse_exits_2_within_the_deadline(tmp_path, capsys, monkeypatch):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()
    pids = tmp_path / "pids"
    _fake_git(tmp_path, monkeypatch, ":", f"sleep 30 & echo $$ $! > '{pids}'; wait; exit 1")
    monkeypatch.setattr(rr, "GIT_DEADLINE_SECONDS", 1.0)
    output_root = tmp_path / "replay-out"

    started = time.monotonic()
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
    assert time.monotonic() - started < 10
    assert code == 2
    assert "deadline" in json.loads(capsys.readouterr().err)["error"]
    assert not output_root.exists()
    recorded = [int(value) for value in pids.read_text().split()]
    assert len(recorded) == 2
    for _ in range(100):
        if not any(_is_running(pid) for pid in recorded):
            break
        time.sleep(0.02)
    assert not any(_is_running(pid) for pid in recorded)


def test_replay_fixed_rev_parse_time_counts_against_the_revision_deadline(
    tmp_path, capsys, monkeypatch
):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()
    # Each call fits the deadline alone; together they do not.
    _fake_git(tmp_path, monkeypatch, "sleep 1.2", "sleep 1.2")
    monkeypatch.setattr(rr, "GIT_DEADLINE_SECONDS", 2.0)

    code, report = _replay_cli(fixture, tmp_path, capsys, fixture["commit2"])
    assert code == 40
    assert report["results"][0]["status"] == "INCONCLUSIVE"
    assert "deadline" in report["materialized"][0]["error"]


def test_replay_fixed_git_stderr_flood_does_not_block(tmp_path, capsys, monkeypatch):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()
    _fake_git(tmp_path, monkeypatch, "head -c 4000000 /dev/zero >&2")
    monkeypatch.setattr(rr, "GIT_DEADLINE_SECONDS", 20.0)

    code, report = _replay_cli(fixture, tmp_path, capsys, fixture["commit2"])
    assert code == 0
    assert report["results"][0]["status"] == "STILL_FIXED"


def test_replay_fixed_enclosing_repository_cannot_hide_defect(tmp_path, capsys, monkeypatch):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()
    enclosing = tmp_path / "enclosing"
    (enclosing / "scratch").mkdir(parents=True)
    _git(enclosing, "init", "-b", "main")
    (enclosing / ".gitignore").write_text("scratch/\n", encoding="utf-8")
    monkeypatch.setattr(tempfile, "tempdir", str(enclosing / "scratch"))
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", "/nonexistent")
    monkeypatch.setenv("GIT_DIR", str(enclosing / ".git"))

    code, report = _replay_cli(fixture, tmp_path, capsys, fixture["commit3"])
    assert code == 30
    assert report["results"][0]["status"] == "REGRESSED"
    assert os.environ["GIT_CEILING_DIRECTORIES"] == "/nonexistent"
    assert os.environ["GIT_DIR"] == str(enclosing / ".git")


def test_replay_fixed_evaluation_seeing_git_is_inconclusive(tmp_path, capsys, monkeypatch):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()
    monkeypatch.setattr(
        rr,
        "evaluate",
        lambda **kwargs: {
            "path": str(kwargs["evidence_root"] / "hp-git"),
            "findings": [],
            "checks": [{"check_id": "secrets.scan", "status": "VERIFIED"}],
            "target": {"is_git": True, "tree_digest_before": "a", "tree_digest_after": "a"},
        },
    )

    code, report = _replay_cli(fixture, tmp_path, capsys, fixture["commit2"])
    assert code == 40
    assert report["results"][0]["status"] == "INCONCLUSIVE"
    assert "Git" in report["results"][0]["reason"]


@pytest.mark.parametrize("case", ["symlink", "lfs", "oversized"])
def test_replay_fixed_unseen_finding_file_is_inconclusive(tmp_path, capsys, monkeypatch, case):
    fixture = _build_three_commit_fixture(tmp_path)
    repo = fixture["repo"]
    _git(repo, "checkout", "-b", "unseen", fixture["commit2"])
    app = repo / "app.py"
    if case == "symlink":
        app.unlink()
        app.symlink_to("howlproof.yaml")
    elif case == "lfs":
        app.write_text(
            "version https://git-lfs.github.com/spec/v1\noid sha256:0\nsize 1\n",
            encoding="utf-8",
        )
    else:
        app.write_text("#" * 5000 + "\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "unseen")
    capsys.readouterr()
    monkeypatch.setattr("howlproof.target.MAX_FILE_BYTES", 4096)

    code, report = _replay_cli(fixture, tmp_path, capsys, _git(repo, "rev-parse", "HEAD"))
    assert code == 40
    item = report["results"][0]
    assert item["status"] == "INCONCLUSIVE"
    expected = {"symlink": "symlink", "lfs": "LFS", "oversized": "too large"}[case]
    assert expected in item["reason"]


def _build_output_fixture(
    tmp_path: Path, capsys: Any, *, tracked: bool, directory: str = "build/pkg"
) -> dict[str, Any]:
    """A VERIFIED_FIXED finding in a file that only include_ignored makes visible.

    HEAD holds the defect again when the file is tracked. Otherwise no revision holds the file.
    """
    repo = tmp_path / "repo"
    output = repo / directory / "app.py"
    output.parent.mkdir(parents=True)
    _git(repo, "init", "-b", "main")
    contract = "schema_version: 1\nartifact: outputs\nprofiles: [secrets.scan]\n"
    (tmp_path / "bare.yaml").write_text(contract, encoding="utf-8")
    contract += f"include_ignored: [{directory}/]\n"
    (repo / "howlproof.yaml").write_text(contract, encoding="utf-8")
    top = Path(directory).parts[0]
    (repo / ".gitignore").write_text(f"{top}/\n", encoding="utf-8")

    def commit(content: str) -> None:
        output.write_text(content, encoding="utf-8")
        _git(repo, "add", ".")
        if tracked:
            _git(repo, "add", "-f", str(output))
        _git(repo, "commit", "--allow-empty", "-m", "step")

    defect = f'TOKEN_VALUE = "{_synthetic_token()}"\n'
    commit(defect)
    ledger = tmp_path / "historical-ledger"
    main(["evaluate", str(repo), "--evidence-root", str(ledger), "--json"])
    evaluated = json.loads(capsys.readouterr().out)
    commit("TOKEN_VALUE = None\n")
    arguments = ["--bundle", evaluated["path"], "--target", str(repo)]
    [finding] = evaluated["findings"]
    assert finding["location"].startswith(f"{directory}/app.py")
    assert main(["verify-fix", finding["id"], *arguments, "--evidence-root", str(ledger)]) == 0
    commit(defect)
    capsys.readouterr()
    return {"repo": repo, "ledger": ledger}


def test_replay_fixed_build_output_missing_from_git_is_inconclusive(tmp_path, capsys):
    fixture = _build_output_fixture(tmp_path, capsys, tracked=False)

    code, report = _replay_cli(fixture, tmp_path, capsys, "HEAD")
    assert code == 40
    assert report["results"][0]["status"] == "INCONCLUSIVE"
    assert "include_ignored" in report["results"][0]["reason"]


def test_replay_fixed_file_in_skipped_directory_is_inconclusive(tmp_path, capsys, monkeypatch):
    with monkeypatch.context() as patched:
        patched.setattr("howlproof.target.SKIP_DIRS", frozenset())
        fixture = _build_output_fixture(
            tmp_path, capsys, tracked=True, directory="node_modules/pkg"
        )

    for config in (None, tmp_path / "bare.yaml"):
        code, report = _replay_cli(fixture, tmp_path, capsys, "HEAD", config=config)
        assert code == 40
        assert report["results"][0]["status"] == "INCONCLUSIVE"
        assert "does not evaluate" in report["results"][0]["reason"]


def test_replay_fixed_tracked_build_output_still_regresses(tmp_path, capsys):
    fixture = _build_output_fixture(tmp_path, capsys, tracked=True)

    code, report = _replay_cli(fixture, tmp_path, capsys, "HEAD")
    assert code == 30
    assert report["results"][0]["status"] == "REGRESSED"


def test_replay_fixed_finding_beneath_submodule_is_unseen():
    record = rr._Materialised(skipped={"vendor": "submodule"})
    root = Path("/nonexistent")
    assert "submodule" in rr._unseen_location({"location": "vendor/a.py:3"}, record, root, [], [])
    assert rr._unseen_location({"location": "gone.py:3"}, record, root, ["gen"], []) == ""


def test_replay_fixed_integrity_violation_keeps_partial_report(tmp_path, capsys, monkeypatch):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()
    real_evaluate = rr.evaluate
    calls: list[str] = []

    def evaluate_then_mutate(**kwargs: Any) -> dict[str, Any]:
        calls.append("x")
        result = real_evaluate(**kwargs)
        if len(calls) == 2:
            result["deciding_rule"] = "integrity"
        return result

    monkeypatch.setattr(rr, "evaluate", evaluate_then_mutate)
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
    assert code == 4
    [report_path] = output_root.glob("*/replay-report.json")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert [row["status"] for row in report["results"]] == ["STILL_FIXED"]
    assert report["status"] == "INSUFFICIENT_EVIDENCE"
    assert "integrity violation" in report["reason"]
    assert len(report["materialized"]) == 2


def test_replay_fixed_unexpected_error_still_writes_report(tmp_path, capsys, monkeypatch):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()

    def boom(**_kwargs: Any) -> None:
        raise RuntimeError("simulated evaluator crash")

    monkeypatch.setattr(rr, "evaluate", boom)
    output_root = tmp_path / "replay-out"
    with pytest.raises(RuntimeError, match="simulated"):
        rr.replay_fixed(fixture["ledger"], fixture["repo"], [fixture["commit2"]], output_root)

    [report_path] = output_root.glob("*/replay-report.json")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["status"] == "INSUFFICIENT_EVIDENCE"
    assert "simulated evaluator crash" in report["reason"]


def test_reject_symlink_path_allows_only_root_level_links(monkeypatch):
    real = Path.is_symlink
    links = {Path("/howl-root-link"), Path("/howl-dir/nested-link")}
    monkeypatch.setattr(Path, "is_symlink", lambda self: self in links or real(self))

    for allowed in ("/howl-root-link", "/howl-root-link/user/repo"):
        rr._reject_symlink_path(Path(allowed), "repo_root")
    for refused in ("/howl-dir/nested-link", "/howl-dir/nested-link/repo"):
        with pytest.raises(ValueError, match="symlink"):
            rr._reject_symlink_path(Path(refused), "repo_root")


@pytest.mark.parametrize("case", ["unrelated", "no-commit"])
def test_replay_fixed_refuses_a_ledger_not_tied_to_the_repository(tmp_path, capsys, case):
    if case == "unrelated":
        fixture = _build_three_commit_fixture(tmp_path)
        capsys.readouterr()
        fixture["repo"], revision = _plain_repo(tmp_path, {"other.txt": "unrelated\n"})
        expected = "not in this repository"
    else:
        artifact = tmp_path / "plain-artifact"
        artifact.mkdir()
        (artifact / "app.py").write_text(f'TOKEN_VALUE = "{_synthetic_token()}"\n')
        ledger = tmp_path / "historical-ledger"
        scan = ["--profile", "secrets.scan", "--evidence-root", str(ledger), "--json"]
        main(["evaluate", str(artifact), *scan])
        evaluated = json.loads(capsys.readouterr().out)
        (artifact / "app.py").write_text("TOKEN_VALUE = None\n")
        [finding] = evaluated["findings"]
        arguments = ["--bundle", evaluated["path"], "--target", str(artifact)]
        assert main(["verify-fix", finding["id"], *arguments, "--evidence-root", str(ledger)]) == 0
        capsys.readouterr()
        repo, revision = _plain_repo(tmp_path, {"app.py": "TOKEN_VALUE = None\n"})
        fixture = {"repo": repo, "ledger": ledger}
        expected = "records no commit"

    code, report = _replay_cli(fixture, tmp_path, capsys, revision)
    assert code == 40
    [item] = report["results"]
    assert item["status"] == "INCONCLUSIVE"
    assert expected in item["reason"]
    assert item["evidence_bundle"] is None
    assert item["replay_outcome"] is None
    assert item["other_open_findings"] == []
    run_dir = tmp_path / "replay-out" / report["run_id"]
    assert [path.name for path in run_dir.iterdir()] == ["replay-report.json"]


_ESCAPER = (
    'function esc(s) { return s.replace(/&/g, "&amp;").replace(/</g, "&lt;")'
    '.replace(/>/g, "&gt;").replace(/"/g, "&quot;"); }\n'
)
_HANDLER = "const row = `<a onclick=\"pick('${esc(name)}')\">x</a>`;\n"
_BOUND = "const row = `<a>${esc(name)}</a>`;\n"
_SINK = 'panel.innerHTML = "<b>" + user + "</b>";\n'
_NEW_SINK = 'setHTML("<i>" + other + "</i>");\n'


def _markup_fixture(tmp_path: Path, capsys: Any) -> dict[str, Any]:
    """Two markup findings in one bundle; only the handler finding is VERIFIED_FIXED."""
    repo, _ = _plain_repo(
        tmp_path,
        {
            "howlproof.yaml": (
                "schema_version: 1\nartifact: markup-fixture\nprofiles: [markup.escaping]\n"
                "markup:\n  sources: ['*.js']\n  escape_functions: [esc]\n"
                "  sink_functions: [innerHTML, setHTML]\n"
            ),
            "view.js": _ESCAPER + _HANDLER + _SINK,
        },
    )
    ledger = tmp_path / "historical-ledger"
    main(["evaluate", str(repo), "--evidence-root", str(ledger), "--json"])
    evaluated = json.loads(capsys.readouterr().out)
    by_rule = {finding["rule"]: finding["id"] for finding in evaluated["findings"]}
    assert set(by_rule) == {"markup.escaper_context_mismatch", "markup.sink_without_escaping"}

    (repo / "view.js").write_text(_ESCAPER + _BOUND, encoding="utf-8")
    _git(repo, "commit", "-am", "fixed")
    fixed = by_rule["markup.escaper_context_mismatch"]
    arguments = ["--bundle", evaluated["path"], "--target", str(repo)]
    assert main(["verify-fix", fixed, *arguments, "--evidence-root", str(ledger)]) == 0
    capsys.readouterr()
    return {"repo": repo, "ledger": ledger, "other": by_rule["markup.sink_without_escaping"]}


def _commit_view(repo: Path, content: str) -> str:
    (repo / "view.js").write_text(content, encoding="utf-8")
    _git(repo, "commit", "--allow-empty", "-am", "view")
    return _git(repo, "rev-parse", "HEAD")


def test_replay_fixed_separately_recorded_finding_does_not_hide_the_fix(tmp_path, capsys):
    fixture = _markup_fixture(tmp_path, capsys)
    revision = _commit_view(fixture["repo"], _ESCAPER + _BOUND + _SINK)

    code, report = _replay_cli(fixture, tmp_path, capsys, revision)
    assert code == 0
    [item] = report["results"]
    assert item["status"] == "STILL_FIXED"
    assert item["other_open_findings"] == [fixture["other"]]
    assert fixture["other"] in item["reason"]
    assert "still fails" in item["limitation"]


def test_replay_fixed_unrecorded_finding_is_inconclusive(tmp_path, capsys):
    fixture = _markup_fixture(tmp_path, capsys)
    revision = _commit_view(fixture["repo"], _ESCAPER + _BOUND + _NEW_SINK)

    code, report = _replay_cli(fixture, tmp_path, capsys, revision)
    assert code == 40
    [item] = report["results"]
    assert item["status"] == "INCONCLUSIVE"
    assert item["other_open_findings"] == []
    assert "markup.sink_without_escaping" in item["reason"]
    assert "view.js:3" in item["reason"]


def test_replay_fixed_original_markup_finding_returning_is_regressed(tmp_path, capsys):
    fixture = _markup_fixture(tmp_path, capsys)
    revision = _commit_view(fixture["repo"], _ESCAPER + _HANDLER + _SINK)

    code, report = _replay_cli(fixture, tmp_path, capsys, revision)
    assert code == 30
    assert report["results"][0]["status"] == "REGRESSED"


def test_replay_fixed_unread_escaper_beside_a_recorded_finding_is_inconclusive(tmp_path, capsys):
    fixture = _markup_fixture(tmp_path, capsys)
    # An escaped attribute quote, which the recorded text step does not match.
    handler = 'const row = "<a onclick=\\"pick(\'" + esc(name) + "\')\\">x</a>";\n'
    (fixture["repo"] / "helpers.mjs").write_text(_ESCAPER, encoding="utf-8")
    _git(fixture["repo"], "add", "helpers.mjs")
    revision = _commit_view(fixture["repo"], handler + _SINK)

    code, report = _replay_cli(fixture, tmp_path, capsys, revision)

    [item] = report["results"]
    assert (code, item["status"]) == (40, "INCONCLUSIVE")
    assert item["replay_outcome"] == "NOT_REPRODUCED"
    assert "`esc` at view.js:1" in item["reason"]


def test_replay_fixed_escaper_moved_out_of_the_sources_is_inconclusive(tmp_path, capsys):
    # An escaped attribute quote, which the recorded text step does not match.
    handler = 'const row = "<a onclick=\\"pick(\'" + esc(name) + "\')\\">x</a>";\n'
    # A script escape: an entity would turn back into a quote before the handler runs.
    script = '.split("\\\\").join("\\\\\\\\").split("\'").join("\\\\x27")'
    strong = _ESCAPER.replace('"&quot;"); }', f'"&quot;"){script}; }}')
    contract = (
        "schema_version: 1\nartifact: moved\nprofiles: [markup.escaping]\n"
        "markup:\n  sources: ['view*.js']\n  escape_functions: [esc]\n"
    )
    repo, _ = _plain_repo(tmp_path, {"howlproof.yaml": contract, "view.js": _ESCAPER + handler})
    ledger = tmp_path / "historical-ledger"
    main(["evaluate", str(repo), "--evidence-root", str(ledger), "--json"])
    evaluated = json.loads(capsys.readouterr().out)
    [finding] = evaluated["findings"]
    (repo / "view.js").write_text(strong + handler, encoding="utf-8")
    _commit_all(repo)
    arguments = ["--bundle", evaluated["path"], "--target", str(repo)]
    assert main(["verify-fix", finding["id"], *arguments, "--evidence-root", str(ledger)]) == 0
    capsys.readouterr()
    (repo / "view.js").write_text(handler, encoding="utf-8")
    (repo / "helpers.js").write_text(_ESCAPER, encoding="utf-8")
    revision = _commit_all(repo)

    code, report = _replay_cli({"repo": repo, "ledger": ledger}, tmp_path, capsys, revision)

    [item] = report["results"]
    assert (code, item["status"]) == (40, "INCONCLUSIVE")
    assert item["replay_outcome"] == "NOT_REPRODUCED"
    assert "UNAVAILABLE" in item["reason"]
    assert "`esc`" in item["reason"]


def _subdirectory_fixture(
    tmp_path: Path,
    capsys: Any,
    monkeypatch: pytest.MonkeyPatch | None = None,
    *,
    top: bool = True,
) -> dict[str, Any]:
    """A fix recorded by evaluating svc/, with a harmless file of the same name at the top.

    With ``monkeypatch`` the bundles lack git_prefix, as older ones do.
    """
    if monkeypatch is not None:
        described = Target.describe

        def older(self: Target) -> dict[str, Any]:
            return {key: value for key, value in described(self).items() if key != "git_prefix"}

        monkeypatch.setattr(Target, "describe", older)
    repo = tmp_path / "plain-repo"
    (repo / "svc").mkdir(parents=True)
    _git(repo, "init", "-b", "main")
    if top:
        (repo / "app.py").write_text("TOKEN_VALUE = None\n", encoding="utf-8")
    (repo / "svc" / "keep.txt").write_text("kept\n", encoding="utf-8")
    (repo / "svc" / "app.py").write_text(_DEFECT, encoding="utf-8")
    defective = _commit_all(repo)
    ledger = tmp_path / "historical-ledger"
    scan = ["--profile", "secrets.scan", "--evidence-root", str(ledger), "--json"]
    main(["evaluate", str(repo / "svc"), *scan])
    evaluated = json.loads(capsys.readouterr().out)
    [finding] = evaluated["findings"]
    (repo / "svc" / "app.py").write_text("TOKEN_VALUE = None\n", encoding="utf-8")
    fixed = _commit_all(repo)
    arguments = ["--bundle", evaluated["path"], "--target", str(repo / "svc")]
    assert main(["verify-fix", finding["id"], *arguments, "--evidence-root", str(ledger)]) == 0
    capsys.readouterr()
    return {"repo": repo / "svc", "ledger": ledger, "defective": defective, "fixed": fixed}


@pytest.mark.parametrize("older", [False, True], ids=["recorded-prefix", "older-bundle"])
def test_replay_fixed_replays_the_evaluated_subdirectory(tmp_path, capsys, monkeypatch, older):
    fixture = _subdirectory_fixture(tmp_path, capsys, monkeypatch if older else None)

    code, report = _replay_cli(fixture, tmp_path, capsys, fixture["defective"], fixture["fixed"])

    assert code == 30
    assert [row["status"] for row in report["results"]] == ["REGRESSED", "STILL_FIXED"]


def test_replay_fixed_revision_without_the_directory_is_inconclusive(tmp_path, capsys):
    fixture = _subdirectory_fixture(tmp_path, capsys)
    top = fixture["repo"].parent
    _git(top, "rm", "-rq", "svc")
    _git(top, "commit", "-m", "drop")
    revision = _git(top, "rev-parse", "HEAD")
    fixture["repo"].mkdir(exist_ok=True)

    code, report = _replay_cli(fixture, tmp_path, capsys, revision)

    [item] = report["results"]
    assert (code, item["status"]) == (40, "INCONCLUSIVE")
    assert "'svc/'" in item["reason"]


@pytest.mark.parametrize(
    ("older", "top", "reason"),
    [
        (False, True, "evaluated 'svc/' of its repository, and --repo is ''"),
        (True, True, "another file of that name"),
        (True, False, "does not hold 'app.py'"),
    ],
    ids=["other-prefix", "older-ambiguous", "older-missing"],
)
def test_replay_fixed_finding_of_another_directory_is_inconclusive(
    tmp_path, capsys, monkeypatch, older, top, reason
):
    fixture = _subdirectory_fixture(tmp_path, capsys, monkeypatch if older else None, top=top)
    fixture["repo"] = fixture["repo"].parent

    code, report = _replay_cli(fixture, tmp_path, capsys, fixture["fixed"])

    [item] = report["results"]
    assert (code, item["status"]) == (40, "INCONCLUSIVE")
    assert reason in item["reason"]
    assert item["evidence_bundle"] is None


def test_replay_fixed_older_bundle_without_a_file_needs_no_prefix(tmp_path):
    repo, sha = _plain_repo(tmp_path, {"ok.txt": "ok\n"})
    bundle = {"target": {"commit": sha}}

    assert rr._prefix_reason(repo, bundle, {"location": "/api/items"}, "", {}) == ""


@pytest.mark.parametrize("older", [False, True], ids=["recorded-prefix", "older-bundle"])
def test_replay_fixed_file_removed_in_a_subdirectory_stays_fixed(
    tmp_path, capsys, monkeypatch, older
):
    if older:
        described = Target.describe
        monkeypatch.setattr(
            Target,
            "describe",
            lambda self: {k: v for k, v in described(self).items() if k != "git_prefix"},
        )
    repo = tmp_path / "plain-repo"
    (repo / "svc").mkdir(parents=True)
    _git(repo, "init", "-b", "main")
    (repo / "svc" / "keep.txt").write_text("kept\n", encoding="utf-8")
    (repo / "svc" / "app.py").write_text(_DEFECT, encoding="utf-8")
    _commit_all(repo)
    ledger = tmp_path / "historical-ledger"
    scan = ["--profile", "secrets.scan", "--evidence-root", str(ledger), "--json"]
    main(["evaluate", str(repo / "svc"), *scan])
    evaluated = json.loads(capsys.readouterr().out)
    [finding] = evaluated["findings"]
    (repo / "svc" / "app.py").unlink()
    fixed = _commit_all(repo, "delete")
    arguments = ["--bundle", evaluated["path"], "--target", str(repo / "svc")]
    assert main(["verify-fix", finding["id"], *arguments, "--evidence-root", str(ledger)]) == 0
    capsys.readouterr()

    code, report = _replay_cli({"repo": repo / "svc", "ledger": ledger}, tmp_path, capsys, fixed)

    assert (code, report["results"][0]["status"]) == (0, "STILL_FIXED")


def test_replay_fixed_file_in_place_of_the_directory_proves_no_removal(tmp_path, monkeypatch):
    repo = tmp_path / "plain-repo"
    (repo / "svc").mkdir(parents=True)
    _git(repo, "init", "-b", "main")
    (repo / "svc" / "app.py").write_text(_DEFECT, encoding="utf-8")
    found = _commit_all(repo)
    shutil.rmtree(repo / "svc")
    (repo / "svc").write_text("not a directory\n", encoding="utf-8")
    fixed = _commit_all(repo)
    target = {"is_git": True, "dirty": False, "commit": fixed}
    monkeypatch.setattr(rr.Bundle, "load", lambda _path: {"target": target})
    entry = {"history": [{"state": "VERIFIED_FIXED", "run_id": "hp-run"}]}
    recorded = {"target": {"commit": found}}

    reason = rr._unproven_removal("app.py", entry, recorded, tmp_path, repo, "svc/")

    assert "does not hold the directory 'svc/'" in reason


@pytest.mark.parametrize(
    "case", ["inside", "equal", "fails", "oversized", "cut-short", "cut-after-attribute"]
)
def test_replay_fixed_refuses_output_in_another_work_tree(tmp_path, capsys, monkeypatch, case):
    repo, sha = _plain_repo(tmp_path, {"ok.txt": "ok\n"})
    other = tmp_path / "other tree"
    _git(repo, "worktree", "add", "-q", "--detach", str(other))
    ledger = tmp_path / "empty-ledger"
    ledger.mkdir()
    output = other if case == "equal" else other / "replay-out"
    if case == "fails":
        _fake_git(tmp_path, monkeypatch, ":", other='*" worktree list "*) exit 128 ;;\n')
        output = tmp_path / "replay-out"
    elif case == "oversized":
        monkeypatch.setattr(rr, "MAX_LISTING_BYTES", 16)
        output = tmp_path / "replay-out"
    elif case.startswith("cut-"):
        end = "\\000" if case == "cut-after-attribute" else ""
        script = f"*\" worktree list \"*) printf 'worktree /elsewhere{end}'; exit 0 ;;\n"
        _fake_git(tmp_path, monkeypatch, ":", other=script)
        output = tmp_path / "replay-out"
    args = ["replay-fixed", "--ledger", str(ledger), "--repo", str(repo), "--revision", sha]

    assert main([*args, "--output-root", str(output), "--json"]) == 2
    assert "repo" in json.loads(capsys.readouterr().err)["error"]
    assert not (other / "replay-out").exists()
    assert not (tmp_path / "replay-out").exists()


def test_replay_fixed_publication_manifest_finding_end_to_end(tmp_path, capsys):
    contract = (
        "schema_version: 1\nartifact: publication-fixture\n"
        "profiles: [publication.manifest.consistency]\n"
    )

    def files(post: str, *, stale: bool = False) -> dict[str, str]:
        contents = {"howlproof.yaml": contract, "post.txt": post}
        entries = [
            {
                "path": name,
                "sha256": "0" * 64
                if stale and name == "post.txt"
                else hashlib.sha256(content.encode()).hexdigest(),
            }
            for name, content in contents.items()
        ]
        return {**contents, "MANIFEST.json": json.dumps({"files": entries})}

    repo, _ = _plain_repo(tmp_path, files("first\n", stale=True))
    ledger = tmp_path / "historical-ledger"
    main(["evaluate", str(repo), "--evidence-root", str(ledger), "--json"])
    evaluated = json.loads(capsys.readouterr().out)
    [finding] = evaluated["findings"]

    def commit(contents: dict[str, str]) -> str:
        for name, content in contents.items():
            (repo / name).write_text(content, encoding="utf-8")
        _git(repo, "commit", "-am", "step")
        return _git(repo, "rev-parse", "HEAD")

    repaired = commit(files("first\n"))
    arguments = ["--bundle", evaluated["path"], "--target", str(repo)]
    assert main(["verify-fix", finding["id"], *arguments, "--evidence-root", str(ledger)]) == 0
    broken = commit(files("second\n", stale=True))
    capsys.readouterr()
    fixture = {"repo": repo, "ledger": ledger}

    code, report = _replay_cli(fixture, tmp_path, capsys, repaired)
    assert (code, report["results"][0]["status"]) == (0, "STILL_FIXED")
    code, report = _replay_cli(fixture, tmp_path, capsys, broken)
    assert (code, report["results"][0]["status"]) == (30, "REGRESSED")


_OUTPUT = "build/pkg/app.py"


def _prepare_script(tmp_path: Path, body: str, *, mode: int = 0o755) -> Path:
    script = tmp_path / "prepare.sh"
    script.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    script.chmod(mode)
    return script


def _build(content: str) -> str:
    return f"mkdir -p build/pkg && printf '%s\\n' '{content}' > {_OUTPUT}"


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (f'TOKEN_VALUE = "{_synthetic_token()}"', (30, "REGRESSED")),
        ("TOKEN_VALUE = None", (0, "STILL_FIXED")),
    ],
)
def test_replay_fixed_prepare_builds_the_output_the_evaluator_needs(
    tmp_path, capsys, content, expected
):
    fixture = _build_output_fixture(tmp_path, capsys, tracked=False)
    body = f'echo "$HOWLPROOF_REVISION in $(pwd)"\n{_build(content)}'
    script = _prepare_script(tmp_path, body)
    head = _git(fixture["repo"], "rev-parse", "HEAD")

    code, report = _replay_cli(fixture, tmp_path, capsys, "HEAD", prepare=script)
    assert (code, report["results"][0]["status"]) == expected

    prepared = report["materialized"][0]["prepare"]
    assert prepared["file"] == "prepare.sh"
    assert prepared["sha256"] == hashlib.sha256(script.read_bytes()).hexdigest()
    assert prepared["exit_code"] == 0
    assert prepared["duration_ms"] >= 0
    assert prepared["added_files"] == [_OUTPUT]
    assert prepared["changed_files"] == []
    log = Path(report["report_path"]).parent / head[:12] / "prepare.log"
    assert log.read_text(encoding="utf-8").startswith(f"{head} in ")
    assert stat.S_IMODE(log.stat().st_mode) == 0o600


@pytest.mark.parametrize(
    ("body", "reason", "changed"),
    [
        ("exit 3", "exited with status 3", []),
        ("echo '# more' >> howlproof.yaml", "changed or removed", ["howlproof.yaml"]),
        ("rm howlproof.yaml", "changed or removed", ["howlproof.yaml"]),
        (
            "cp howlproof.yaml copy && rm howlproof.yaml && ln -s copy howlproof.yaml",
            "changed or removed",
            ["howlproof.yaml"],
        ),
        ("printf x > \"$(printf 'bad\\377')\"", "not UTF-8", []),
    ],
)
def test_replay_fixed_failed_prepare_is_inconclusive(tmp_path, capsys, body, reason, changed):
    fixture = _build_output_fixture(tmp_path, capsys, tracked=False)
    script = _prepare_script(tmp_path, f"{_build('TOKEN_VALUE = None')}\n{body}")

    code, report = _replay_cli(fixture, tmp_path, capsys, "HEAD", prepare=script)
    assert code == 40
    item = report["results"][0]
    assert item["status"] == "INCONCLUSIVE"
    assert reason in item["reason"]
    assert item["evidence_bundle"] is None
    assert report["materialized"][0]["prepare"]["changed_files"] == changed


def test_replay_fixed_prepare_that_cannot_start_is_inconclusive(tmp_path, capsys):
    fixture = _build_output_fixture(tmp_path, capsys, tracked=False)
    script = _prepare_script(tmp_path, "")
    script.write_text("#!/nonexistent/interpreter\n", encoding="utf-8")

    code, report = _replay_cli(fixture, tmp_path, capsys, "HEAD", prepare=script)
    assert code == 40
    assert "could not be started" in report["results"][0]["reason"]
    assert report["materialized"][0]["prepare"]["exit_code"] is None


def test_replay_fixed_hanging_prepare_is_killed_with_its_children(tmp_path, capsys, monkeypatch):
    fixture = _build_output_fixture(tmp_path, capsys, tracked=False)
    pids = tmp_path / "pids"
    script = _prepare_script(tmp_path, f"sleep 30 & echo $$ $! > '{pids}'; wait")
    monkeypatch.setattr(rr, "PREPARE_TIMEOUT_SECONDS", 1.0)

    started = time.monotonic()
    code, report = _replay_cli(fixture, tmp_path, capsys, "HEAD", prepare=script)
    assert time.monotonic() - started < 10
    assert code == 40
    assert "limit" in report["results"][0]["reason"]
    assert report["materialized"][0]["prepare"]["exit_code"] == 124
    recorded = [int(value) for value in pids.read_text().split()]
    assert len(recorded) == 2
    for _ in range(100):
        if not any(_is_running(pid) for pid in recorded):
            break
        time.sleep(0.02)
    assert not any(_is_running(pid) for pid in recorded)


@pytest.mark.parametrize("case", ["missing", "not-executable", "directory"])
def test_replay_fixed_refuses_an_unusable_prepare(tmp_path, capsys, case):
    fixture = _build_three_commit_fixture(tmp_path)
    capsys.readouterr()
    if case == "not-executable":
        script = _prepare_script(tmp_path, "true", mode=0o644)
    else:
        script = tmp_path / ("repo" if case == "directory" else "absent")
    output_root = tmp_path / "replay-out"
    args = ["replay-fixed", "--ledger", str(fixture["ledger"]), "--repo", str(fixture["repo"])]
    args += ["--revision", "HEAD", "--output-root", str(output_root), "--prepare", str(script)]

    assert main([*args, "--json"]) == 2
    assert "--prepare" in json.loads(capsys.readouterr().err)["error"]
    assert not output_root.exists()


def test_replay_fixed_replays_the_revision_after_a_failed_prepare(tmp_path, capsys):
    fixture = _build_output_fixture(tmp_path, capsys, tracked=False)
    first = _git(fixture["repo"], "rev-parse", "HEAD~1")
    script = _prepare_script(
        tmp_path,
        f'[ "$HOWLPROOF_REVISION" = {first} ] && exit 1\n{_build("TOKEN_VALUE = None")}',
    )

    code, report = _replay_cli(fixture, tmp_path, capsys, first, "HEAD", prepare=script)
    assert code == 40
    assert [row["status"] for row in report["results"]] == ["INCONCLUSIVE", "STILL_FIXED"]


def test_replay_fixed_prepare_log_is_scrubbed_and_bounded(tmp_path, capsys):
    fixture = _build_output_fixture(tmp_path, capsys, tracked=False)
    token = _synthetic_token()
    body = f"head -c 300000 /dev/zero | tr '\\0' a\necho\necho {token} >&2\nexit 1"

    code, report = _replay_cli(
        fixture, tmp_path, capsys, "HEAD", prepare=_prepare_script(tmp_path, body)
    )
    assert code == 40
    [log] = Path(report["report_path"]).parent.glob("*/prepare.log")
    text = log.read_text(encoding="utf-8")
    assert len(text) == 20_000
    assert token not in text
    assert text.endswith("[REDACTED]\n")


@pytest.mark.parametrize("case", ["symlink", "linked-directory", "oversized"])
def test_replay_fixed_prepared_output_the_evaluator_cannot_copy_is_inconclusive(
    tmp_path, capsys, monkeypatch, case
):
    fixture = _build_output_fixture(tmp_path, capsys, tracked=False)
    body = {
        "symlink": "mkdir -p build/pkg real && echo x > real/app.py"
        f" && ln -s ../../real/app.py {_OUTPUT}",
        "linked-directory": "mkdir -p build real && echo x > real/app.py"
        " && ln -s ../real build/pkg",
        "oversized": _build("#" * 5000),
    }[case]
    monkeypatch.setattr("howlproof.target.MAX_FILE_BYTES", 4096)

    code, report = _replay_cli(
        fixture, tmp_path, capsys, "HEAD", prepare=_prepare_script(tmp_path, body)
    )
    assert code == 40
    expected = "too large" if case == "oversized" else "symlink"
    assert expected in report["results"][0]["reason"]


def _replay_cli(
    fixture: dict[str, Any],
    tmp_path: Path,
    capsys: Any,
    *revisions: str,
    config: Path | None = None,
    prepare: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    args = ["replay-fixed", "--ledger", str(fixture["ledger"]), "--repo", str(fixture["repo"])]
    for revision in revisions:
        args += ["--revision", revision]
    if config is not None:
        args += ["--config", str(config)]
    if prepare is not None:
        args += ["--prepare", str(prepare)]
    code = main([*args, "--output-root", str(tmp_path / "replay-out"), "--json"])
    captured = capsys.readouterr()
    return code, json.loads(captured.out)


def _commit_all(repo: Path, message: str = "step") -> str:
    _git(repo, "add", "-A")
    _git(repo, "commit", "--allow-empty", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


#: The recorded defect on another event attribute, which the recorded step does not match.
_MOVED_HANDLER = _HANDLER.replace("onclick", "onchange")


@pytest.mark.parametrize(
    ("view", "narrow", "expected"),
    [
        (_ESCAPER + _BOUND, False, (0, "STILL_FIXED")),
        (_ESCAPER + _BOUND, True, (40, "INCONCLUSIVE")),
        # The defect is there: a contract that reads view.js finds it, a narrowed one cannot.
        # It is judged by view.js's own escaper, so its recorded fingerprint comes back.
        (_ESCAPER + _MOVED_HANDLER, False, (30, "REGRESSED")),
        (_ESCAPER + _MOVED_HANDLER, True, (40, "INCONCLUSIVE")),
        # The recorded step still reads view.js, so a returned defect stays REGRESSED.
        (_ESCAPER + _HANDLER, True, (30, "REGRESSED")),
    ],
)
def test_replay_fixed_contract_that_skips_the_file_is_inconclusive(
    tmp_path, capsys, view, narrow, expected
):
    fixture = _markup_fixture(tmp_path, capsys)
    (fixture["repo"] / "other.js").write_text(_ESCAPER + _BOUND, encoding="utf-8")
    (fixture["repo"] / "view.js").write_text(view, encoding="utf-8")
    revision = _commit_all(fixture["repo"])
    contract = (fixture["repo"] / "howlproof.yaml").read_text(encoding="utf-8")
    if narrow:
        contract = contract.replace("'*.js'", "other.js")
    (tmp_path / "contract.yaml").write_text(contract, encoding="utf-8")

    code, report = _replay_cli(
        fixture, tmp_path, capsys, revision, config=tmp_path / "contract.yaml"
    )
    [item] = report["results"]
    assert (code, item["status"]) == expected
    if narrow and item["status"] == "INCONCLUSIVE":
        assert item["replay_outcome"] == "NOT_REPRODUCED"
        assert "did not read the finding's file 'view.js'" in item["reason"]


_DEFECT = f'TOKEN_VALUE = "{_synthetic_token()}"\n'


@pytest.mark.parametrize(
    ("content", "expected", "reason"),
    [
        (b"TOKEN_VALUE = None\n", (0, "STILL_FIXED"), ""),
        # Each of these still holds the credential where neither the check nor the step sees it.
        # The first is past read_text's 4,000,000 characters, not only the scan's 2,000,000.
        (b"# pad\n" * 700_000 + _DEFECT.encode(), (40, "INCONCLUSIVE"), "was cut"),
        (b"X = 1\n" + _DEFECT.encode("utf-16-le"), (40, "INCONCLUSIVE"), "NUL byte"),
        (_DEFECT.encode("utf-16"), (40, "INCONCLUSIVE"), "NUL byte"),
    ],
    ids=["clean", "cut", "nul", "utf-16"],
)
def test_replay_fixed_file_read_in_part_is_inconclusive(
    tmp_path, capsys, content, expected, reason
):
    fixture = _build_three_commit_fixture(tmp_path)
    (fixture["repo"] / "app.py").write_bytes(content)
    revision = _commit_all(fixture["repo"])
    capsys.readouterr()

    code, report = _replay_cli(fixture, tmp_path, capsys, revision)
    [item] = report["results"]
    assert (code, item["status"]) == expected
    assert item["replay_outcome"] == "NOT_REPRODUCED"
    assert reason in item["reason"]


def test_replay_fixed_cut_file_still_matched_by_the_recorded_step_is_regressed(tmp_path, capsys):
    fixture = _build_three_commit_fixture(tmp_path)
    padding = "# pad\n" * 350_000
    defect = f'TOKEN_VALUE = "{_synthetic_token()}"\n'
    (fixture["repo"] / "app.py").write_text(padding + defect, encoding="utf-8")
    revision = _commit_all(fixture["repo"])
    capsys.readouterr()

    code, report = _replay_cli(fixture, tmp_path, capsys, revision)
    assert (code, report["results"][0]["status"]) == (30, "REGRESSED")


@pytest.mark.parametrize("case", ["case-renamed", "moved", "directory", "deleted-later"])
def test_replay_fixed_file_that_is_gone_is_inconclusive(tmp_path, capsys, case):
    fixture = _build_three_commit_fixture(tmp_path)
    repo = fixture["repo"]
    app = repo / "app.py"
    # HEAD holds the credential again. All but the last case keep it, where the scan cannot see.
    assert _synthetic_token() in app.read_text(encoding="utf-8")
    if case == "case-renamed":
        app.rename(repo / "app.PY")
    elif case == "moved":
        (repo / "lib").mkdir()
        app.rename(repo / "lib" / "settings.bin")
    elif case == "directory":
        held = app.rename(repo / "held")
        app.mkdir()
        held.rename(app / "settings.bin")
    else:
        app.unlink()
    revision = _commit_all(repo)
    capsys.readouterr()

    code, report = _replay_cli(fixture, tmp_path, capsys, revision)
    [item] = report["results"]
    assert (code, item["status"]) == (40, "INCONCLUSIVE")
    assert item["replay_outcome"] == "NOT_REPRODUCED"
    assert "'app.py' is gone" in item["reason"]
    assert "moved defect cannot be excluded" in item["reason"]


def _deleted_fix_fixture(
    tmp_path: Path, capsys: Any, *, dirty: bool = False, plain: bool = False
) -> dict[str, Any]:
    """A finding whose verified fix removed the file.

    ``plain`` verifies the fix in a copy of the work tree that is not a Git work tree.
    """
    repo, _ = _plain_repo(
        tmp_path,
        {
            "howlproof.yaml": "schema_version: 1\nartifact: gone\nprofiles: [secrets.scan]\n",
            "app.py": f'TOKEN_VALUE = "{_synthetic_token()}"\n',
        },
    )
    ledger = tmp_path / "historical-ledger"
    main(["evaluate", str(repo), "--evidence-root", str(ledger), "--json"])
    evaluated = json.loads(capsys.readouterr().out)
    [finding] = evaluated["findings"]
    (repo / "app.py").unlink()
    fixed = _commit_all(repo, "delete")
    if dirty:
        (repo / "note.txt").write_text("uncommitted\n", encoding="utf-8")
    checked = repo
    if plain:
        checked = tmp_path / "plain-copy"
        shutil.copytree(repo, checked, ignore=shutil.ignore_patterns(".git"))
    arguments = ["--bundle", evaluated["path"], "--target", str(checked)]
    assert main(["verify-fix", finding["id"], *arguments, "--evidence-root", str(ledger)]) == 0
    capsys.readouterr()
    return {"repo": repo, "ledger": ledger, "fixed": fixed, "found_bundle": evaluated["path"]}


def _verification_bundle(fixture: dict[str, Any]) -> Path:
    [bundle] = [
        path
        for path in fixture["ledger"].glob("hp-*")
        if path.resolve() != Path(fixture["found_bundle"]).resolve()
    ]
    return bundle


def test_replay_fixed_file_removed_by_the_fix_stays_fixed(tmp_path, capsys):
    fixture = _deleted_fix_fixture(tmp_path, capsys)

    code, report = _replay_cli(fixture, tmp_path, capsys, fixture["fixed"])
    assert (code, report["results"][0]["status"]) == (0, "STILL_FIXED")


@pytest.mark.parametrize(
    ("case", "reason"),
    [
        ("missing", "cannot be used"),
        ("damaged", "cannot be used"),
        ("symlink", "it is a symlink"),
        ("no-run", "no usable verification run"),
        ("non-git", "not verified in a Git work tree"),
        ("dirty", "uncommitted changes"),
        ("commit-absent", "not in this repository"),
        ("git-fails", "Git could not"),
    ],
)
def test_replay_fixed_unproven_removal_is_inconclusive(tmp_path, capsys, monkeypatch, case, reason):
    fixture = _deleted_fix_fixture(tmp_path, capsys, dirty=case == "dirty", plain=case == "non-git")
    revision = fixture["fixed"]
    bundle = _verification_bundle(fixture)
    if case == "missing":
        shutil.rmtree(bundle)
    elif case == "symlink":
        moved = bundle.rename(tmp_path / "elsewhere")
        bundle.symlink_to(moved)
    elif case == "no-run":
        path = fixture["ledger"] / "ledger.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        [record] = document["artifacts"]["gone"]["findings"].values()
        record["history"][-1]["run_id"] = ".."
        path.write_text(json.dumps(document), encoding="utf-8")
    elif case == "damaged":
        (bundle / "result.md").write_text("edited\n", encoding="utf-8")
    elif case == "commit-absent":
        # The same history up to the finding, without the commit that verified the fix.
        _git(fixture["repo"], "reset", "--hard", "HEAD~1")
        _git(fixture["repo"], "rm", "-q", "app.py")
        _git(fixture["repo"], "commit", "-m", "another removal")
        revision = _git(fixture["repo"], "rev-parse", "HEAD")
        _git(fixture["repo"], "reflog", "expire", "--expire=now", "--all")
        _git(fixture["repo"], "gc", "--prune=now", "--quiet")
    elif case == "git-fails":

        def broken(*_args: Any) -> bytes:
            raise ValueError("git ls-tree exited with status 128")

        # cat-file fails for the absent path, and the listing that would explain it fails too.
        monkeypatch.setattr(rr, "_tree_entry", broken)

    code, report = _replay_cli(fixture, tmp_path, capsys, revision)
    [item] = report["results"]
    assert (code, item["status"]) == (40, "INCONCLUSIVE")
    assert reason in item["reason"]
    assert "moved defect cannot be excluded" in item["reason"]


@pytest.mark.parametrize("source", ["reproduction", "evaluator"])
def test_replay_fixed_confirmed_defect_with_its_file_gone_is_regressed(
    tmp_path, capsys, monkeypatch, source
):
    from howlproof.reproduce import CONFIRMED, ReplayResult

    fixture = _build_three_commit_fixture(tmp_path)
    (fixture["repo"] / "app.py").unlink()
    revision = _commit_all(fixture["repo"])
    capsys.readouterr()
    if source == "reproduction":
        confirmed = ReplayResult(CONFIRMED, "still served", [])
        monkeypatch.setattr(rr, "replay", lambda *_args: confirmed)
    else:
        real_evaluate = rr.evaluate

        def raised_again(**kwargs: Any) -> dict[str, Any]:
            result = real_evaluate(**kwargs)
            result["findings"] = [{"fingerprint": fixture["fingerprint"]}]
            return result

        monkeypatch.setattr(rr, "evaluate", raised_again)

    code, report = _replay_cli(fixture, tmp_path, capsys, revision)
    assert (code, report["results"][0]["status"]) == (30, "REGRESSED")


@pytest.mark.parametrize(
    ("path", "expected"),
    [("app.py", True), ("lib", True), ("lib/a.txt", True), ("gone.py", False), ("app.py/x", False)],
)
def test_replay_fixed_commit_holds_a_path(tmp_path, path, expected):
    repo, _ = _plain_repo(tmp_path, {"app.py": "x = 1\n"})
    (repo / "lib").mkdir()
    (repo / "lib" / "a.txt").write_text("a\n", encoding="utf-8")

    assert rr._commit_holds(repo, _commit_all(repo), path) is expected


@pytest.mark.parametrize("case", ["submodule", "unknown-commit"])
def test_replay_fixed_cat_file_failing_for_another_reason_is_not_absence(tmp_path, case):
    repo, sha = _plain_repo(tmp_path, {"app.py": "x = 1\n"})
    if case == "submodule":
        # The tree lists the path, but the object it names is not in this repository.
        _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},vendor")
        _git(repo, "commit", "-m", "submodule")
        sha = _git(repo, "rev-parse", "HEAD")
    else:
        sha = "2" * 40

    with pytest.raises(ValueError, match="git "):
        rr._commit_holds(repo, sha, "vendor")


def test_replay_fixed_path_the_repository_never_held_is_inconclusive(tmp_path, capsys):
    """An evaluation of a subdirectory records paths that do not resolve at the top."""
    repo = tmp_path / "plain-repo"
    (repo / "sub").mkdir(parents=True)
    _git(repo, "init", "-b", "main")
    (repo / "sub" / "app.py").write_text(f'TOKEN_VALUE = "{_synthetic_token()}"\n')
    _commit_all(repo)
    ledger = tmp_path / "historical-ledger"
    scan = ["--profile", "secrets.scan", "--evidence-root", str(ledger), "--json"]
    main(["evaluate", str(repo / "sub"), *scan])
    evaluated = json.loads(capsys.readouterr().out)
    [finding] = evaluated["findings"]
    (repo / "sub" / "app.py").write_text("TOKEN_VALUE = None\n")
    revision = _commit_all(repo)
    arguments = ["--bundle", evaluated["path"], "--target", str(repo / "sub")]
    assert main(["verify-fix", finding["id"], *arguments, "--evidence-root", str(ledger)]) == 0
    capsys.readouterr()

    code, report = _replay_cli({"repo": repo, "ledger": ledger}, tmp_path, capsys, revision)
    assert (code, report["results"][0]["status"]) == (40, "INCONCLUSIVE")


@pytest.mark.parametrize(
    ("location", "check_id", "expected"),
    [
        ("./app.py:3", "secrets.scan", "app.py"),
        ("/api/items", "security.authority", ""),
        ("/index.html", "web.dom_injection", "index.html"),
        ("", "secrets.scan", ""),
    ],
)
def test_replay_fixed_tells_url_paths_from_files(location, check_id, expected):
    assert rr._finding_file({"location": location, "check_id": check_id}) == expected


@pytest.mark.parametrize("explicit", [False, True])
def test_replay_fixed_redacted_recorded_contract_needs_config(
    tmp_path, capsys, monkeypatch, explicit
):
    repo = tmp_path / "plain-repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    contract = (
        "schema_version: 1\nartifact: redacted\nprofiles: [secrets.scan]\n"
        "exclusions:\n  - check: deps.audit\n"
        f"    reason: offline fixture, not using {_synthetic_token()}\n"
        f"    expires: {(date.today() + timedelta(days=30)).isoformat()}\n"
    )
    (tmp_path / "contract.yaml").write_text(contract, encoding="utf-8")
    (repo / "app.py").write_text(f'TOKEN_VALUE = "{_synthetic_token()}"\n')
    _commit_all(repo)
    ledger = tmp_path / "historical-ledger"
    options = ["--config", str(tmp_path / "contract.yaml")]
    main(["evaluate", str(repo), *options, "--evidence-root", str(ledger), "--json"])
    evaluated = json.loads(capsys.readouterr().out)
    [finding] = evaluated["findings"]
    (repo / "app.py").write_text("TOKEN_VALUE = None\n")
    revision = _commit_all(repo)
    arguments = ["--bundle", evaluated["path"], "--target", str(repo), *options]
    assert main(["verify-fix", finding["id"], *arguments, "--evidence-root", str(ledger)]) == 0
    capsys.readouterr()
    fixture = {"repo": repo, "ledger": ledger}
    if not explicit:

        def never(*_args: Any, **_kwargs: Any) -> None:
            raise AssertionError("nothing may be replayed with a redacted contract")

        monkeypatch.setattr(rr, "replay", never)
        monkeypatch.setattr(rr, "evaluate", never)

    config = tmp_path / "contract.yaml" if explicit else None
    code, report = _replay_cli(fixture, tmp_path, capsys, revision, config=config)
    [item] = report["results"]
    if explicit:
        assert (code, item["status"]) == (0, "STILL_FIXED")
    else:
        assert (code, item["status"]) == (40, "INCONCLUSIVE")
        assert "--config" in item["reason"]
        assert item["evidence_bundle"] is None


@pytest.mark.parametrize("case", ["work-tree", "git-dir", "inside-git-dir", "common-dir"])
def test_replay_fixed_refuses_output_inside_the_enclosing_repository(tmp_path, capsys, case):
    repo, sha = _plain_repo(tmp_path, {"ok.txt": "ok\n"})
    (repo / "sub").mkdir()
    ledger = tmp_path / "empty-ledger"
    ledger.mkdir()
    selected, output = repo / "sub", repo / "replay-out"
    if case == "git-dir":
        output = repo / ".git" / "replay-out"
    elif case == "inside-git-dir":
        selected, output = repo / ".git", repo / "replay-out"
    elif case == "common-dir":
        selected = tmp_path / "linked"
        _git(repo, "worktree", "add", "-q", str(selected))
        output = repo / ".git" / "replay-out"
    args = ["replay-fixed", "--ledger", str(ledger), "--repo", str(selected), "--revision", sha]

    assert main([*args, "--output-root", str(output), "--json"]) == 2
    assert "output_root" in json.loads(capsys.readouterr().err)["error"]
    assert not output.exists()


@pytest.mark.parametrize(
    "option",
    ["--is-inside-work-tree", "--absolute-git-dir", "--git-common-dir", "--show-toplevel"],
)
def test_replay_fixed_refuses_when_the_repository_cannot_be_located(
    tmp_path, capsys, monkeypatch, option
):
    repo, sha = _plain_repo(tmp_path, {"ok.txt": "ok\n"})
    (repo / "sub").mkdir()
    ledger = tmp_path / "empty-ledger"
    ledger.mkdir()
    # Resolving the revision still works; only this one question about the repository fails.
    _fake_git(tmp_path, monkeypatch, ":", other=f'*" rev-parse {option} "*) exit 128 ;;\n')
    output = repo / "replay-out"
    args = ["replay-fixed", "--ledger", str(ledger), "--repo", str(repo / "sub")]

    assert main([*args, "--revision", sha, "--output-root", str(output), "--json"]) == 2
    assert "could not report" in json.loads(capsys.readouterr().err)["error"]
    assert not output.exists()


@pytest.mark.parametrize("case", ["subdirectory", "bare"])
def test_replay_fixed_accepts_output_outside_the_repository(tmp_path, capsys, case):
    repo, sha = _plain_repo(tmp_path, {"ok.txt": "ok\n"})
    (repo / "sub").mkdir()
    selected = repo / "sub"
    if case == "bare":
        selected = tmp_path / "bare.git"
        _git(repo, "clone", "-q", "--bare", str(repo), str(selected))
    ledger = tmp_path / "empty-ledger"
    ledger.mkdir()

    code, report = _replay_cli({"repo": selected, "ledger": ledger}, tmp_path, capsys, sha)
    assert code == 40
    assert report["results"] == []


@pytest.mark.parametrize(
    "artifacts",
    [{"x": []}, {"x": {"findings": {"f": "text"}}}, {"x": {"findings": {"f": {"id": "\udcff"}}}}],
)
def test_replay_fixed_damaged_ledger_exits_2_before_replaying(tmp_path, capsys, artifacts):
    repo, sha = _plain_repo(tmp_path, {"ok.txt": "ok\n"})
    ledger = tmp_path / "damaged-ledger"
    ledger.mkdir()
    document = {"schema": "howlproof.ledger/v1", "artifacts": artifacts}
    (ledger / "ledger.json").write_text(json.dumps(document), encoding="utf-8")
    output = tmp_path / "replay-out"
    args = ["replay-fixed", "--ledger", str(ledger), "--repo", str(repo), "--revision", sha]

    assert main([*args, "--output-root", str(output), "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "'x'" in json.loads(captured.err)["error"]
    assert not output.exists()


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

    assert triggers["pull_request"] == {
        "paths": [
            ".github/workflows/replay-fixed.yml",
            "scripts/replay_recorded.py",
            "scripts/prepare_howlboard.sh",
            "dogfood/howlboard/**",
            "src/howlproof/**",
            "pyproject.toml",
        ]
    }
    assert set(doc["jobs"]) == {"replay-synthetic", "replay-recorded"}
    job = doc["jobs"]["replay-recorded"]
    assert job["runs-on"] == "ubuntu-latest"
    assert job["timeout-minutes"] == 20
    assert "permissions" not in job and "if" not in job
    steps = job["steps"]
    assert any(step.get("with", {}).get("python-version") == "3.12" for step in steps)
    script = "\n".join(step.get("run", "") for step in steps)
    for needed in (
        "pip install -e .",
        "playwright>=1.50",
        "playwright install --with-deps chromium",
        "https://github.com/howlcipher/howlboard.git",
        "https://github.com/howlcipher/howlframe.git",
        "c79c67d84d2717186f5ed75e236219d139e8761e",
        "scripts/install_howlframe.sh",
        "python scripts/replay_recorded.py",
    ):
        assert needed in script
    assert "--depth" not in script
    upload = steps[-1]
    assert upload["uses"] == "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
    assert upload["if"] == "always()"
    assert upload["with"]["retention-days"] == 90
    assert upload["with"]["path"] == "${{ runner.temp }}/replay-recorded"
    assert '--output-root "$RUNNER_TEMP/replay-recorded"' in script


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
        "--prepare",
        "--json",
    ):
        assert flag in entry["flags"]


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


_SECRET = 'password = "S3cr3tHunter99"\n'
_PLACEHOLDER = 'password = "changeme"\n'


def _probe_fix_fixture(
    tmp_path: Path, capsys: Any, *, sub: str = "", dirty: bool = False, fix: str = _PLACEHOLDER
) -> dict[str, Any]:
    """A secret finding whose fix leaves text that the recorded probe still matches."""
    top = tmp_path / "plain-repo"
    repo = top / sub
    repo.mkdir(parents=True)
    _git(top, "init", "-b", "main")
    contract = "schema_version: 1\nartifact: probe\nprofiles: [secrets.scan]\n"
    (repo / "howlproof.yaml").write_text(contract, encoding="utf-8")
    (repo / "app.py").write_text(_SECRET, encoding="utf-8")
    _commit_all(top, "defect")
    ledger = tmp_path / "historical-ledger"
    main(["evaluate", str(repo), "--evidence-root", str(ledger), "--json"])
    evaluated = json.loads(capsys.readouterr().out)
    [finding] = evaluated["findings"]
    (repo / "app.py").write_text(fix, encoding="utf-8")
    fixed = _commit_all(top, "fix")
    if dirty:
        (top / "note.txt").write_text("uncommitted\n", encoding="utf-8")
    arguments = ["--bundle", evaluated["path"], "--target", str(repo)]
    assert main(["verify-fix", finding["id"], *arguments, "--evidence-root", str(ledger)]) == 0
    capsys.readouterr()
    return {"top": top, "repo": repo, "ledger": ledger, "fixed": fixed}


@pytest.mark.parametrize("sub", ["", "svc/"])
def test_replay_fixed_probe_that_matches_the_fix_is_set_aside(tmp_path, capsys, sub):
    fixture = _probe_fix_fixture(tmp_path, capsys, sub=sub)

    code, report = _replay_cli(fixture, tmp_path, capsys, fixture["fixed"])
    [item] = report["results"]
    assert (code, item["status"]) == (0, "STILL_FIXED"), item["reason"]
    assert item["replay_outcome"] == "CONFIRMED"
    assert "reproduction was set aside" in item["reason"]
    assert "also confirms at" in item["reason"] and fixture["fixed"][:12] in item["reason"]


def test_replay_fixed_secret_returning_after_a_placeholder_fix_is_regressed(tmp_path, capsys):
    fixture = _probe_fix_fixture(tmp_path, capsys)
    (fixture["repo"] / "app.py").write_text(_SECRET, encoding="utf-8")
    back = _commit_all(fixture["top"], "back")

    code, report = _replay_cli(fixture, tmp_path, capsys, back)
    assert (code, report["results"][0]["status"]) == (30, "REGRESSED")


def test_replay_fixed_probe_that_misses_the_fix_stays_regressed(tmp_path, capsys):
    fixture = _probe_fix_fixture(tmp_path, capsys, fix="password = None\n")
    (fixture["repo"] / "app.py").write_text(_PLACEHOLDER, encoding="utf-8")
    later = _commit_all(fixture["top"], "placeholder")

    code, report = _replay_cli(fixture, tmp_path, capsys, later)
    [item] = report["results"]
    assert (code, item["status"]) == (30, "REGRESSED")
    assert "does not confirm at" in item["reason"]


@pytest.mark.parametrize("case", ["dirty", "bundle-missing", "commit-unmaterialised"])
def test_replay_fixed_unreadable_verified_commit_stays_regressed(
    tmp_path, capsys, monkeypatch, case
):
    fixture = _probe_fix_fixture(tmp_path, capsys, dirty=case == "dirty")
    (fixture["repo"] / "other.py").write_text("x = 1\n", encoding="utf-8")
    later = _commit_all(fixture["top"], "later")
    reason = "uncommitted changes"
    if case == "bundle-missing":
        ledger = json.loads((fixture["ledger"] / "ledger.json").read_text())
        [entry] = ledger["artifacts"]["probe"]["findings"].values()
        shutil.rmtree(fixture["ledger"] / entry["history"][-1]["run_id"])
        reason = "cannot be used"
    if case == "commit-unmaterialised":
        original = rr._materialise_revision

        def materialise(repo, sha, *args):
            if sha == fixture["fixed"]:
                raise ValueError("simulated limit")
            original(repo, sha, *args)

        monkeypatch.setattr(rr, "_materialise_revision", materialise)
        reason = "simulated limit"

    code, report = _replay_cli(fixture, tmp_path, capsys, later)
    [item] = report["results"]
    assert (code, item["status"]) == (30, "REGRESSED")
    assert "could not be checked" in item["reason"] and reason in item["reason"]


def test_replay_fixed_checks_the_verified_commit_once_and_removes_it(tmp_path, capsys, monkeypatch):
    fixture = _probe_fix_fixture(tmp_path, capsys)
    later = _commit_all(fixture["top"], "later")
    original = rr._materialise_revision
    written: list[tuple[str, Path]] = []

    def materialise(repo, sha, dest, *args):
        written.append((sha, dest))
        original(repo, sha, dest, *args)

    monkeypatch.setattr(rr, "_materialise_revision", materialise)
    code, report = _replay_cli(fixture, tmp_path, capsys, fixture["fixed"], later)
    assert code == 0
    assert [row["status"] for row in report["results"]] == ["STILL_FIXED"] * 2
    assert len(written) == 3
    assert not any(dest.exists() for _, dest in written)


def test_replay_fixed_verified_commit_is_prepared_like_a_revision(tmp_path, capsys):
    fixture = _probe_fix_fixture(tmp_path, capsys)
    log = tmp_path / "prepared"
    script = _prepare_script(tmp_path, f"echo $HOWLPROOF_REVISION >> '{log}'")
    later = _commit_all(fixture["top"], "later")

    code, _ = _replay_cli(fixture, tmp_path, capsys, later, prepare=script)
    assert code == 0
    assert log.read_text().split() == [later, fixture["fixed"]]
