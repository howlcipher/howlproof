"""A target must be read: ignore rules and empty directories cannot produce a clean result."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from howlproof.cli import main
from howlproof.target import Target


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=HowlProof Test",
            "-c",
            "user.email=test@example.invalid",
            *args,
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout.strip()


def _repository(root: Path, ignore: str) -> str:
    root.mkdir()
    _git(root, "init", "-b", "main")
    (root / ".gitignore").write_text(ignore, encoding="utf-8")
    _git(root, "add", ".gitignore")
    _git(root, "commit", "-m", "ignore")
    return _git(root, "rev-parse", "HEAD")


def test_ignored_directory_is_read_and_records_no_commit(tmp_path, capsys):
    _repository(tmp_path / "enclosing", "scratch/\n")
    target = tmp_path / "enclosing" / "scratch"
    target.mkdir()
    token = "gh" + "p_" + "A" * 36
    (target / "app.py").write_text(f'TOKEN_VALUE = "{token}"\n', encoding="utf-8")

    evidence = str(tmp_path / "proof")
    code = main(
        [
            "evaluate",
            str(target),
            "--profile",
            "secrets.scan",
            "--evidence-root",
            evidence,
            "--json",
        ]
    )
    result = json.loads(capsys.readouterr().out)

    assert code != 0
    assert [finding["check_id"] for finding in result["findings"]] == ["secrets.scan"]
    assert result["target"]["file_count"] == 1
    assert result["target"]["is_git"] is False
    assert result["target"]["commit"] == ""


def test_normal_subdirectory_keeps_git_discovery(tmp_path):
    repo = tmp_path / "repo"
    _repository(repo, "*.log\n")
    (repo / "sub").mkdir()
    (repo / "sub" / "app.py").write_text("value = None\n", encoding="utf-8")
    (repo / "sub" / "noise.log").write_text("ignored\n", encoding="utf-8")
    _git(repo, "add", "sub")
    _git(repo, "commit", "-m", "sub")

    target = Target.prepare(repo / "sub", tmp_path / "workspace")

    assert target.names == ["app.py"]
    assert target.is_git is True
    assert target.commit == _git(repo, "rev-parse", "HEAD")
    target.verify_unchanged()


@pytest.mark.parametrize(("below", "prefix"), [(".", ""), ("sub", "sub/"), ("sub/in", "sub/in/")])
def test_description_records_the_directory_below_the_work_tree(tmp_path, below, prefix):
    repo = tmp_path / "repo"
    _repository(repo, "*.log\n")
    (repo / below).mkdir(parents=True, exist_ok=True)
    (repo / below / "app.py").write_text("value = None\n", encoding="utf-8")

    target = Target.prepare(repo / below, tmp_path / "workspace")

    assert target.describe()["git_prefix"] == prefix


def test_description_without_git_has_no_prefix(tmp_path):
    (tmp_path / "plain").mkdir()
    (tmp_path / "plain" / "app.py").write_text("value = None\n", encoding="utf-8")

    target = Target.prepare(tmp_path / "plain", tmp_path / "workspace")

    assert "git_prefix" not in target.describe()


def test_reads_record_whether_the_whole_file_was_seen(tmp_path):
    root = tmp_path / "target"
    (root / "sub").mkdir(parents=True)
    (root / "whole.txt").write_text("abcdef", encoding="utf-8")
    (root / "sub" / "cut.txt").write_text("abcdef", encoding="utf-8")
    (root / "wide.txt").write_bytes("abc".encode("utf-16"))
    (root / "late.bin").write_bytes(b"abcdef\0")
    (root / "unread.txt").write_text("abcdef", encoding="utf-8")
    target = Target.prepare(root, tmp_path / "workspace")

    assert target.reads == {}
    assert target.read_text("./whole.txt", limit=6) == "abcdef"
    assert target.read_text("sub/cut.txt", limit=5) == "abcde"
    assert target.read_text("wide.txt")
    assert target.read_bytes("late.bin", limit=3) == b"abc"
    with pytest.raises(OSError):
        target.read_text("missing.txt")

    assert target.reads == {
        "whole.txt": {"whole": True, "nul": False},
        "sub/cut.txt": {"whole": False, "nul": False},
        "wide.txt": {"whole": True, "nul": True},
        "late.bin": {"whole": False, "nul": True},
    }

    # A later complete read does not undo an earlier partial one.
    target.read_bytes("sub/cut.txt")
    assert target.reads["sub/cut.txt"]["whole"] is False


@pytest.mark.parametrize("case", ["bare", "directories", "links", "ignored"])
def test_target_without_any_file_is_refused(tmp_path, capsys, case):
    target = tmp_path / "target"
    if case == "ignored":
        _repository(tmp_path / "enclosing", "scratch/\n")
        target = tmp_path / "enclosing" / "scratch"
    target.mkdir()
    if case == "directories":
        (target / "nested" / "empty").mkdir(parents=True)
    elif case == "links":
        (target / "link").symlink_to(tmp_path / "elsewhere")

    code = main(["evaluate", str(target), "--evidence-root", str(tmp_path / "proof"), "--json"])

    assert code == 2
    assert "no file" in json.loads(capsys.readouterr().err)["error"]
