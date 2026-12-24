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
