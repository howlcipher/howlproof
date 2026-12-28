"""A target must be read: ignore rules and empty directories cannot produce a clean result."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import howlproof.target as target_module
from howlproof.cli import main
from howlproof.target import SKIP_DIRS, Target, TargetError, TargetMutatedError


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


def _repo_with_ignored(root: Path) -> Path:
    _repository(root, "dist/\nnode_modules/\n__pycache__/\n.venv/\n.mypy_cache/\nextra.txt\n")
    (root / "app.py").write_text("value = 1\n", encoding="utf-8")
    _git(root, "add", "app.py")
    _git(root, "commit", "-m", "app")
    return root


@pytest.mark.parametrize(
    ("entries", "expected"),
    [
        (["."], [".gitignore", "app.py", "dist/out.js"]),
        (["dist"], [".gitignore", "app.py", "dist/out.js"]),
    ],
)
def test_include_ignored_skips_skip_dirs(tmp_path, entries, expected):
    repo = _repo_with_ignored(tmp_path / "repo")
    (repo / "dist" / "node_modules" / "dep").mkdir(parents=True)
    (repo / "dist" / "__pycache__").mkdir(parents=True)
    (repo / "node_modules" / "pkg").mkdir(parents=True)
    (repo / "dist" / "out.js").write_text("console.log(1)\n", encoding="utf-8")
    (repo / "dist" / "node_modules" / "dep" / "index.js").write_text("x\n", encoding="utf-8")
    (repo / "dist" / "__pycache__" / "mod.pyc").write_bytes(b"pyc")
    (repo / "dist" / ".git").write_text("gitdir: /tmp/elsewhere\n", encoding="utf-8")
    (repo / "node_modules" / "pkg" / "dep.js").write_text("y\n", encoding="utf-8")

    workspace = tmp_path / "workspace"
    target = Target.prepare(repo, workspace, include_ignored=entries)

    assert target.names == expected
    assert all(not (SKIP_DIRS & set(Path(name).parts)) for name in target.names)
    assert not (workspace / "dist" / "node_modules").exists()
    assert not (workspace / "dist" / "__pycache__").exists()
    assert not (workspace / "dist" / ".git").exists()
    assert not (workspace / "node_modules").exists()
    assert not (workspace / ".git").exists()


@pytest.mark.parametrize("entry", [".", "dist"])
def test_include_ignored_prunes_skip_dirs_during_walk(tmp_path, monkeypatch, entry):
    repo = _repo_with_ignored(tmp_path / "repo")
    for rel in [
        "dist/keep.js",
        "dist/node_modules/deep/a.js",
        "dist/__pycache__/b.pyc",
        "dist/.venv/lib/c.py",
        "dist/.mypy_cache/d.json",
        "node_modules/pkg/nested/e.js",
    ]:
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x\n", encoding="utf-8")

    visited: list[Path] = []
    real_walk = os.walk

    def recording_walk(top, *args, **kwargs):
        for dirpath, dirnames, filenames in real_walk(top, *args, **kwargs):
            visited.append(Path(dirpath))
            yield dirpath, dirnames, filenames

    monkeypatch.setattr(target_module.os, "walk", recording_walk)

    target = Target.prepare(repo, tmp_path / "workspace", include_ignored=[entry])

    resolved_repo = repo.resolve()
    assert visited
    for directory in visited:
        rel_parts = set(directory.relative_to(resolved_repo).parts)
        assert not (SKIP_DIRS & rel_parts), f"walked skipped dir: {directory}"
    assert "dist/keep.js" in target.names


def test_include_ignored_enforces_max_files_during_expansion_and_stops_early(tmp_path, monkeypatch):
    repo = _repo_with_ignored(tmp_path / "repo")
    for index in range(20):
        nested = repo / "dist" / f"d{index:02d}"
        nested.mkdir(parents=True)
        (nested / "item.txt").write_text(f"{index}\n", encoding="utf-8")

    visited: list[Path] = []
    real_walk = os.walk

    def recording_walk(top, *args, **kwargs):
        for dirpath, dirnames, filenames in real_walk(top, *args, **kwargs):
            visited.append(Path(dirpath))
            yield dirpath, dirnames, filenames

    monkeypatch.setattr(target_module, "MAX_FILES", 3)
    monkeypatch.setattr(target_module.os, "walk", recording_walk)

    workspace = tmp_path / "workspace"
    with pytest.raises(TargetError, match="more than 3"):
        Target.prepare(repo, workspace, include_ignored=["dist"])

    assert len(visited) < 10
    assert not workspace.exists()


def test_prepare_enforces_combined_max_files_cap(tmp_path, monkeypatch):
    repo = _repo_with_ignored(tmp_path / "repo")
    (repo / "b.py").write_text("b = 1\n", encoding="utf-8")
    _git(repo, "add", "b.py")
    _git(repo, "commit", "-m", "more tracked")
    (repo / "dist").mkdir()
    (repo / "dist" / "x.js").write_text("x\n", encoding="utf-8")
    (repo / "dist" / "y.js").write_text("y\n", encoding="utf-8")

    monkeypatch.setattr(target_module, "MAX_FILES", 4)

    # 3 discovered (.gitignore, app.py, b.py) + 2 extra = 5 > 4; each individually is <= 4.
    over_ws = tmp_path / "ws_over"
    with pytest.raises(TargetError, match="more than 4"):
        Target.prepare(repo, over_ws, include_ignored=["dist"])
    assert not over_ws.exists()

    # Exactly at the cap (3 + 1 = 4) passes.
    exact_ws = tmp_path / "ws_exact"
    exact = Target.prepare(repo, exact_ws, include_ignored=["dist/x.js"])
    assert len(exact.names) == 4
    assert exact_ws.is_dir()

    # Overlapping entries (discovered + duplicate ignored dir/file) are not double counted.
    (repo / "dist" / "y.js").unlink()
    overlap_ws = tmp_path / "ws_overlap"
    overlap = Target.prepare(
        repo, overlap_ws, include_ignored=["app.py", "dist", "dist/x.js", "dist/x.js"]
    )
    assert overlap.names == [".gitignore", "app.py", "b.py", "dist/x.js"]


@pytest.mark.parametrize(
    ("case", "expected_message"),
    [
        ("empty", None),
        ("whitespace", None),
        ("nul_only", "NUL"),
        ("nul_embedded", "NUL"),
        ("nul_component", "NUL"),
        ("absolute_outside", None),
        ("absolute_inside", None),
        ("parent_escape", None),
        ("nested_escape", None),
        ("symlink_file_outside", None),
        ("symlink_file_inside", None),
        ("symlink_dir_outside", None),
        ("symlink_dir_inside", None),
        ("symlink_intermediate_dir", None),
        ("symlink_skip_dir", None),
        ("symlink_dangling", "symlink"),
    ],
)
def test_include_ignored_refuses_invalid_and_symlink_entries(tmp_path, case, expected_message):
    repo = _repo_with_ignored(tmp_path / "repo")
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.txt"
    outside_file.write_text("secret\n", encoding="utf-8")

    real_dir = repo / "real_dir"
    (real_dir / "nested").mkdir(parents=True)
    (real_dir / "nested" / "file.txt").write_text("ok\n", encoding="utf-8")
    (repo / "dist").mkdir()
    (repo / "dist" / "out.js").write_text("ok\n", encoding="utf-8")

    (repo / "link_file_out").symlink_to(outside_file)
    (repo / "link_file_in").symlink_to(repo / "app.py")
    (repo / "link_dir_out").symlink_to(outside_dir)
    (repo / "link_dir_in").symlink_to(real_dir)
    (repo / "node_modules").symlink_to(real_dir)
    (repo / "link_dangling").symlink_to(tmp_path / "missing")

    entry = {
        "empty": "",
        "whitespace": "   ",
        "nul_only": "\x00",
        "nul_embedded": "a\x00b",
        "nul_component": "dist/\x00/x",
        "absolute_outside": str(outside_file),
        "absolute_inside": str(repo / "dist" / "out.js"),
        "parent_escape": "../outside/secret.txt",
        "nested_escape": "dist/../app.py",
        "symlink_file_outside": "link_file_out",
        "symlink_file_inside": "link_file_in",
        "symlink_dir_outside": "link_dir_out",
        "symlink_dir_inside": "link_dir_in",
        "symlink_intermediate_dir": "link_dir_in/nested/file.txt",
        "symlink_skip_dir": "node_modules",
        "symlink_dangling": "link_dangling",
    }[case]

    workspace = tmp_path / "workspace"
    with pytest.raises(TargetError, match=expected_message):
        Target.prepare(repo, workspace, include_ignored=[entry])
    assert not workspace.exists()


@pytest.mark.parametrize(
    "entry", [".git", "node_modules", "node_modules/pkg", "./dist/node_modules/", ".venv/missing"]
)
def test_an_entry_in_a_skipped_directory_is_refused_and_not_dropped(tmp_path, capsys, entry):
    repo = _repo_with_ignored(tmp_path / "repo")
    for directory in ("node_modules/pkg", "dist/node_modules"):
        (repo / directory).mkdir(parents=True)
        (repo / directory / "dep.js").write_text("y\n", encoding="utf-8")
    skipped = next(part for part in Path(entry).parts if part in SKIP_DIRS)

    workspace = tmp_path / "workspace"
    with pytest.raises(TargetError, match=f"never evaluates {re.escape(skipped)};"):
        Target.prepare(repo, workspace, include_ignored=["dist", entry])
    assert not workspace.exists()

    config = tmp_path / "howlproof.yaml"
    config.write_text(
        "schema_version: 1\nartifact: named\nprofiles: [secrets.scan]\n"
        f"include_ignored: [{entry}]\n",
        encoding="utf-8",
    )
    command = ["evaluate", str(repo), "--config", str(config), "--json"]
    assert main([*command, "--evidence-root", str(tmp_path / "proof")]) == 2
    assert "never evaluates" in json.loads(capsys.readouterr().err)["error"]


def test_include_ignored_does_not_follow_or_copy_links_inside_directory(tmp_path, monkeypatch):
    repo = _repo_with_ignored(tmp_path / "repo")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "out.txt").write_text("outside\n", encoding="utf-8")

    (repo / "dist").mkdir()
    (repo / "dist" / "real.js").write_text("real\n", encoding="utf-8")
    (repo / "dist" / "link_inside.js").symlink_to(repo / "app.py")
    (repo / "dist" / "link_outside.js").symlink_to(outside / "out.txt")
    (repo / "dist" / "link_subdir").symlink_to(outside)

    visited: list[Path] = []
    real_walk = os.walk

    def recording_walk(top, *args, **kwargs):
        for dirpath, dirnames, filenames in real_walk(top, *args, **kwargs):
            visited.append(Path(dirpath))
            yield dirpath, dirnames, filenames

    monkeypatch.setattr(target_module.os, "walk", recording_walk)

    workspace = tmp_path / "workspace"
    target = Target.prepare(repo, workspace, include_ignored=["dist"])

    assert target.names == [".gitignore", "app.py", "dist/real.js"]
    assert (workspace / "dist" / "real.js").read_text(encoding="utf-8") == "real\n"
    assert not (workspace / "dist" / "link_inside.js").exists()
    assert not (workspace / "dist" / "link_outside.js").exists()
    assert not (workspace / "dist" / "link_subdir").exists()
    assert all(directory.name != "link_subdir" for directory in visited)


def test_include_ignored_normal_paths_and_symlinked_root_parent_still_work(tmp_path):
    real_parent = tmp_path / "real_parent"
    real_parent.mkdir()
    repo = _repo_with_ignored(real_parent / "repo")
    (repo / "dist").mkdir()
    (repo / "dist" / "out.js").write_text("console.log(1)\n", encoding="utf-8")
    (repo / "extra.txt").write_text("extra\n", encoding="utf-8")

    linked_parent = tmp_path / "linked_parent"
    linked_parent.symlink_to(real_parent)

    ws1 = tmp_path / "ws1"
    target = Target.prepare(
        linked_parent / "repo",
        ws1,
        include_ignored=["extra.txt", "./dist/", "missing/output.txt"],
    )
    assert target.names == [".gitignore", "app.py", "dist/out.js", "extra.txt"]
    assert (ws1 / "dist" / "out.js").read_text(encoding="utf-8") == "console.log(1)\n"
    assert (ws1 / "extra.txt").read_text(encoding="utf-8") == "extra\n"
    assert target.verify_unchanged() == target.digest_before

    ws2 = tmp_path / "ws2"
    direct = Target.prepare(repo, ws2, include_ignored=["dist", "dist/out.js"])
    assert direct.names == [".gitignore", "app.py", "dist/out.js"]
    assert (ws2 / "dist" / "out.js").is_file()
    assert direct.verify_unchanged() == direct.digest_before


def test_mutation_guard_catches_include_ignored_symlink_swap_and_cap_overflow(
    tmp_path, monkeypatch
):
    repo = _repo_with_ignored(tmp_path / "repo")
    (repo / "dist").mkdir()
    (repo / "dist" / "out.js").write_text("same\n", encoding="utf-8")

    target = Target.prepare(repo, tmp_path / "ws_swap", include_ignored=["dist"])

    # Replace dist with a symlink to a copy with identical contents.
    relocated = tmp_path / "relocated_dist"
    shutil.move(str(repo / "dist"), str(relocated))
    (repo / "dist").symlink_to(relocated)

    with pytest.raises(TargetMutatedError, match="symlink"):
        target.verify_unchanged()
    changed = target.changed_paths()
    assert changed
    assert "symlink" in changed[0]

    # Restore a real directory and trigger MAX_FILES overflow after prepare().
    (repo / "dist").unlink()
    shutil.move(str(relocated), str(repo / "dist"))
    monkeypatch.setattr(target_module, "MAX_FILES", 3)

    capped = Target.prepare(repo, tmp_path / "ws_cap", include_ignored=["dist"])
    for index in range(4):
        (repo / "dist" / f"extra_{index}.js").write_text("x\n", encoding="utf-8")

    with pytest.raises(TargetMutatedError, match="more than 3"):
        capped.verify_unchanged()
    cap_changed = capped.changed_paths()
    assert cap_changed
    assert "more than 3" in cap_changed[0]
