"""Advisory regression replay for previously verified fixes across selected Git revisions.

Historical evidence under ``ledger_root`` and the target Git repository under
``repo_root`` are strictly read-only. Every re-evaluation writes fresh evidence
under ``output_root`` and never mutates historical bundles, ``ledger.json``, or
the Git working tree.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path, PurePosixPath
from typing import IO, Any

from pydantic import ValidationError

from howlproof import __version__
from howlproof import target as target_limits
from howlproof.config import ProofConfig, default_config, find_config, read_config
from howlproof.engine import EvaluationError, evaluate
from howlproof.evaluators import build_registry
from howlproof.evidence import (
    AUTHORITY,
    REDACTION_MARKER,
    Bundle,
    BundleError,
    new_run_id,
    redact,
    scrub,
)
from howlproof.ledger import LEDGER_NAME, Ledger
from howlproof.model import EXIT_CODES, FindingState, Verdict
from howlproof.process import stop
from howlproof.registry import Registry
from howlproof.reproduce import (
    CONFIRMED,
    NOT_SUPPORTED,
    SUPPORTED_KINDS,
    _evaluator_of,
    registry_has,
    replay,
)
from howlproof.target import MAX_FILES, SKIP_DIRS, TargetError, file_digest

REPLAY_SCHEMA = "howlproof.replay_fixed/v1"
MAX_EXTRACTED_BYTES = 512 * 1024 * 1024
MAX_LISTING_BYTES = 64 * 1024 * 1024
MAX_TREE_ENTRIES = MAX_FILES + 5_000
#: Wall-clock budget for all the Git work on one revision, rev-parse included.
GIT_DEADLINE_SECONDS = 300.0
_MAX_SKIPPED_ROWS = 50
_COPY_CHUNK = 64 * 1024
#: Wall-clock limit for one run of the --prepare executable.
PREPARE_TIMEOUT_SECONDS = 900.0
PREPARE_LOG_NAME = "prepare.log"
_PREPARE_LOG_CHARS = 20_000
#: Read more than is kept, so a secret is redacted before the log is cut to length.
_PREPARE_LOG_WINDOW_BYTES = 256 * 1024
#: Dropped from the head of a cut window, where a secret may have lost its prefix.
_PREPARE_LOG_MARGIN_CHARS = 4_096
_MAX_PREPARE_ROWS = 50
_FILE_MODES = {b"100644": 0o600, b"100755": 0o700}
_SKIPPED_MODES = {b"120000": "symlink", b"160000": "submodule"}
_LFS_PREFIX = b"version https://git-lfs.github.com/spec/"

STATUS_STILL_FIXED = "STILL_FIXED"
STATUS_REGRESSED = "REGRESSED"
STATUS_INCONCLUSIVE = "INCONCLUSIVE"
REPORT_INSUFFICIENT = "INSUFFICIENT_EVIDENCE"

_SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_LINE_SUFFIX_RE = re.compile(r":\d+$")

_HistoricalLookup = tuple[
    dict[str, Any] | None,
    dict[str, Any] | None,
    str | None,
    str,
]
#: Path, permission bits and blob id of one regular file in a revision's tree.
_TreeFile = tuple[str, int, bytes]


@dataclass
class _Materialised:
    """What one revision's materialisation wrote, left out, or failed on."""

    files: int = 0
    skipped: dict[str, str] = field(default_factory=dict)
    lfs_pointers: set[str] = field(default_factory=set)
    oversized: set[str] = field(default_factory=set)
    error: str = ""

    def to_row(self, revision: str) -> dict[str, Any]:
        listed = list(self.skipped.items())[:_MAX_SKIPPED_ROWS]
        return {
            "revision": revision,
            "files": self.files,
            "skipped": [{"path": path, "kind": kind} for path, kind in listed],
            "skipped_count": len(self.skipped),
            "error": self.error,
        }


class ReplayIntegrityError(RuntimeError):
    """The materialized revision changed while being replayed or re-evaluated."""


def exit_code_for_report(report: dict[str, Any]) -> int:
    """Map a replay report status to the HowlProof exit code table."""
    status = report.get("status")
    if status == STATUS_STILL_FIXED:
        return 0
    if status == STATUS_REGRESSED:
        return EXIT_CODES[Verdict.REJECT]
    return EXIT_CODES[Verdict.INSUFFICIENT_EVIDENCE]


def replay_fixed(
    ledger_root: Path,
    repo_root: Path,
    revisions: Sequence[str],
    output_root: Path,
    *,
    artifact: str | None = None,
    config_path: Path | None = None,
    allow_network: bool = False,
    registry: Registry | None = None,
    prepare: Path | None = None,
) -> dict[str, Any]:
    """Repeat VERIFIED_FIXED checks against selected Git revisions without mutating history.

    ``prepare`` is an operator's executable, run once in each materialized revision with the
    operator's own permissions before anything there is replayed.
    """
    resolved_ledger, resolved_repo, resolved_output = _validate_roots(
        ledger_root, repo_root, output_root
    )
    executable = _resolve_prepare(prepare) if prepare is not None else None
    prefix = _repository_prefix(resolved_repo)
    explicit_config = read_config(config_path) if config_path is not None else None
    git_seconds_used = _resolve_revisions(resolved_repo, revisions)
    resolved_revisions = list(git_seconds_used)

    ledger = Ledger.open(resolved_ledger)
    selected = [
        entry
        for entry in ledger.entries(artifact)
        if entry.get("state") == FindingState.VERIFIED_FIXED.value
    ]

    run_id = new_run_id()
    run_dir = resolved_output / run_id
    run_dir.mkdir(parents=True, exist_ok=False, mode=0o700)

    if not selected:
        scope_note = f" for artifact {artifact!r}" if artifact else ""
        report = scrub(
            _build_report(
                run_id=run_id,
                ledger_root=resolved_ledger,
                repo_root=resolved_repo,
                revisions=resolved_revisions,
                artifact_filter=artifact,
                results=[],
                reason=(
                    f"no VERIFIED_FIXED findings exist in the historical ledger{scope_note}; "
                    "nothing could be replayed to establish regression absence"
                ),
                report_path=run_dir / "replay-report.json",
                materialized=[
                    _Materialised(error="not materialized: no finding was selected").to_row(sha)
                    for sha in resolved_revisions
                ],
            )
        )
        _write_report_atomic(run_dir / "replay-report.json", report)
        return report

    results: list[dict[str, Any]] = []
    materialized: list[dict[str, Any]] = []

    def finish(reason: str, *, complete: bool) -> dict[str, Any]:
        report: dict[str, Any] = scrub(
            _build_report(
                run_id=run_id,
                ledger_root=resolved_ledger,
                repo_root=resolved_repo,
                revisions=resolved_revisions,
                artifact_filter=artifact,
                results=results,
                reason=reason,
                report_path=run_dir / "replay-report.json",
                materialized=materialized,
                complete=complete,
            )
        )
        _write_report_atomic(run_dir / "replay-report.json", report)
        return report

    try:
        active_registry = registry if registry is not None else build_registry()

        # Locate historical bundles once per finding before materializing revisions.
        historical_lookup: dict[tuple[str, str, str], _HistoricalLookup] = {}
        for entry in selected:
            key = (str(entry["artifact"]), str(entry["id"]), str(entry["fingerprint"]))
            historical_lookup[key] = _locate_historical_bundle(resolved_ledger, entry)

        #: Why each recorded commit cannot be used, or "" when the repository holds it.
        commit_reasons: dict[str, str] = {}
        #: The paths of each recorded commit that an older bundle's finding is checked against.
        commit_paths: dict[str, set[str]] = {}
        #: What each finding's verified commit showed about its reproduction, asked once.
        probe_checks: dict[tuple[str, str, str], tuple[bool, str]] = {}

        for sha in resolved_revisions:
            with tempfile.TemporaryDirectory(prefix="howlproof-replay-rev-") as scratch:
                revision_dir = Path(scratch).resolve() / "tree"
                record = _Materialised()
                try:
                    _materialise_revision(
                        resolved_repo, sha, revision_dir, record, git_seconds_used[sha], prefix
                    )
                except (OSError, ValueError) as error:
                    record.error = f"revision {sha} could not be materialized: {error}"
                    if prefix:
                        record.error += f" (it may not hold the directory {prefix!r})"
                row = record.to_row(sha)
                materialized.append(row)

                used_dirs: set[str] = {PREPARE_LOG_NAME}
                with _isolated_git_discovery(revision_dir):
                    unprepared = ""
                    if executable is not None and not record.error:
                        row["prepare"], unprepared = _run_prepare(
                            executable, sha, revision_dir, run_dir / sha[:12]
                        )
                    for entry in selected:
                        key = (str(entry["artifact"]), str(entry["id"]), str(entry["fingerprint"]))
                        loaded_bundle, historical_finding, bundle_path, locate_error = (
                            historical_lookup[key]
                        )
                        recorded = _recorded_outputs(loaded_bundle)
                        unbound = (
                            _unbound_reason(resolved_repo, loaded_bundle, commit_reasons)
                            or _prefix_reason(
                                resolved_repo,
                                loaded_bundle,
                                historical_finding or {},
                                prefix,
                                commit_paths,
                            )
                            if loaded_bundle is not None and not record.error
                            else ""
                        )
                        unseen = (
                            record.error
                            or unprepared
                            or unbound
                            or _redacted_contract(loaded_bundle, explicit_config)
                            or _unseen_location(
                                historical_finding or {},
                                record,
                                revision_dir,
                                recorded,
                                explicit_config.include_ignored if explicit_config else recorded,
                            )
                        )
                        if unseen:
                            results.append(
                                _unseen_item(sha, entry, historical_finding, bundle_path, unseen)
                            )
                            continue
                        item_dir_name = _unique_safe_segment(str(entry["id"]), used_dirs)
                        item = _replay_one(
                            sha=sha,
                            entry=entry,
                            loaded_bundle=loaded_bundle,
                            historical_finding=historical_finding,
                            historical_bundle_path=bundle_path,
                            locate_error=locate_error,
                            revision_dir=revision_dir,
                            item_evidence_root=run_dir / sha[:12] / item_dir_name,
                            explicit_config=explicit_config,
                            allow_network=allow_network,
                            registry=active_registry,
                            ledger_root=resolved_ledger,
                            repo_root=resolved_repo,
                            prefix=prefix,
                            probe_checks=probe_checks,
                            executable=executable,
                            probe_log_dir=run_dir / "verified" / item_dir_name,
                        )
                        item.setdefault("other_open_findings", [])
                        results.append(item)
    except BaseException as error:
        kind = (
            "replay integrity violation"
            if isinstance(error, ReplayIntegrityError)
            else f"replay stopped early with {type(error).__name__}"
        )
        # A report that cannot be written must not replace the original error.
        with suppress(OSError):
            finish(f"{kind}: {error}", complete=False)
        raise

    return finish(_summary_reason(results), complete=True)


def _resolve_prepare(path: Path) -> Path:
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise ValueError(f"--prepare executable cannot be resolved: {path}: {error}") from error
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise ValueError(f"--prepare must be an existing executable regular file: {path}")
    return resolved


def _added_names(root: Path, known: dict[str, str]) -> list[str]:
    """Files and links under root that are not in known."""
    added: list[str] = []
    for directory, dirnames, filenames in os.walk(root):
        links = [name for name in dirnames if os.path.islink(os.path.join(directory, name))]
        for name in (*filenames, *links):
            relative = Path(directory, name).relative_to(root).as_posix()
            if relative not in known:
                added.append(relative)
    return sorted(added)


def _digest_in_place(path: Path) -> str | None:
    """Digest of a regular file reached through no symlink, or None for anything else."""
    try:
        if path.resolve() != path or not path.is_file():
            return None
        return file_digest(path)
    except (OSError, RuntimeError):
        return None


def _printable_name(name: str) -> str:
    return name.encode("utf-8", errors="backslashreplace").decode("utf-8")


def _log_tail(output: IO[bytes]) -> str:
    """The last characters of the output, redacted before they are cut to length."""
    size = output.seek(0, os.SEEK_END)
    output.seek(max(0, size - _PREPARE_LOG_WINDOW_BYTES))
    text = redact(output.read(_PREPARE_LOG_WINDOW_BYTES).decode("utf-8", errors="replace"))
    if size > _PREPARE_LOG_WINDOW_BYTES:
        text = text[_PREPARE_LOG_MARGIN_CHARS:]
    return text[-_PREPARE_LOG_CHARS:]


def _run_prepare(
    executable: Path, sha: str, revision_dir: Path, log_dir: Path
) -> tuple[dict[str, Any], str]:
    """Run the operator's executable in a revision copy.

    Returns the report's ``prepare`` object and why the revision cannot be replayed, or
    an empty string. The executable may add files; it may not change or remove one.
    """
    before = {
        name: file_digest(revision_dir / name) for name in _added_names(revision_dir, known={})
    }
    log_dir.mkdir(parents=True, exist_ok=True)
    digest = ""
    exit_code: int | None = None
    failure = ""
    started = time.monotonic()
    with tempfile.TemporaryFile() as output:
        try:
            digest = file_digest(executable)
            process = subprocess.Popen(
                [str(executable)],
                cwd=revision_dir,
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                env={**os.environ, "HOWLPROOF_REVISION": sha},
                text=True,
                start_new_session=os.name == "posix",
            )
        except OSError as error:
            failure = f"it could not be started: {error}"
        else:
            try:
                exit_code = process.wait(timeout=PREPARE_TIMEOUT_SECONDS)
                if exit_code != 0:
                    failure = f"it exited with status {exit_code}"
            except subprocess.TimeoutExpired:
                exit_code = 124
                failure = f"it exceeded the {PREPARE_TIMEOUT_SECONDS:g} second limit and was killed"
            finally:
                # Also ends anything it left running, before the files are compared.
                stop(process, kill=True)
        duration_ms = int((time.monotonic() - started) * 1000)
        log = _log_tail(output)

    log_path = log_dir / PREPARE_LOG_NAME
    log_path.touch(mode=0o600)
    log_path.write_text(log, encoding="utf-8")

    changed = sorted(
        name for name, was in before.items() if _digest_in_place(revision_dir / name) != was
    )
    added = _added_names(revision_dir, before)
    if not failure and changed:
        failure = f"it changed or removed {len(changed)} file(s) of the revision"
    if not failure and any(_printable_name(name) != name for name in added):
        failure = "it added a file whose name is not UTF-8"
    result = {
        "file": _printable_name(executable.name),
        "sha256": digest,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "added_files": [_printable_name(name) for name in added[:_MAX_PREPARE_ROWS]],
        "added_files_count": len(added),
        "changed_files": changed[:_MAX_PREPARE_ROWS],
        "changed_files_count": len(changed),
    }
    if not failure:
        return result, ""
    return result, (
        f"--prepare {result['file']!r} failed at this revision: {failure}; "
        f"its output is in {log_dir.name}/{PREPARE_LOG_NAME}"
    )


def _unseen_item(
    sha: str,
    entry: dict[str, Any],
    historical_finding: dict[str, Any] | None,
    historical_bundle_path: str | None,
    reason: str,
) -> dict[str, Any]:
    """An item whose evaluator never ran: unseen content or an unrelated repository."""
    return {
        "revision": sha,
        "artifact": str(entry["artifact"]),
        "finding_id": str(entry["id"]),
        "fingerprint": str(entry["fingerprint"]),
        "check_id": str((historical_finding or {}).get("check_id", "")),
        "historical_bundle": historical_bundle_path,
        "status": STATUS_INCONCLUSIVE,
        "replay_outcome": None,
        "replay_reason": "",
        "replay_steps": [],
        "evidence_bundle": None,
        "other_open_findings": [],
        "reason": reason,
        "limitation": (
            "nothing was replayed or evaluated, so regression status is undetermined "
            "for this revision"
        ),
    }


def _redacted_contract(
    loaded_bundle: dict[str, Any] | None, explicit_config: ProofConfig | None
) -> str:
    """Why the recorded contract cannot be run, or an empty string.

    A check run with a redacted credential can pass only because every request is refused.
    """
    if explicit_config is not None or loaded_bundle is None:
        return ""
    pending: list[Any] = [loaded_bundle.get("config")]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            pending.extend(value.keys())
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
        elif isinstance(value, str) and REDACTION_MARKER in value:
            return (
                "the contract recorded in the historical bundle had credential values "
                "redacted, so it cannot be run as recorded; pass the contract with --config"
            )
    return ""


def _unbound_reason(repo_root: Path, loaded_bundle: dict[str, Any], cache: dict[str, str]) -> str:
    """Why the bundle's finding cannot be tied to this repository, or an empty string."""
    target = loaded_bundle.get("target")
    commit = target.get("commit") if isinstance(target, dict) else None
    if not isinstance(commit, str) or not _SHA_RE.fullmatch(commit):
        return (
            "the historical bundle records no commit, so its finding cannot be tied "
            "to this repository"
        )
    if commit not in cache:
        cache[commit] = _missing_commit_reason(repo_root, commit)
    return cache[commit]


def _missing_commit_reason(repo_root: Path, commit: str) -> str:
    deadline = time.monotonic() + GIT_DEADLINE_SECONDS
    args = ("cat-file", "-e", f"{commit}^{{commit}}")
    try:
        with _git_child(repo_root, args, deadline) as process:
            _finish_git(process, "cat-file", deadline)
    except (OSError, ValueError) as error:
        return (
            f"commit {commit} recorded by the historical bundle is not in this repository, "
            "or Git could not confirm it (wrong repository or shallow clone; --artifact "
            f"selects one artifact of a shared ledger): {error}"
        )
    return ""


def _prefix_reason(
    repo_root: Path,
    loaded_bundle: dict[str, Any],
    finding: dict[str, Any],
    prefix: str,
    cache: dict[str, set[str]],
) -> str:
    """Why the finding cannot be tied to the directory --repo names, or an empty string.

    Called only for a bundle whose recorded commit the repository holds.
    """
    target = loaded_bundle["target"]
    if "git_prefix" in target:
        recorded = target["git_prefix"]
        if recorded == prefix:
            return ""
        return (
            f"the historical bundle evaluated {recorded!r} of its repository, and --repo is "
            f"{prefix!r} of this one ('' is the top of the work tree)"
        )
    # An older bundle records no directory, so its recorded commit has to settle it.
    path = _finding_file(finding)
    if not path:
        return ""
    commit = str(target["commit"])
    try:
        if commit not in cache:
            listing = _read_listing(repo_root, commit, time.monotonic() + GIT_DEADLINE_SECONDS)
            cache[commit] = {
                os.fsdecode(row.partition(b"\t")[2]) for row in listing.split(b"\0") if row
            }
    except (OSError, ValueError) as error:
        return f"Git could not list the commit recorded by the historical bundle: {error}"
    older = "the historical bundle records no directory, and its recorded commit"
    if prefix + path not in cache[commit]:
        return f"{older} does not hold {path!r} below {prefix!r}"
    others = sorted(
        name for name in cache[commit] if name != prefix + path and name.endswith(f"/{path}")
    )
    if others:
        return (
            f"{older} holds another file of that name, {others[0]!r}, so the finding "
            f"may not belong to {prefix + path!r}"
        )
    return ""


def _validate_roots(
    ledger_root: Path, repo_root: Path, output_root: Path
) -> tuple[Path, Path, Path]:
    _reject_symlink_path(ledger_root, "ledger_root")
    _reject_symlink_path(repo_root, "repo_root")
    _reject_symlink_path(output_root, "output_root")

    if not ledger_root.is_dir():
        raise ValueError(f"ledger_root is not an existing directory: {ledger_root}")
    if (ledger_root / LEDGER_NAME).is_symlink():
        raise ValueError("historical ledger.json must not be a symlink")
    if not repo_root.is_dir():
        raise ValueError(f"repo_root is not an existing directory: {repo_root}")
    if output_root.exists() and not output_root.is_dir():
        raise ValueError(f"output_root exists and is not a directory: {output_root}")

    lex_ledger = Path(os.path.abspath(ledger_root))
    lex_repo = Path(os.path.abspath(repo_root))
    lex_output = Path(os.path.abspath(output_root))
    if _paths_overlap(lex_output, lex_ledger):
        raise ValueError(
            "output_root must be strictly separate from ledger_root "
            "(equal, nested, or parent overlap is refused)"
        )
    if _paths_overlap(lex_output, lex_repo):
        raise ValueError(
            "output_root must be strictly separate from repo_root "
            "(equal, nested, or parent overlap is refused)"
        )

    resolved_ledger = ledger_root.resolve()
    resolved_repo = repo_root.resolve()
    resolved_output = output_root.resolve()
    if _paths_overlap(resolved_output, resolved_ledger):
        raise ValueError(
            "output_root must be strictly separate from ledger_root "
            "(equal, nested, or parent overlap is refused)"
        )
    if _paths_overlap(resolved_output, resolved_repo):
        raise ValueError(
            "output_root must be strictly separate from repo_root "
            "(equal, nested, or parent overlap is refused)"
        )
    for root in _repository_roots(resolved_repo):
        if _paths_overlap(resolved_output, root):
            raise ValueError(
                "output_root must be strictly separate from every work tree and Git directory "
                f"of the repository that holds repo_root: {root}"
            )
    return resolved_ledger, resolved_repo, resolved_output


def _repository_prefix(repo_root: Path) -> str:
    """repo_root below the top of its work tree, such as "svc/", or "" at the top."""
    deadline = time.monotonic() + GIT_DEADLINE_SECONDS
    try:
        with _git_child(repo_root, ("rev-parse", "--show-prefix"), deadline) as process:
            assert process.stdout is not None
            output = process.stdout.read(_COPY_CHUNK)
            _finish_git(process, "rev-parse", deadline)
    except (OSError, ValueError) as error:
        raise ValueError(
            f"Git could not report where repo_root {repo_root} lies in its repository: {error}"
        ) from error
    return os.fsdecode(output.removesuffix(b"\n"))


def _repository_roots(repo_root: Path) -> list[Path]:
    """Every work tree and Git directory of the repository holding repo_root.

    Raises ValueError when Git cannot report all of them, so no output is written without
    knowing where the repository lies.
    """
    deadline = time.monotonic() + GIT_DEADLINE_SECONDS

    def ask(option: str) -> str:
        args = ("rev-parse", option)
        with _git_child(repo_root, args, deadline) as process:
            assert process.stdout is not None
            output = process.stdout.read(_COPY_CHUNK)
            _finish_git(process, "rev-parse", deadline)
        return os.fsdecode(output.removesuffix(b"\n"))

    try:
        # A bare repository, or a path inside a Git directory, has no top level to show.
        in_work_tree = ask("--is-inside-work-tree") == "true"
        names = [ask("--absolute-git-dir"), ask("--git-common-dir")]
        if in_work_tree:
            names.append(ask("--show-toplevel"))
        args = ("worktree", "list", "--porcelain", "-z")
        with _git_child(repo_root, args, deadline) as process:
            assert process.stdout is not None
            listed = process.stdout.read(MAX_LISTING_BYTES + 1)
            if len(listed) > MAX_LISTING_BYTES:
                raise ValueError(f"the work tree listing exceeds {MAX_LISTING_BYTES} bytes")
            _finish_git(process, "worktree list", deadline)
        # Every attribute ends with a NUL and every work tree with one more.
        if not listed.endswith(b"\0\0"):
            raise ValueError("the work tree listing is incomplete")
        names += [
            os.fsdecode(row.removeprefix(b"worktree "))
            for row in listed.split(b"\0")
            if row.startswith(b"worktree ")
        ]
    except (OSError, ValueError) as error:
        raise ValueError(
            f"Git could not report the repository that holds repo_root {repo_root}: {error}"
        ) from error
    # --git-common-dir may be relative to the directory Git ran in.
    roots = [(repo_root / name).resolve() for name in names]
    # Inside a .git directory the work tree beside it is not reported.
    if not in_work_tree:
        roots += [root.parent for root in roots if root.name == ".git"]
    return roots


def _reject_symlink_path(path: Path, label: str) -> None:
    if path.is_symlink() and not _is_system_link(Path(os.path.abspath(path))):
        raise ValueError(f"{label} must not be a symlink: {path}")
    # Walk every ancestor component, even when the leaf or an intermediate child already exists.
    probe = Path(os.path.abspath(path))
    while probe.parent != probe:
        if probe.is_symlink() and not _is_system_link(probe):
            raise ValueError(f"{label} must not live beneath a symlink: {probe}")
        probe = probe.parent


def _is_system_link(path: Path) -> bool:
    """True directly under the filesystem root, such as /home on Fedora Atomic."""
    return path.parent == path.parent.parent


def _git_env() -> dict[str, str]:
    env = {key: val for key, val in os.environ.items() if not key.startswith("GIT_")}
    env.update(
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_NO_LAZY_FETCH="1",
        GIT_TERMINAL_PROMPT="0",
        GIT_OPTIONAL_LOCKS="0",
    )
    return env


def _paths_overlap(first: Path, second: Path) -> bool:
    return first == second or first in second.parents or second in first.parents


def _resolve_revisions(repo_root: Path, revisions: Sequence[str]) -> dict[str, float]:
    """Map each commit id, in order, to the deadline seconds that resolving it used."""
    if not revisions:
        raise ValueError("at least one --revision must be specified")
    resolved: dict[str, float] = {}
    for raw in revisions:
        if not isinstance(raw, str):
            raise ValueError(f"invalid revision: {raw!r}")  # noqa: TRY004
        rev = raw.strip()
        if not rev or rev.startswith("-") or any(ch.isspace() for ch in rev):
            raise ValueError(f"invalid revision expression: {raw!r}")
        unresolved = f"revision {rev!r} could not be resolved to a commit in {repo_root}"
        started = time.monotonic()
        deadline = started + GIT_DEADLINE_SECONDS
        args = ("rev-parse", "--verify", f"{rev}^{{commit}}")
        try:
            with _git_child(repo_root, args, deadline) as process:
                assert process.stdout is not None
                output = process.stdout.read(_COPY_CHUNK)
                _finish_git(process, "rev-parse", deadline)
        except (OSError, ValueError) as error:
            raise ValueError(f"{unresolved}: {error}") from error
        sha = output.decode("ascii", errors="replace").strip()
        if not _SHA_RE.fullmatch(sha):
            raise ValueError(unresolved)
        resolved[sha] = resolved.get(sha, 0.0) + time.monotonic() - started
    return resolved


def _kill_git(process: subprocess.Popen[bytes]) -> None:
    """Kill an unreaped Git child together with anything it started."""
    if process.returncode is not None:
        return
    if os.name == "posix":
        with suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, signal.SIGKILL)
    else:
        process.kill()


def _check_deadline(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise ValueError(f"git exceeded the {GIT_DEADLINE_SECONDS:g} second deadline")


@contextmanager
def _git_child(
    repo_root: Path, args: Sequence[str], deadline: float
) -> Iterator[subprocess.Popen[bytes]]:
    """Run one Git command that is killed at the deadline and always reaped.

    stderr is discarded so a noisy child can never block on a full pipe.
    """
    process = subprocess.Popen(
        ["git", "-C", str(repo_root), *args],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=_git_env(),
        start_new_session=os.name == "posix",
    )
    # The timer ends a blocked read or write: a killed child closes its pipes.
    timer = threading.Timer(max(0.0, deadline - time.monotonic()), _kill_git, (process,))
    timer.daemon = True
    try:
        timer.start()
        yield process
    except (OSError, ValueError):
        # Report the deadline, not the broken pipe or short read that it caused.
        _check_deadline(deadline)
        raise
    finally:
        timer.cancel()
        _kill_git(process)
        process.wait()
        for stream in (process.stdin, process.stdout):
            if stream is not None:
                with suppress(OSError):
                    stream.close()


def _finish_git(process: subprocess.Popen[bytes], command: str, deadline: float) -> None:
    code = process.wait()
    _check_deadline(deadline)
    if code != 0:
        raise ValueError(f"git {command} exited with status {code}")


def _read_listing(repo_root: Path, sha: str, deadline: float, prefix: str = "") -> bytes:
    """The tree of sha, or of its directory prefix, with paths relative to what is listed."""
    listing = bytearray()
    tree = f"{sha}:{prefix.removesuffix('/')}" if prefix else sha
    args = ("ls-tree", "-r", "-z", "--full-tree", tree)
    with _git_child(repo_root, args, deadline) as process:
        assert process.stdout is not None
        while chunk := process.stdout.read(_COPY_CHUNK):
            _check_deadline(deadline)
            listing += chunk
            if len(listing) > MAX_LISTING_BYTES:
                raise ValueError(f"revision tree listing exceeds {MAX_LISTING_BYTES} bytes")
        _finish_git(process, "ls-tree", deadline)
    return bytes(listing)


def _safe_tree_name(raw: bytes) -> str:
    try:
        name = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        shown = raw.decode("utf-8", errors="backslashreplace")
        raise ValueError(f"refusing unsafe tree path that is not UTF-8: {shown!r}") from error
    # An empty or absolute name splits into an empty part.
    if any(part in ("", ".", "..") or part.lower() == ".git" for part in name.split("/")):
        raise ValueError(f"refusing unsafe tree path: {name!r}")
    return name


def _parse_listing(listing: bytes, record: _Materialised) -> list[_TreeFile]:
    """Validate every entry before any is written; record the ones never written."""
    rows = [row for row in listing.split(b"\0") if row]
    if len(rows) > MAX_TREE_ENTRIES:
        raise ValueError(f"revision exceeds {MAX_TREE_ENTRIES} tree entries")
    files: list[_TreeFile] = []
    for row in rows:
        meta, tab, raw_name = row.partition(b"\t")
        fields = meta.split()
        if not tab or len(fields) != 3:
            raise ValueError("refusing malformed git ls-tree output")
        mode, _kind, oid = fields
        name = _safe_tree_name(raw_name)
        if mode in _SKIPPED_MODES:
            record.skipped[name] = _SKIPPED_MODES[mode]
        elif mode in _FILE_MODES:
            files.append((name, _FILE_MODES[mode], oid))
        else:
            raise ValueError(f"refusing unsafe tree mode {mode!r} for {name!r}")
    if len(files) > MAX_FILES:
        raise ValueError(f"revision exceeds {MAX_FILES} files")
    return files


def _write_blobs(
    repo_root: Path,
    files: list[_TreeFile],
    dest_dir: Path,
    record: _Materialised,
    deadline: float,
) -> None:
    total = 0
    with _git_child(repo_root, ("cat-file", "--batch"), deadline) as process:
        assert process.stdin is not None
        assert process.stdout is not None
        for name, mode, oid in files:
            _check_deadline(deadline)
            process.stdin.write(oid + b"\n")
            process.stdin.flush()
            header = process.stdout.readline(_COPY_CHUNK).split()
            if len(header) != 3 or header[0] != oid or header[1] != b"blob":
                raise ValueError(f"git cat-file could not read the blob for {name!r}")
            remaining = int(header[2])
            total += remaining
            if total > MAX_EXTRACTED_BYTES:
                raise ValueError(f"revision exceeds cumulative {MAX_EXTRACTED_BYTES} bytes")

            path = dest_dir / name
            path.parent.mkdir(parents=True, exist_ok=True)
            head = b""
            # Exclusive creation refuses a tree that names one path twice.
            with path.open("xb") as out:
                while remaining:
                    _check_deadline(deadline)
                    chunk = process.stdout.read(min(_COPY_CHUNK, remaining))
                    if not chunk:
                        raise ValueError(f"git cat-file output ended early at {name!r}")
                    head += chunk[: len(_LFS_PREFIX) - len(head)]
                    out.write(chunk)
                    remaining -= len(chunk)
            path.chmod(mode)
            if process.stdout.read(1) != b"\n":
                raise ValueError(f"git cat-file output is malformed after {name!r}")
            record.files += 1
            # Written all the same: Target lists such a file and does not copy it.
            if int(header[2]) > target_limits.MAX_FILE_BYTES:
                record.oversized.add(name)
            if head == _LFS_PREFIX:
                record.lfs_pointers.add(name)
        process.stdin.close()
        _finish_git(process, "cat-file", deadline)


def _materialise_revision(
    repo_root: Path,
    sha: str,
    dest_dir: Path,
    record: _Materialised,
    seconds_used: float = 0.0,
    prefix: str = "",
) -> None:
    """Write a revision's raw blobs under dest_dir: no checkout, archive or filter.

    ``seconds_used`` is what earlier Git work already took from this revision's deadline.
    With ``prefix``, only that directory is written, as the root of dest_dir.
    """
    deadline = time.monotonic() + GIT_DEADLINE_SECONDS - seconds_used
    files = _parse_listing(_read_listing(repo_root, sha, deadline, prefix), record)
    dest_dir.mkdir(parents=True)
    _write_blobs(repo_root, files, dest_dir, record, deadline)


@contextmanager
def _isolated_git_discovery(revision_dir: Path) -> Iterator[None]:
    """Stop Git from finding any repository above the materialised tree."""
    saved = {key: value for key, value in os.environ.items() if key.startswith("GIT_")}
    for key in saved:
        del os.environ[key]
    os.environ["GIT_CEILING_DIRECTORIES"] = str(revision_dir.resolve().parent)
    try:
        yield
    finally:
        for key in [key for key in os.environ if key.startswith("GIT_")]:
            del os.environ[key]
        os.environ.update(saved)


def _recorded_outputs(loaded_bundle: dict[str, Any] | None) -> list[str]:
    """The include_ignored entries of the contract that the historical evaluation used."""
    contract = (loaded_bundle or {}).get("config")
    entries = contract.get("include_ignored") if isinstance(contract, dict) else None
    return [str(entry) for entry in entries] if isinstance(entries, list) else []


def _covers(entries: Sequence[str], path: PurePosixPath) -> bool:
    names = {path.as_posix(), *(parent.as_posix() for parent in path.parents)}
    return any(posixpath.normpath(entry) in names for entry in entries)


def _unseen_location(
    finding: dict[str, Any],
    record: _Materialised,
    revision_dir: Path,
    recorded_outputs: Sequence[str],
    replayed_outputs: Sequence[str],
) -> str:
    """Why the evaluator could not see the finding's own file, or an empty string.

    The two lists are the include_ignored entries of the recorded contract and of the
    contract used for this replay.
    """
    location = _location_path(finding)
    if not location:
        return ""
    path = PurePosixPath(location)
    for candidate in (path, *path.parents):
        kind = record.skipped.get(candidate.as_posix())
        if kind is not None:
            return (
                f"the finding's file {location!r} was not materialized: "
                f"{candidate.as_posix()!r} is a {kind} at this revision"
            )
    if path.as_posix() in record.lfs_pointers:
        return (
            f"the finding's file {location!r} is a Git LFS pointer at this revision; "
            "LFS content is not fetched"
        )
    # Git symlinks are never materialized, so one found here was made by --prepare.
    if any((revision_dir / part).is_symlink() for part in (path, *path.parents)):
        return (
            f"the finding's file {location!r} is reached through a symlink, "
            "which is not copied to the evaluator"
        )
    present = (revision_dir / path).is_file()
    if path.as_posix() in record.oversized or (
        present and (revision_dir / path).stat().st_size > target_limits.MAX_FILE_BYTES
    ):
        return f"the finding's file {location!r} is too large and is not copied to the evaluator"
    if not present and _covers([*recorded_outputs, *replayed_outputs], path):
        return (
            f"the finding's file {location!r} is a build output that the contract adds with "
            "include_ignored, and Git does not hold it at this revision"
        )
    if present and SKIP_DIRS.intersection(path.parts) and not _covers(replayed_outputs, path):
        return (
            f"the finding's file {location!r} lies in a directory that HowlProof does not "
            "evaluate, and this contract does not add it with include_ignored"
        )
    return ""


def _location_path(finding: dict[str, Any]) -> str:
    raw = _LINE_SUFFIX_RE.sub("", str(finding.get("location") or ""))
    return PurePosixPath(raw).as_posix() if raw else ""


def _finding_file(finding: dict[str, Any]) -> str:
    """The file a finding names, or an empty string when it names none, such as a URL path."""
    location = _location_path(finding)
    if location.startswith("/"):
        # An HTTP check's location is a URL path. The browser check joins its app_root and
        # page, which starts with a slash when app_root is empty.
        if not str(finding.get("check_id", "")).startswith("web.dom_injection"):
            return ""
        location = location.lstrip("/")
    return posixpath.normpath(location) if location else ""


def _unread_reason(
    *,
    finding: dict[str, Any],
    entry: dict[str, Any],
    loaded_bundle: dict[str, Any],
    ledger_root: Path,
    repo_root: Path,
    revision_dir: Path,
    files_read: dict[str, dict[str, bool]],
    prefix: str,
) -> str:
    """Why a passing re-evaluation says nothing about the finding's file, or an empty string."""
    path = _finding_file(finding)
    if not path:
        return ""
    if not (revision_dir / path).is_file():
        unproven = _unproven_removal(path, entry, loaded_bundle, ledger_root, repo_root, prefix)
        if not unproven:
            return ""
        return (
            f"the finding's file {path!r} is gone at this revision and a moved defect cannot "
            f"be excluded: {unproven}"
        )
    read = files_read.get(path)
    if read is None:
        # An evaluator that reads nothing through Target shows in its own way what it reached.
        return f"the check did not read the finding's file {path!r}" if files_read else ""
    problems = []
    if not read["whole"]:
        problems.append("was cut at the check's read limit")
    if read["nul"]:
        problems.append("holds a NUL byte, as binary or UTF-16 content does")
    if not problems:
        return ""
    return f"the finding's file {path!r} {' and '.join(problems)}, so the check did not see it all"


def _unproven_removal(
    path: str,
    entry: dict[str, Any],
    loaded_bundle: dict[str, Any],
    ledger_root: Path,
    repo_root: Path,
    prefix: str,
) -> str:
    """Why the verified fix is not shown to have removed the file, or an empty string."""
    commit, problem = _verification_commit(entry, ledger_root, repo_root, prefix)
    if problem:
        return problem
    try:
        if _commit_holds(repo_root, commit, prefix + path):
            return "the commit that verified the fix still holds it"
        # A path that was never there, such as one relative to an evaluated subdirectory,
        # is absent from every commit and shows nothing about what the fix did.
        found = loaded_bundle["target"]["commit"]
        deadline = time.monotonic() + GIT_DEADLINE_SECONDS
        if not _tree_entry(repo_root, found, prefix + path, deadline).startswith(b"100"):
            return "the commit that recorded the finding does not hold it as a file either"
    except (OSError, ValueError) as error:
        return f"Git could not confirm that the fix removed it: {error}"
    return ""


def _verification_commit(
    entry: dict[str, Any], ledger_root: Path, repo_root: Path, prefix: str
) -> tuple[str, str]:
    """The commit at which the fix was verified, or why there is none to rely on."""
    history = entry.get("history")
    runs = [
        str(event.get("run_id", ""))
        for event in (history if isinstance(history, list) else [])
        if isinstance(event, dict) and event.get("state") == FindingState.VERIFIED_FIXED.value
    ]
    run_id = runs[-1] if runs else ""
    if run_id in {"", ".", ".."} or Path(run_id).name != run_id:
        return "", "the ledger names no usable verification run"
    directory = ledger_root / run_id
    if directory.is_symlink():
        return "", f"the verification bundle {run_id} cannot be used: it is a symlink"
    try:
        verified = Bundle.load(directory)
    except (OSError, ValueError) as error:
        return "", f"the verification bundle {run_id} cannot be used: {error}"
    target = verified.get("target")
    if not isinstance(target, dict) or target.get("is_git") is not True:
        return "", "the fix was not verified in a Git work tree"
    if target.get("dirty") is not False:
        return "", "the fix was verified with uncommitted changes"
    if target.get("git_prefix", prefix) != prefix:
        return "", "the fix was verified on another directory of the repository"
    commit = target.get("commit")
    if not isinstance(commit, str) or not _SHA_RE.fullmatch(commit):
        return "", "the verification bundle records no commit"
    missing = _missing_commit_reason(repo_root, commit)
    if missing:
        return "", f"the commit that verified the fix cannot be read: {missing}"
    if prefix:
        try:
            deadline = time.monotonic() + GIT_DEADLINE_SECONDS
            row = _tree_entry(repo_root, commit, prefix.removesuffix("/"), deadline)
        except (OSError, ValueError) as error:
            return "", f"Git could not read the commit that verified the fix: {error}"
        # A file or submodule under that name is not the directory.
        if not row.startswith(b"040000 "):
            return "", f"the commit that verified the fix does not hold the directory {prefix!r}"
    return commit, ""


def _commit_holds(repo_root: Path, commit: str, path: str) -> bool:
    """Whether commit holds path. Raises unless Git shows clearly that it does or does not."""
    deadline = time.monotonic() + GIT_DEADLINE_SECONDS
    args = ("cat-file", "-e", f"{commit}:{path}")
    try:
        with _git_child(repo_root, args, deadline) as process:
            _finish_git(process, "cat-file", deadline)
    except ValueError:
        # cat-file also fails for other reasons; only an empty listing shows absence.
        if _tree_entry(repo_root, commit, path, deadline):
            raise
        return False
    return True


def _tree_entry(repo_root: Path, commit: str, path: str, deadline: float) -> bytes:
    """The ls-tree row of path in commit; empty only when the commit does not hold it."""
    args = ("--literal-pathspecs", "ls-tree", "-z", "--full-tree", commit, "--", path)
    with _git_child(repo_root, args, deadline) as process:
        assert process.stdout is not None
        output = process.stdout.read(_COPY_CHUNK)
        _finish_git(process, "ls-tree", deadline)
    return output


def _probe_matches_fix(
    finding: dict[str, Any],
    entry: dict[str, Any],
    config: ProofConfig,
    ledger_root: Path,
    repo_root: Path,
    prefix: str,
    executable: Path | None,
    log_dir: Path,
) -> tuple[bool, str]:
    """Whether the reproduction also confirms where the fix was verified, and what that showed.

    A text search that also matches the repaired code cannot tell the defect from the fix.
    """
    unchecked = "it could not be checked against the commit that verified the fix"
    commit, problem = _verification_commit(entry, ledger_root, repo_root, prefix)
    if problem:
        return False, f"{unchecked}: {problem}"
    try:
        with tempfile.TemporaryDirectory(prefix="howlproof-replay-rev-") as scratch:
            tree = Path(scratch).resolve() / "tree"
            _materialise_revision(repo_root, commit, tree, _Materialised(), 0.0, prefix)
            with _isolated_git_discovery(tree):
                # Prepared like any revision, so that a build output can be searched.
                if executable is not None:
                    _, failure = _run_prepare(executable, commit, tree, log_dir)
                    if failure:
                        return False, f"{unchecked}: {failure}"
                result = replay(finding, tree, config)
    except (TargetError, OSError, ValueError) as error:
        return False, f"{unchecked}: {commit[:12]}: {error}"
    if result.integrity_violation:
        raise ReplayIntegrityError(
            f"the copy of {commit} mutated during reproduction replay: {result.reason}"
        )
    if result.outcome != CONFIRMED:
        return False, (
            f"the reproduction does not confirm at {commit[:12]}, where the fix was verified"
        )
    return True, (
        f"the recorded reproduction was set aside: it also confirms at {commit[:12]}, where the "
        "fix was verified, so it cannot tell the defect from the fix"
    )


def _locate_historical_bundle(
    ledger_root: Path, entry: dict[str, Any]
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None, str]:
    finding_id = str(entry["id"])
    fingerprint = str(entry["fingerprint"])
    artifact = str(entry["artifact"])

    candidates = [
        str(value)
        for value in dict.fromkeys(
            [entry.get("last_seen_run", ""), entry.get("first_seen_run", "")]
        )
        if value
    ]
    checked: set[str] = set()
    for run_id in candidates:
        if Path(run_id).name != run_id or run_id in {".", ".."}:
            return (
                None,
                None,
                None,
                f"invalid historical run identifier {run_id!r} in ledger for {finding_id}",
            )
        checked.add(run_id)
        candidate_dir = ledger_root / run_id
        if candidate_dir.is_symlink():
            return (
                None,
                None,
                str(candidate_dir),
                f"historical bundle {run_id} is a symlink and failed integrity verification",
            )
        if not candidate_dir.exists():
            continue
        try:
            loaded = Bundle.load(candidate_dir)
        except BundleError as error:
            return (
                None,
                None,
                str(candidate_dir),
                f"historical bundle {run_id} failed integrity verification: {error}",
            )
        matched = _match_finding_in_bundle(loaded, artifact, finding_id, fingerprint)
        if matched is not None:
            return loaded, matched, str(candidate_dir), ""

    tamper_errors: list[str] = []
    for candidate_dir in sorted(ledger_root.glob("hp-*"), reverse=True):
        if candidate_dir.name in checked:
            continue
        if candidate_dir.is_symlink():
            tamper_errors.append(f"{candidate_dir.name}: bundle path is a symlink")
            continue
        if not candidate_dir.is_dir():
            continue
        try:
            loaded = Bundle.load(candidate_dir)
        except BundleError as error:
            tamper_errors.append(f"{candidate_dir.name}: {error}")
            continue
        matched = _match_finding_in_bundle(loaded, artifact, finding_id, fingerprint)
        if matched is not None:
            return loaded, matched, str(candidate_dir), ""

    if tamper_errors:
        return (
            None,
            None,
            None,
            "no intact historical bundle holds this finding; integrity verification failed for: "
            + "; ".join(tamper_errors[:3]),
        )
    return (
        None,
        None,
        None,
        f"historical bundle holding {finding_id} is missing under {ledger_root}",
    )


def _match_finding_in_bundle(
    loaded: dict[str, Any], artifact: str, finding_id: str, fingerprint: str
) -> dict[str, Any] | None:
    if loaded.get("manifest", {}).get("artifact") != artifact:
        return None
    for finding in loaded.get("findings", []):
        if finding.get("id") == finding_id and finding.get("fingerprint") == fingerprint:
            return dict(finding)
    return None


def _config_for_finding(
    explicit_config: ProofConfig | None,
    loaded_bundle: dict[str, Any],
    revision_dir: Path,
    artifact: str,
) -> ProofConfig:
    if explicit_config is not None:
        return explicit_config
    from_bundle = _config_from_bundle(loaded_bundle.get("config"))
    if from_bundle is not None:
        return from_bundle
    found = find_config(revision_dir)
    if found is not None:
        try:
            return read_config(found)
        except (OSError, ValueError, ValidationError):
            pass
    return default_config(artifact, ["default"])


def _config_from_bundle(raw: Any) -> ProofConfig | None:
    if not isinstance(raw, dict):
        return None
    data = dict(raw)
    data.pop("source", None)
    data["acceptance"] = []
    exclusions = data.get("exclusions")
    if isinstance(exclusions, list):
        converted: list[Any] = []
        for item in exclusions:
            if isinstance(item, dict):
                entry = dict(item)
                expires = entry.get("expires")
                if isinstance(expires, str):
                    try:
                        entry["expires"] = date.fromisoformat(expires)
                    except ValueError:
                        return None
                converted.append(entry)
            else:
                converted.append(item)
        data["exclusions"] = converted
    try:
        return ProofConfig.model_validate(data)
    except ValidationError:
        return None


def _scoped_replay_config(
    config: ProofConfig, finding: dict[str, Any], evaluator_id: str, registry: Registry
) -> ProofConfig:
    data = config.model_dump()
    data["acceptance"] = []
    data["profiles"] = [evaluator_id]
    evaluator = registry.get(evaluator_id)
    data["adversaries"] = [evaluator.adversary.value]
    return ProofConfig.model_validate(data)


def _has_supported_reproduction(finding: dict[str, Any]) -> bool:
    reproduction = finding.get("reproduction")
    if not isinstance(reproduction, dict):
        return False
    steps = reproduction.get("steps")
    if not isinstance(steps, list) or not steps:
        return False
    return all(isinstance(step, dict) and step.get("kind") in SUPPORTED_KINDS for step in steps)


def _replay_one(
    *,
    sha: str,
    entry: dict[str, Any],
    loaded_bundle: dict[str, Any] | None,
    historical_finding: dict[str, Any] | None,
    historical_bundle_path: str | None,
    locate_error: str,
    revision_dir: Path,
    item_evidence_root: Path,
    explicit_config: ProofConfig | None,
    allow_network: bool,
    registry: Registry,
    ledger_root: Path,
    repo_root: Path,
    prefix: str,
    probe_checks: dict[tuple[str, str, str], tuple[bool, str]],
    executable: Path | None,
    probe_log_dir: Path,
) -> dict[str, Any]:
    artifact = str(entry["artifact"])
    finding_id = str(entry["id"])
    fingerprint = str(entry["fingerprint"])

    if loaded_bundle is None or historical_finding is None:
        return {
            "revision": sha,
            "artifact": artifact,
            "finding_id": finding_id,
            "fingerprint": fingerprint,
            "check_id": "",
            "historical_bundle": historical_bundle_path,
            "status": STATUS_INCONCLUSIVE,
            "replay_outcome": None,
            "replay_reason": "",
            "replay_steps": [],
            "evidence_bundle": None,
            "reason": locate_error or "historical bundle for finding could not be loaded",
            "limitation": (
                "without an intact historical bundle carrying the finding's check and "
                "reproduction, regression replay cannot determine whether this revision regressed"
            ),
        }

    check_id = str(historical_finding.get("check_id", ""))
    config = _config_for_finding(explicit_config, loaded_bundle, revision_dir, artifact)

    replay_outcome: str | None = NOT_SUPPORTED
    replay_reason = "finding has no directly replayable reproduction steps"
    replay_steps: list[dict[str, Any]] = []

    if _has_supported_reproduction(historical_finding):
        try:
            replay_res = replay(historical_finding, revision_dir, config)
        except (TargetError, OSError) as error:
            replay_outcome = NOT_SUPPORTED
            replay_reason = f"recorded reproduction failed to run: {error}"
            replay_steps = []
        else:
            if replay_res.integrity_violation:
                raise ReplayIntegrityError(
                    f"materialized revision {sha} mutated during reproduction replay of "
                    f"{finding_id}: {replay_res.reason}"
                )
            replay_outcome = replay_res.outcome
            replay_reason = replay_res.reason
            replay_steps = [step.to_dict() for step in replay_res.steps]

    evaluator_id = _evaluator_of(historical_finding, registry)
    if not registry_has(registry, evaluator_id):
        if replay_outcome == CONFIRMED:
            return {
                "revision": sha,
                "artifact": artifact,
                "finding_id": finding_id,
                "fingerprint": fingerprint,
                "check_id": check_id,
                "historical_bundle": historical_bundle_path,
                "status": STATUS_REGRESSED,
                "replay_outcome": replay_outcome,
                "replay_reason": replay_reason,
                "replay_steps": replay_steps,
                "evidence_bundle": None,
                "reason": (
                    f"recorded reproduction confirmed regression ({replay_reason}); "
                    f"evaluator {evaluator_id!r} is not registered for supplementary re-evaluation"
                ),
                "limitation": (
                    "re-executed only the stored reproduction steps at this revision; "
                    "no fresh evaluator bundle was written and other defects were not checked"
                ),
            }
        return {
            "revision": sha,
            "artifact": artifact,
            "finding_id": finding_id,
            "fingerprint": fingerprint,
            "check_id": check_id,
            "historical_bundle": historical_bundle_path,
            "status": STATUS_INCONCLUSIVE,
            "replay_outcome": replay_outcome,
            "replay_reason": replay_reason,
            "replay_steps": replay_steps,
            "evidence_bundle": None,
            "reason": (
                f"evaluator {evaluator_id!r} for check {check_id!r} is not registered; "
                "absence of a replay match cannot establish that the fix still holds"
            ),
            "limitation": (
                "an unregistered evaluator leaves regression status undetermined for this revision"
            ),
        }

    scoped = _scoped_replay_config(config, historical_finding, evaluator_id, registry)
    item_evidence_root.mkdir(parents=True, exist_ok=True)
    try:
        eval_result = evaluate(
            target_root=revision_dir,
            config=scoped,
            registry=registry,
            evidence_root=item_evidence_root,
            allow_network=allow_network,
            config_source=f"replay-fixed for {finding_id} at {sha}",
        )
    except EvaluationError as error:
        if replay_outcome == CONFIRMED:
            return {
                "revision": sha,
                "artifact": artifact,
                "finding_id": finding_id,
                "fingerprint": fingerprint,
                "check_id": check_id,
                "historical_bundle": historical_bundle_path,
                "status": STATUS_REGRESSED,
                "replay_outcome": replay_outcome,
                "replay_reason": replay_reason,
                "replay_steps": replay_steps,
                "evidence_bundle": None,
                "reason": (
                    f"recorded reproduction confirmed regression ({replay_reason}); "
                    f"scoped re-evaluation failed to start: {error}"
                ),
                "limitation": (
                    "re-executed only the stored reproduction steps at this revision; "
                    "scoped evaluator setup failed and other defects were not checked"
                ),
            }
        return {
            "revision": sha,
            "artifact": artifact,
            "finding_id": finding_id,
            "fingerprint": fingerprint,
            "check_id": check_id,
            "historical_bundle": historical_bundle_path,
            "status": STATUS_INCONCLUSIVE,
            "replay_outcome": replay_outcome,
            "replay_reason": replay_reason,
            "replay_steps": replay_steps,
            "evidence_bundle": None,
            "reason": f"scoped evaluator failed to start: {error}",
            "limitation": (
                "when the scoped evaluator cannot run, regression absence is not established"
            ),
        }

    target_state = eval_result.get("target", {})
    digest_before = target_state.get("tree_digest_before")
    digest_after = target_state.get("tree_digest_after")
    if (
        eval_result.get("deciding_rule") == "integrity"
        or not digest_before
        or not digest_after
        or digest_before != digest_after
    ):
        raise ReplayIntegrityError(
            f"materialized revision {sha} mutated during scoped re-evaluation of {finding_id}"
        )

    evidence_bundle = str(eval_result.get("path", "")) or None
    if target_state.get("is_git"):
        return {
            "revision": sha,
            "artifact": artifact,
            "finding_id": finding_id,
            "fingerprint": fingerprint,
            "check_id": check_id,
            "historical_bundle": historical_bundle_path,
            "status": STATUS_INCONCLUSIVE,
            "replay_outcome": replay_outcome,
            "replay_reason": replay_reason,
            "replay_steps": replay_steps,
            "evidence_bundle": evidence_bundle,
            "reason": (
                "the evaluation treated the materialized tree as a Git work tree, "
                "so an ignore rule may have hidden files from it"
            ),
            "limitation": (
                "an evaluation that may not have seen the revision's content "
                "cannot establish whether the defect is present"
            ),
        }

    def of_evaluator(value: str) -> bool:
        return value == evaluator_id or value.startswith(evaluator_id + ".")

    matched_findings = [
        f for f in eval_result.get("findings", []) if f.get("fingerprint") == fingerprint
    ]
    relevant = [c for c in eval_result.get("checks", []) if of_evaluator(c["check_id"])]
    original = [c for c in relevant if c["check_id"] == check_id]

    confirmed = replay_outcome == CONFIRMED
    probe_note = ""
    confirming = {step["kind"] for step in replay_steps if step["matched"]}
    text_only = confirming == {"file_probe"}
    if confirmed and text_only and not matched_findings:
        key = (artifact, finding_id, fingerprint)
        if key not in probe_checks:
            probe_checks[key] = _probe_matches_fix(
                historical_finding,
                entry,
                config,
                ledger_root,
                repo_root,
                prefix,
                executable,
                probe_log_dir,
            )
        set_aside, probe_note = probe_checks[key]
        confirmed = not set_aside

    if confirmed or matched_findings:
        parts = []
        if confirmed:
            parts.append(f"recorded reproduction confirmed the defect ({replay_reason})")
        if matched_findings:
            parts.append(f"scoped evaluator {evaluator_id} re-raised fingerprint {fingerprint}")
        if probe_note:
            parts.append(probe_note)
        return {
            "revision": sha,
            "artifact": artifact,
            "finding_id": finding_id,
            "fingerprint": fingerprint,
            "check_id": check_id,
            "historical_bundle": historical_bundle_path,
            "status": STATUS_REGRESSED,
            "replay_outcome": replay_outcome,
            "replay_reason": replay_reason,
            "replay_steps": replay_steps,
            "evidence_bundle": evidence_bundle,
            "reason": "; ".join(parts),
            "limitation": (
                "re-checks only this previously fixed finding at this revision; "
                "it does not evaluate unrelated checks or overall release readiness"
            ),
        }

    raised = [
        f for f in eval_result.get("findings", []) if of_evaluator(str(f.get("check_id", "")))
    ]
    #: Findings the historical bundle holds besides this one, by fingerprint.
    recorded = {
        f.get("fingerprint"): str(f.get("id"))
        for f in loaded_bundle.get("findings", [])
        if f.get("fingerprint") and f.get("fingerprint") != fingerprint
    }
    unrecorded = [f for f in raised if f.get("fingerprint") not in recorded]
    explained = {f.get("check_id") for f in raised if f.get("fingerprint") in recorded}
    failed = [str(c["check_id"]) for c in relevant if c.get("status") == "FAILED"]
    # A FAILED check may also have left something unread, which its findings do not show.
    left_unread = [
        str(item) for c in relevant for item in (c.get("detail") or {}).get("unread", [])
    ]
    accounted = (
        bool(original)
        and not left_unread
        and all(c.get("status") in {"VERIFIED", "FAILED"} for c in relevant)
        and not unrecorded
        and all(failed_id in explained for failed_id in failed)
    )

    # Asked only where the verdict would be STILL_FIXED, so it can never hide a regression.
    unread = (
        _unread_reason(
            finding=historical_finding,
            entry=entry,
            loaded_bundle=loaded_bundle,
            ledger_root=ledger_root,
            repo_root=repo_root,
            revision_dir=revision_dir,
            files_read=eval_result.get("files_read") or {},
            prefix=prefix,
        )
        if accounted
        else ""
    )
    if unread:
        return {
            "revision": sha,
            "artifact": artifact,
            "finding_id": finding_id,
            "fingerprint": fingerprint,
            "check_id": check_id,
            "historical_bundle": historical_bundle_path,
            "status": STATUS_INCONCLUSIVE,
            "replay_outcome": replay_outcome,
            "replay_reason": replay_reason,
            "replay_steps": replay_steps,
            "evidence_bundle": evidence_bundle,
            "reason": "; ".join(filter(None, [unread, probe_note])),
            "limitation": (
                "a check that did not see the finding's file cannot establish that the "
                "defect remains fixed"
            ),
        }

    if accounted:
        others = sorted({recorded[f.get("fingerprint")] for f in raised})
        reason = f"scoped evaluator {evaluator_id} completed and did not re-raise this finding"
        limitation = (
            "re-verifies only the original finding's scoped check at this revision; "
            "it does not establish the absence of other defects or regressions elsewhere"
        )
        if others:
            listed = ", ".join(others)
            reason += f"; it raised only findings the historical bundle records: {listed}"
            state = (
                f"the check {', '.join(failed)} still fails for {listed}"
                if failed
                else f"{listed} are still raised"
            )
            limitation = f"{state}; {limitation}"
        return {
            "revision": sha,
            "artifact": artifact,
            "finding_id": finding_id,
            "fingerprint": fingerprint,
            "check_id": check_id,
            "historical_bundle": historical_bundle_path,
            "status": STATUS_STILL_FIXED,
            "replay_outcome": replay_outcome,
            "replay_reason": replay_reason,
            "replay_steps": replay_steps,
            "evidence_bundle": evidence_bundle,
            "other_open_findings": others,
            "reason": "; ".join(filter(None, [reason, probe_note])),
            "limitation": limitation,
        }

    non_verified = [
        f"{c['check_id']}={c.get('status')}" + (f" ({c['reason']})" if c.get("reason") else "")
        for c in relevant
        if c.get("status") != "VERIFIED"
    ]
    if not original:
        non_verified.append(f"original check {check_id!r} was not emitted by {evaluator_id!r}")
    non_verified += [
        f"finding not recorded in the historical bundle: {f.get('rule') or f.get('title')} "
        f"at {f.get('location') or 'no recorded location'}"
        for f in unrecorded
    ]
    non_verified += left_unread
    detail = ", ".join(non_verified)
    limitation = (
        "absence of a finding when the original check did not reach VERIFIED is not "
        "evidence that the defect remains fixed"
    )
    if unrecorded:
        limitation = (
            "a finding the historical bundle does not record may be the same defect in a "
            "new form, so regression status is undetermined for this revision"
        )
    elif left_unread:
        limitation = (
            "the check left something unread, so a finding's absence does not show that the "
            "defect remains fixed"
        )
    return {
        "revision": sha,
        "artifact": artifact,
        "finding_id": finding_id,
        "fingerprint": fingerprint,
        "check_id": check_id,
        "historical_bundle": historical_bundle_path,
        "status": STATUS_INCONCLUSIVE,
        "replay_outcome": replay_outcome,
        "replay_reason": replay_reason,
        "replay_steps": replay_steps,
        "evidence_bundle": evidence_bundle,
        "reason": "; ".join(
            filter(
                None,
                [
                    f"scoped re-evaluation cannot show that {check_id} still holds: {detail}",
                    probe_note,
                ],
            )
        ),
        "limitation": limitation,
    }


def _unique_safe_segment(raw: str, used: set[str]) -> str:
    base = _SAFE_SEGMENT_RE.sub("_", raw).strip("._") or "finding"
    candidate = base
    suffix = 2
    while candidate in used:
        candidate = f"{base}_{suffix}"
        suffix += 1
    used.add(candidate)
    return candidate


def _summary_reason(results: list[dict[str, Any]]) -> str:
    regressed = sum(1 for row in results if row["status"] == STATUS_REGRESSED)
    inconclusive = sum(1 for row in results if row["status"] == STATUS_INCONCLUSIVE)
    still_fixed = sum(1 for row in results if row["status"] == STATUS_STILL_FIXED)
    if regressed:
        return (
            f"{regressed} replayed check(s) regressed "
            f"(still_fixed={still_fixed}, inconclusive={inconclusive})"
        )
    if inconclusive or not results:
        return (
            f"{inconclusive} replayed check(s) were inconclusive "
            f"(still_fixed={still_fixed}); overall status is INSUFFICIENT_EVIDENCE"
        )
    return f"all {still_fixed} replayed check(s) remained STILL_FIXED across selected revisions"


def _build_report(
    *,
    run_id: str,
    ledger_root: Path,
    repo_root: Path,
    revisions: list[str],
    artifact_filter: str | None,
    results: list[dict[str, Any]],
    reason: str,
    report_path: Path,
    materialized: list[dict[str, Any]] | None = None,
    complete: bool = True,
) -> dict[str, Any]:
    counts = {
        "still_fixed": sum(1 for row in results if row["status"] == STATUS_STILL_FIXED),
        "regressed": sum(1 for row in results if row["status"] == STATUS_REGRESSED),
        "inconclusive": sum(1 for row in results if row["status"] == STATUS_INCONCLUSIVE),
    }
    if counts["regressed"] > 0:
        status = STATUS_REGRESSED
    elif counts["inconclusive"] > 0 or not results or not complete:
        status = REPORT_INSUFFICIENT
    else:
        status = STATUS_STILL_FIXED
    return {
        "schema": REPLAY_SCHEMA,
        "authority": AUTHORITY,
        "run_id": run_id,
        "version": __version__,
        "generated_at": datetime.now(UTC).isoformat(),
        "ledger_root": str(ledger_root),
        "repo_root": str(repo_root),
        "revisions": list(revisions),
        "artifact_filter": artifact_filter,
        "counts": counts,
        "status": status,
        "reason": reason,
        "report_path": str(report_path),
        "results": results,
        "materialized": list(materialized or []),
    }


def _write_report_atomic(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, tmp_name = tempfile.mkstemp(prefix=".replay-report-", dir=path.parent)
    temporary = Path(tmp_name)
    try:
        try:
            if os.name == "posix":
                os.fchmod(descriptor, 0o600)
        except BaseException:
            os.close(descriptor)
            raise
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(scrub(report), indent=2, ensure_ascii=False) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        if os.name == "posix":
            dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    finally:
        temporary.unlink(missing_ok=True)
