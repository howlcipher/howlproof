"""Advisory regression replay for previously verified fixes across selected Git revisions.

Historical evidence under ``ledger_root`` and the target Git repository under
``repo_root`` are strictly read-only. Every re-evaluation writes fresh evidence
under ``output_root`` and never mutates historical bundles, ``ledger.json``, or
the Git working tree.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tarfile
import tempfile
from collections.abc import Sequence
from datetime import UTC, date, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from pydantic import ValidationError

from howlproof import __version__
from howlproof.config import ProofConfig, default_config, find_config, read_config
from howlproof.engine import EvaluationError, evaluate
from howlproof.evaluators import build_registry
from howlproof.evidence import AUTHORITY, Bundle, BundleError, new_run_id, scrub
from howlproof.ledger import LEDGER_NAME, Ledger
from howlproof.model import EXIT_CODES, FindingState, Verdict
from howlproof.registry import Registry
from howlproof.reproduce import (
    CONFIRMED,
    NOT_SUPPORTED,
    SUPPORTED_KINDS,
    _evaluator_of,
    registry_has,
    replay,
)
from howlproof.target import MAX_FILE_BYTES, MAX_FILES, TargetError

REPLAY_SCHEMA = "howlproof.replay_fixed/v1"
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_EXTRACTED_BYTES = 512 * 1024 * 1024
MAX_TAR_MEMBERS = MAX_FILES + 5_000
_COPY_CHUNK = 64 * 1024
_GIT_OVERRIDE_VARS = frozenset(
    {
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    }
)

STATUS_STILL_FIXED = "STILL_FIXED"
STATUS_REGRESSED = "REGRESSED"
STATUS_INCONCLUSIVE = "INCONCLUSIVE"
REPORT_INSUFFICIENT = "INSUFFICIENT_EVIDENCE"

_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9_.-]+")

_HistoricalLookup = tuple[
    dict[str, Any] | None,
    dict[str, Any] | None,
    str | None,
    str,
]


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
) -> dict[str, Any]:
    """Repeat VERIFIED_FIXED checks against selected Git revisions without mutating history."""
    resolved_ledger, resolved_repo, resolved_output = _validate_roots(
        ledger_root, repo_root, output_root
    )
    explicit_config = read_config(config_path) if config_path is not None else None
    resolved_revisions = _resolve_revisions(resolved_repo, revisions)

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
            )
        )
        _write_report_atomic(run_dir / "replay-report.json", report)
        return report

    active_registry = registry if registry is not None else build_registry()

    # Locate historical bundles once per finding before materializing revisions.
    historical_lookup: dict[tuple[str, str, str], _HistoricalLookup] = {}
    for entry in selected:
        key = (str(entry["artifact"]), str(entry["id"]), str(entry["fingerprint"]))
        historical_lookup[key] = _locate_historical_bundle(resolved_ledger, entry)

    results: list[dict[str, Any]] = []
    for sha in resolved_revisions:
        with tempfile.TemporaryDirectory(prefix="howlproof-replay-rev-") as scratch:
            scratch_path = Path(scratch)
            tar_path = scratch_path / "revision.tar"
            revision_dir = scratch_path / "tree"
            _archive_revision(resolved_repo, sha, tar_path)
            _safe_extract_tar(tar_path, revision_dir)

            used_dirs: set[str] = set()
            for entry in selected:
                key = (str(entry["artifact"]), str(entry["id"]), str(entry["fingerprint"]))
                loaded_bundle, historical_finding, bundle_path, locate_error = historical_lookup[
                    key
                ]
                item_dir_name = _unique_safe_segment(str(entry["id"]), used_dirs)
                item_evidence_root = run_dir / sha[:12] / item_dir_name
                item = _replay_one(
                    sha=sha,
                    entry=entry,
                    loaded_bundle=loaded_bundle,
                    historical_finding=historical_finding,
                    historical_bundle_path=bundle_path,
                    locate_error=locate_error,
                    revision_dir=revision_dir,
                    item_evidence_root=item_evidence_root,
                    explicit_config=explicit_config,
                    allow_network=allow_network,
                    registry=active_registry,
                )
                results.append(item)

    report = scrub(
        _build_report(
            run_id=run_id,
            ledger_root=resolved_ledger,
            repo_root=resolved_repo,
            revisions=resolved_revisions,
            artifact_filter=artifact,
            results=results,
            reason=_summary_reason(results),
            report_path=run_dir / "replay-report.json",
        )
    )
    _write_report_atomic(run_dir / "replay-report.json", report)
    return report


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
    return resolved_ledger, resolved_repo, resolved_output


def _reject_symlink_path(path: Path, label: str) -> None:
    if path.is_symlink():
        raise ValueError(f"{label} must not be a symlink: {path}")
    # Walk every ancestor component, even when the leaf or an intermediate child already exists.
    probe = Path(os.path.abspath(path))
    while True:
        if probe.is_symlink():
            raise ValueError(f"{label} must not live beneath a symlink: {probe}")
        parent = probe.parent
        if parent == probe:
            break
        probe = parent


def _git_env() -> dict[str, str]:
    return {key: val for key, val in os.environ.items() if key not in _GIT_OVERRIDE_VARS}


def _paths_overlap(first: Path, second: Path) -> bool:
    return first == second or first in second.parents or second in first.parents


def _resolve_revisions(repo_root: Path, revisions: Sequence[str]) -> list[str]:
    if not revisions:
        raise ValueError("at least one --revision must be specified")
    resolved: list[str] = []
    for raw in revisions:
        if not isinstance(raw, str):
            raise ValueError(f"invalid revision: {raw!r}")  # noqa: TRY004
        rev = raw.strip()
        if not rev or rev.startswith("-") or any(ch.isspace() for ch in rev):
            raise ValueError(f"invalid revision expression: {raw!r}")
        try:
            completed = subprocess.run(
                ["git", "-C", str(repo_root), "rev-parse", "--verify", f"{rev}^{{commit}}"],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
                env=_git_env(),
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise ValueError(f"git rev-parse failed for {rev!r}: {error}") from error
        sha = completed.stdout.strip()
        if completed.returncode != 0 or not _SHA40_RE.fullmatch(sha):
            detail = (completed.stderr or completed.stdout).strip()
            raise ValueError(
                f"revision {rev!r} could not be resolved to a commit in {repo_root}"
                + (f": {detail}" if detail else "")
            )
        if sha not in resolved:
            resolved.append(sha)
    return resolved


def _archive_revision(repo_root: Path, sha: str, tar_path: Path) -> None:
    try:
        process = subprocess.Popen(
            ["git", "-C", str(repo_root), "archive", "--format=tar", sha],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_git_env(),
        )
    except OSError as error:
        raise ValueError(f"git archive failed for {sha}: {error}") from error
    assert process.stdout is not None
    assert process.stderr is not None
    total = 0
    try:
        with tar_path.open("wb") as stream:
            while chunk := process.stdout.read(_COPY_CHUNK):
                total += len(chunk)
                if total > MAX_ARCHIVE_BYTES:
                    process.kill()
                    process.wait(timeout=10)
                    raise ValueError(f"archived revision {sha} exceeds {MAX_ARCHIVE_BYTES} bytes")
                stream.write(chunk)
        stderr_bytes = process.stderr.read(_COPY_CHUNK)
        code = process.wait(timeout=120)
    except (OSError, subprocess.SubprocessError) as error:
        process.kill()
        process.wait(timeout=10)
        raise ValueError(f"git archive failed for {sha}: {error}") from error
    if code != 0:
        detail = stderr_bytes.decode("utf-8", errors="replace").strip()
        raise ValueError(f"git archive failed for {sha}: {detail or code}")


def _safe_extract_tar(tar_path: Path, dest_dir: Path) -> None:
    """Extract only regular files and directories strictly inside dest_dir."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_dir.resolve()
    member_count = 0
    file_count = 0
    extracted_bytes = 0
    try:
        with tarfile.open(tar_path, mode="r:") as archive:
            for member in archive:
                if member.type == tarfile.XGLTYPE:
                    continue
                member_count += 1
                if member_count > MAX_TAR_MEMBERS:
                    raise ValueError(f"archived revision exceeds {MAX_TAR_MEMBERS} tar members")
                if not (member.isreg() or member.isdir()):
                    raise ValueError(
                        f"refusing unsafe tar member {member.name!r} (type {member.type!r})"
                    )
                target_path = _safe_member_path(dest_resolved, member.name)
                if member.isdir():
                    target_path.mkdir(parents=True, exist_ok=True)
                    continue
                file_count += 1
                if file_count > MAX_FILES:
                    raise ValueError(f"archived revision exceeds {MAX_FILES} files")
                if member.size < 0 or member.size > MAX_FILE_BYTES:
                    raise ValueError(f"archived file {member.name!r} exceeds maximum allowed size")
                if extracted_bytes + member.size > MAX_EXTRACTED_BYTES:
                    raise ValueError(
                        f"archived revision exceeds cumulative {MAX_EXTRACTED_BYTES} bytes"
                    )
                target_path.parent.mkdir(parents=True, exist_ok=True)
                extracted = archive.extractfile(member)
                if extracted is None:
                    raise ValueError(f"unable to read archived file {member.name!r}")
                with extracted, target_path.open("wb") as out:
                    written = 0
                    while chunk := extracted.read(_COPY_CHUNK):
                        written += len(chunk)
                        extracted_bytes += len(chunk)
                        if written > MAX_FILE_BYTES:
                            raise ValueError(
                                f"archived file {member.name!r} exceeds maximum allowed size"
                            )
                        if extracted_bytes > MAX_EXTRACTED_BYTES:
                            raise ValueError(
                                f"archived revision exceeds cumulative {MAX_EXTRACTED_BYTES} bytes"
                            )
                        out.write(chunk)
                mode = 0o700 if (member.mode & 0o111) else 0o600
                target_path.chmod(mode)
    except tarfile.TarError as error:
        raise ValueError(f"invalid revision tar archive: {error}") from error


def _safe_member_path(dest_resolved: Path, raw_name: str) -> Path:
    if not raw_name or "\x00" in raw_name or "\\" in raw_name:
        raise ValueError(f"refusing invalid tar path: {raw_name!r}")
    posix = PurePosixPath(raw_name)
    if posix.is_absolute() or ".." in posix.parts:
        raise ValueError(f"refusing escaping tar path: {raw_name!r}")
    relative_parts = [part for part in posix.parts if part not in ("", ".")]
    if not relative_parts:
        return dest_resolved
    candidate = dest_resolved.joinpath(*relative_parts)
    resolved = candidate.resolve()
    if resolved != dest_resolved and dest_resolved not in resolved.parents:
        raise ValueError(f"tar path escapes extraction directory: {raw_name!r}")
    return resolved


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

    evaluator_id = _evaluator_of(historical_finding)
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
    matched_findings = [
        f for f in eval_result.get("findings", []) if f.get("fingerprint") == fingerprint
    ]
    relevant = [
        c
        for c in eval_result.get("checks", [])
        if c["check_id"] == evaluator_id or c["check_id"].startswith(evaluator_id + ".")
    ]
    original = [c for c in relevant if c["check_id"] == check_id]

    if replay_outcome == CONFIRMED or matched_findings:
        parts = []
        if replay_outcome == CONFIRMED:
            parts.append(f"recorded reproduction confirmed the defect ({replay_reason})")
        if matched_findings:
            parts.append(f"scoped evaluator {evaluator_id} re-raised fingerprint {fingerprint}")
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

    if original and all(c.get("status") == "VERIFIED" for c in relevant):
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
            "reason": (
                f"scoped evaluator {evaluator_id} completed with VERIFIED checks and did not "
                "re-raise this finding"
            ),
            "limitation": (
                "re-verifies only the original finding's scoped check at this revision; "
                "it does not establish the absence of other defects or regressions elsewhere"
            ),
        }

    non_verified = [
        f"{c['check_id']}={c.get('status')}" + (f" ({c['reason']})" if c.get("reason") else "")
        for c in relevant
        if c.get("status") != "VERIFIED"
    ]
    detail = (
        ", ".join(non_verified)
        if non_verified
        else f"original check {check_id!r} was not emitted by {evaluator_id!r}"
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
        "reason": f"scoped re-evaluation did not reach VERIFIED for {check_id}: {detail}",
        "limitation": (
            "absence of a finding when the original check did not reach VERIFIED is not "
            "evidence that the defect remains fixed"
        ),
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
) -> dict[str, Any]:
    counts = {
        "still_fixed": sum(1 for row in results if row["status"] == STATUS_STILL_FIXED),
        "regressed": sum(1 for row in results if row["status"] == STATUS_REGRESSED),
        "inconclusive": sum(1 for row in results if row["status"] == STATUS_INCONCLUSIVE),
    }
    if counts["regressed"] > 0:
        status = STATUS_REGRESSED
    elif counts["inconclusive"] > 0 or not results:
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
