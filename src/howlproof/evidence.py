"""Evidence bundles: private by default, integrity indexed, and honest about redaction.

A bundle is the artifact a verdict rests on. If it cannot be re-read and checked,
the verdict is an assertion rather than a finding.
"""

from __future__ import annotations

import json
import math
import os
import re
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from howlproof import __version__
from howlproof.model import digest, digest_bytes

RUN_SCHEMA = "howlproof.run/v1"
RESULT_SCHEMA = "howlproof.result/v1"
HANDOFF_SCHEMA = "howlproof.handoff/v1"

#: HowlProof issues verdicts. It never executes, promotes or approves anything.
AUTHORITY = "ADVISORY"

#: Files every complete bundle must carry, checked on load.
REQUIRED_FILES = frozenset(
    {
        "target.json",
        "environment.json",
        "checks.jsonl",
        "result.json",
        "result.md",
        "handoff.json",
        "config.json",
    }
)

#: What a credential-shaped value is replaced with in everything a bundle stores.
REDACTION_MARKER = "[REDACTED]"

SECRET_PATTERNS = (
    r"sk-[A-Za-z0-9_-]{12,}",
    r"gh[pousr]_[A-Za-z0-9_]{12,}",
    r"github_pat_[A-Za-z0-9_]+",
    r"AKIA[0-9A-Z]{16}",
    r"(?i)(?:authorization[\"']?\s*[:=]\s*[\"']?)(?:bearer\s+)?[^\s,\"'}]+",
    r"(?i)(?:password|api_key|secret_key|token)[\"']?\s*[:=]\s*[\"']?[^\s,\"'}]+",
    r"-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----",
)

SECRET_KEYS = frozenset({"authorization", "api_key", "password", "token", "access_token", "secret"})


MAX_SCOPE_BYTES = 262_144
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


MAX_SCOPE_DEPTH = 16


def _check_scope_depth(root: Any, max_depth: int = MAX_SCOPE_DEPTH) -> None:
    stack: list[tuple[Any, int]] = [(root, 0)]
    while stack:
        value, depth = stack.pop()
        if depth > max_depth:
            raise BundleError(f"scope file exceeds maximum nesting depth ({max_depth})")
        if isinstance(value, dict):
            for child in value.values():
                stack.append((child, depth + 1))
        elif isinstance(value, list):
            for child in value:
                stack.append((child, depth + 1))


def _parse_strict_scope_json(raw: str) -> dict[str, Any]:
    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise BundleError(f"duplicate JSON key in scope file: {key}")
            result[key] = value
        return result

    def no_special_float(token: str) -> Any:
        raise BundleError(f"unsupported JSON number token in scope file: {token}")

    def finite_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise BundleError(f"non-finite JSON float in scope file: {token}")
        return value

    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=no_duplicates,
            parse_constant=no_special_float,
            parse_float=finite_float,
        )
    except (ValueError, RecursionError) as error:
        if isinstance(error, BundleError):
            raise
        raise BundleError(f"scope file is not valid JSON: {error}") from error
    if not isinstance(parsed, dict) or not parsed:
        raise BundleError("scope file must be a non-empty JSON object")
    _check_scope_depth(parsed)
    return parsed


def _read_regular_bounded(
    path: Path, max_bytes: int = MAX_SCOPE_BYTES
) -> tuple[bytes, os.stat_result]:
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise BundleError("scope file must be a regular non-symlink file")
    except OSError as error:
        raise BundleError(f"scope file is unreadable: {error}") from error
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise BundleError(f"scope file could not be opened: {error}") from error
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BundleError("scope file must be a regular file")
        if st.st_size > max_bytes:
            raise BundleError(f"scope file exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, max_bytes + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise BundleError(f"scope file exceeds {max_bytes} bytes")
    finally:
        os.close(fd)
    return b"".join(chunks), st


def _has_secret_key(root: Any) -> bool:
    stack: list[Any] = [root]
    while stack:
        value = stack.pop()
        if isinstance(value, dict):
            for key, child in value.items():
                if str(key).lower() in SECRET_KEYS:
                    return True
                stack.append(child)
        elif isinstance(value, list):
            stack.extend(value)
    return False


def read_scope_file(path: Path, target_root: Path) -> dict[str, Any]:
    """Read and validate an external pre-seal scope JSON file without following symlinks."""
    resolved_target = target_root.resolve()
    raw_bytes, st = _read_regular_bounded(path, MAX_SCOPE_BYTES)
    try:
        resolved_scope = path.resolve(strict=True)
        resolved_st = resolved_scope.stat()
    except OSError as error:
        raise BundleError(f"scope file is unreadable: {error}") from error
    if (resolved_st.st_dev, resolved_st.st_ino) != (st.st_dev, st.st_ino):
        raise BundleError("scope file changed during path resolution")
    if resolved_scope == resolved_target or resolved_target in resolved_scope.parents:
        raise BundleError("refusing scope file inside the artifact under evaluation")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        raise BundleError("scope file must be valid UTF-8") from error
    data = _parse_strict_scope_json(text)
    if _has_secret_key(data):
        raise BundleError("scope file must not contain secret keys or sensitive tokens")
    try:
        scrubbed = scrub(data)
    except RecursionError as error:
        raise BundleError("scope file exceeds maximum inspection depth") from error
    if scrubbed != data:
        raise BundleError("scope file must not contain secret keys or sensitive tokens")
    serialized = (json.dumps(scrubbed, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    if len(serialized) > MAX_SCOPE_BYTES:
        raise BundleError(f"serialized scope file exceeds {MAX_SCOPE_BYTES} bytes")
    return data


def redact(text: str) -> str:
    for pattern in SECRET_PATTERNS:
        text = re.sub(pattern, REDACTION_MARKER, text)
    return text


def scrub(value: Any) -> Any:
    """Best-effort redaction. It reduces exposure; it does not guarantee absence."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {
            scrub(key): REDACTION_MARKER if str(key).lower() in SECRET_KEYS else scrub(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [scrub(item) for item in value]
    return value


def new_run_id() -> str:
    return f"hp-{datetime.now(UTC):%Y%m%d-%H%M%S}-{uuid4().hex[:12]}"


def implementation_hash() -> str:
    """Bind evidence to the evaluator that produced it."""
    source = Path(__file__).parent
    parts = sorted(source.rglob("*.py"))
    return digest("".join(str(p.relative_to(source)) + p.read_text() for p in parts))


class BundleError(ValueError):
    """The bundle is missing, incomplete, or does not match its own integrity index."""


class Bundle:
    """Writer and reader for one evaluation's evidence directory."""

    def __init__(self, path: Path, run_id: str) -> None:
        # _safe() and seal() compare resolved paths with this one, so a symlinked parent
        # such as /home must not make every name look like an escape.
        self.path = path.resolve()
        self.run_id = run_id

    # -- creation ---------------------------------------------------------

    @classmethod
    def create(cls, evidence_root: Path, target_root: Path, allow_inside: bool = False) -> Bundle:
        evidence_root = evidence_root.resolve()
        target_root = target_root.resolve()
        if not allow_inside and (
            evidence_root == target_root or target_root in evidence_root.parents
        ):
            raise BundleError(
                "refusing to write evidence inside the artifact under evaluation; "
                "choose --evidence-root outside the target or pass --allow-evidence-in-target"
            )
        run_id = new_run_id()
        path = evidence_root / run_id
        path.mkdir(parents=True)
        for sub in ("findings", "reproductions", "evidence"):
            (path / sub).mkdir()
        return cls(path, run_id)

    # -- writing ----------------------------------------------------------

    def write_json(self, name: str, value: Any) -> None:
        target = self._safe(name)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(scrub(value), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        target.chmod(0o600)

    def write_text(self, name: str, value: str) -> None:
        target = self._safe(name)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(redact(value))
        target.chmod(0o600)

    def write_bytes(self, name: str, value: bytes) -> None:
        target = self._safe(name)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(value)
        target.chmod(0o600)

    def write_jsonl(self, name: str, rows: list[Any]) -> None:
        target = self._safe(name)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            "".join(json.dumps(scrub(row), ensure_ascii=False) + "\n" for row in rows)
        )
        target.chmod(0o600)

    def evidence_ref(self, check_id: str, name: str) -> str:
        return f"evidence/{check_id}/{name}"

    def _safe(self, name: str) -> Path:
        candidate = (self.path / name).resolve()
        if self.path not in candidate.parents:
            raise BundleError(f"evidence path escapes the bundle: {name}")
        return candidate

    # -- sealing ----------------------------------------------------------

    def seal(self, manifest: dict[str, Any], *, scoped: bool = False) -> dict[str, Any]:
        """Write the manifest last, carrying a digest of everything else in the bundle."""
        manifest = {
            "schema": RUN_SCHEMA,
            "run_id": self.run_id,
            "authority": AUTHORITY,
            "version": __version__,
            "implementation_hash": implementation_hash(),
            **manifest,
        }
        # Hash bytes, not decoded text: a screenshot is evidence too, and decoding it
        # with replacement characters would make two different images hash alike.
        file_hashes = {
            str(p.relative_to(self.path)): digest_bytes(p.read_bytes())
            for p in sorted(self.path.rglob("*"))
            if p.is_file() and p != self.path / "manifest.json"
        }
        manifest["file_hashes"] = file_hashes
        if scoped:
            if "scope.json" not in file_hashes:
                raise BundleError("scoped bundle is missing scope.json")
            if (self.path / "scope.json").stat().st_size > MAX_SCOPE_BYTES:
                raise BundleError(f"scope file exceeds {MAX_SCOPE_BYTES} bytes")
            manifest["scope_sha256"] = file_hashes["scope.json"]
        elif "scope.json" in file_hashes:
            raise BundleError("unscoped bundle cannot contain scope.json")
        self.write_json("manifest.json", manifest)
        return manifest

    # -- reading ----------------------------------------------------------

    @classmethod
    def load(cls, path: Path) -> dict[str, Any]:
        """Re-read a bundle and prove it still matches its own integrity index."""
        path = path.resolve()
        manifest_path = path / "manifest.json"
        if manifest_path.is_symlink() or not manifest_path.is_file():
            raise BundleError(f"no readable manifest at {path}")
        try:
            manifest = json.loads(manifest_path.read_text())
        except (OSError, ValueError) as error:
            raise BundleError("manifest is not readable JSON") from error
        if not isinstance(manifest, dict):
            raise BundleError("manifest must be a JSON object")
        if manifest.get("schema") != RUN_SCHEMA:
            raise BundleError(f"unsupported bundle schema: {manifest.get('schema')!r}")
        if manifest.get("authority") != AUTHORITY:
            raise BundleError("invalid bundle authority: HowlProof evidence is ADVISORY only")
        hashes = manifest.get("file_hashes")
        if not isinstance(hashes, dict) or not all(
            isinstance(name, str) and isinstance(value, str) for name, value in hashes.items()
        ):
            raise BundleError("bundle integrity index must map paths to hashes")
        missing = REQUIRED_FILES - set(hashes)
        if missing:
            raise BundleError(f"bundle integrity index is incomplete: {sorted(missing)}")
        # Reject links before resolution, including links to other files inside the bundle.
        actual = set()
        for entry in path.rglob("*"):
            if entry.is_symlink():
                raise BundleError(f"invalid bundle symlink: {entry.relative_to(path)}")
            if entry.is_file() and entry != manifest_path:
                actual.add(entry.relative_to(path).as_posix())
        unindexed = actual - set(hashes)
        if unindexed:
            raise BundleError(f"bundle contains unindexed files: {sorted(unindexed)}")
        for name, expected in hashes.items():
            candidate = (path / name).resolve()
            if path not in candidate.parents or candidate.is_symlink():
                raise BundleError(f"invalid bundle path: {name}")
            if not candidate.is_file():
                raise BundleError(f"bundle integrity mismatch: {name} is missing")
            if digest_bytes(candidate.read_bytes()) != expected:
                raise BundleError(f"bundle integrity mismatch: {name}")
        result = {
            "manifest": manifest,
            "path": str(path),
            "result": json.loads((path / "result.json").read_text()),
            "target": json.loads((path / "target.json").read_text()),
            "environment": json.loads((path / "environment.json").read_text()),
            "config": json.loads((path / "config.json").read_text()),
            "handoff": json.loads((path / "handoff.json").read_text()),
            "checks": [
                json.loads(line)
                for line in (path / "checks.jsonl").read_text().splitlines()
                if line.strip()
            ],
            "findings": [
                json.loads(p.read_text()) for p in sorted((path / "findings").glob("*.json"))
            ],
        }
        has_scope_file = "scope.json" in hashes
        has_scope_digest = "scope_sha256" in manifest
        if has_scope_file != has_scope_digest:
            raise BundleError("bundle scope digest and scope.json must both be present")
        if has_scope_digest:
            scope_sha256 = manifest.get("scope_sha256")
            if not isinstance(scope_sha256, str) or not _SHA256_RE.fullmatch(scope_sha256):
                raise BundleError("invalid scope_sha256 in bundle manifest")
            if hashes.get("scope.json") != scope_sha256:
                raise BundleError("bundle scope_sha256 does not match scope.json")
            scope_bytes, _ = _read_regular_bounded(path / "scope.json", MAX_SCOPE_BYTES)
            if digest_bytes(scope_bytes) != scope_sha256:
                raise BundleError("scope.json changed during bundle verification")
            try:
                scope_text = scope_bytes.decode("utf-8")
            except UnicodeDecodeError as error:
                raise BundleError("bundle scope.json must be valid UTF-8") from error
            result["scope"] = _parse_strict_scope_json(scope_text)
        return result


def _has_regular_manifest(directory: Path) -> bool:
    manifest = directory / "manifest.json"
    return not manifest.is_symlink() and manifest.is_file()


def _is_confined_bundle(candidate: Path, root: Path) -> bool:
    """Whether a candidate is a real directory directly under an already resolved root."""
    return (
        not candidate.is_symlink()
        and candidate.resolve().parent == root
        and _has_regular_manifest(candidate)
    )


def find_bundle(root: Path, run_id: str | None = None) -> Path:
    """Resolve a bundle directory, defaulting to the newest under an evidence root.

    A named run is that direct child of the root or an error, never another bundle.
    Symlinked bundles and manifests are refused by name and ignored in discovery.
    """
    root = root.resolve()
    if run_id is not None:
        if not run_id.strip() or run_id in {".", ".."} or any(c in run_id for c in "/\\\0"):
            raise BundleError(f"invalid run id {run_id!r}: expected a plain directory name")
        candidate = root / run_id
        try:
            confined = _is_confined_bundle(candidate, root)
        except (OSError, ValueError) as error:  # too long, unreadable or not encodable
            raise BundleError(f"no readable bundle {run_id!r} under {root}") from error
        if not confined:
            raise BundleError(f"no bundle {run_id!r} under {root}")
        return candidate
    if _has_regular_manifest(root):
        return root
    bundles = sorted(p for p in root.glob("hp-*") if _is_confined_bundle(p, root))
    if not bundles:
        raise BundleError(f"no bundles under {root}")
    return bundles[-1]


def environment_probe(tools: dict[str, list[str]]) -> dict[str, Any]:
    """Record what was actually available. An unavailable tool is never reported as a pass."""
    import shutil
    import subprocess

    probed: dict[str, Any] = {
        "recorded_at": datetime.now(UTC).isoformat(),
        "platform": os.uname().sysname if hasattr(os, "uname") else "unknown",
        "tools": {},
    }
    for name, argv in tools.items():
        path = shutil.which(argv[0])
        if path is None:
            probed["tools"][name] = {"available": False, "reason": f"{argv[0]} is not on PATH"}
            continue
        try:
            completed = subprocess.run(
                argv, capture_output=True, text=True, check=False, timeout=30
            )
            version = (completed.stdout or completed.stderr).strip().splitlines()
            probed["tools"][name] = {
                "available": completed.returncode == 0,
                "path": path,
                "version": version[0][:200] if version else "",
                "reason": ""
                if completed.returncode == 0
                else f"{argv[0]} exited {completed.returncode}"
                + (f": {version[-1][:300]}" if version else ""),
            }
        except (OSError, subprocess.SubprocessError) as error:
            probed["tools"][name] = {
                "available": False,
                "path": path,
                "reason": f"probe failed: {type(error).__name__}",
            }
    return probed
