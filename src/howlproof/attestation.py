"""Detached SSH signatures authenticate manifests under explicit local trust policy.

Signing is optional. It never widens evidence coverage, proves evaluator correctness,
or grants promotion authority. Signature files live outside the sealed bundle.
"""

from __future__ import annotations

import errno
import hashlib
import os
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any

from howlproof.evidence import Bundle, BundleError

NAMESPACE = "howlproof-evidence"
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_SIGNATURE_BYTES = 64_000


class SignatureError(ValueError):
    """Signing or explicit-trust verification could not be established."""


def _open_regular(
    path: Path,
    label: str,
    error_cls: type[Exception],
    *,
    follow_symlinks: bool,
) -> tuple[int, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if not follow_symlinks:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except ValueError:
        raise error_cls(f"{label} path is invalid") from None
    except OSError as error:
        if not follow_symlinks and error.errno == errno.ELOOP:
            raise error_cls(f"{label} must not be a symlink") from None
        if error.errno == errno.ENOENT:
            raise error_cls(f"{label} does not exist") from None
        if error.errno == errno.EISDIR:
            raise error_cls(f"{label} must be a regular file") from None
        if error.errno == errno.ENOTDIR:
            raise error_cls(f"{label} path is not a regular file") from None
        detail = error.strerror or type(error).__name__
        raise error_cls(f"{label} could not be opened: {detail}") from None
    try:
        st = os.fstat(fd)
    except OSError as error:
        os.close(fd)
        detail = error.strerror or type(error).__name__
        raise error_cls(f"{label} could not be inspected: {detail}") from None
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise error_cls(f"{label} must be a regular file")
    return fd, st


def _read_bounded(
    path: Path,
    label: str,
    max_bytes: int,
    error_cls: type[Exception],
    *,
    follow_symlinks: bool,
) -> bytes:
    fd, st = _open_regular(path, label, error_cls, follow_symlinks=follow_symlinks)
    try:
        if st.st_size > max_bytes:
            raise error_cls(f"{label} exceeds the supported size of {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65_536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise error_cls(f"{label} exceeds the supported size of {max_bytes} bytes")
        return b"".join(chunks)
    except OSError as error:
        detail = error.strerror or type(error).__name__
        raise error_cls(f"{label} could not be read: {detail}") from None
    finally:
        os.close(fd)


def _require_regular(
    path: Path,
    label: str,
    error_cls: type[Exception] = SignatureError,
) -> None:
    fd, _ = _open_regular(path, label, error_cls, follow_symlinks=True)
    os.close(fd)


def _manifest(bundle: Path) -> tuple[bytes, dict[str, Any]]:
    manifest_path = bundle / "manifest.json"
    before = _read_bounded(
        manifest_path,
        "manifest",
        MAX_MANIFEST_BYTES,
        BundleError,
        follow_symlinks=False,
    )
    loaded = Bundle.load(bundle)
    after = _read_bounded(
        manifest_path,
        "manifest",
        MAX_MANIFEST_BYTES,
        BundleError,
        follow_symlinks=False,
    )
    if before != after:
        raise BundleError("manifest changed while verifying evidence")
    return before, loaded


def _target_roots(loaded: dict[str, Any]) -> list[Path]:
    result_doc = loaded.get("result")
    if not isinstance(result_doc, dict):
        raise SignatureError("bundle result metadata is malformed")
    target_doc = loaded.get("target")
    if not isinstance(target_doc, dict):
        raise SignatureError("bundle target metadata is malformed")

    candidates: list[tuple[str, Any]] = []
    if "target" in result_doc:
        result_target = result_doc["target"]
        if not isinstance(result_target, dict):
            raise SignatureError("bundle result target metadata is malformed")
        if "root" in result_target:
            candidates.append(("result.json", result_target["root"]))
    if "root" in target_doc:
        candidates.append(("target.json", target_doc["root"]))

    roots: list[Path] = []
    for source, raw_root in candidates:
        if not isinstance(raw_root, str):
            raise SignatureError(f"bundle target root in {source} must be a string")
        if not raw_root:
            continue
        if "\x00" in raw_root:
            raise SignatureError(f"bundle target root in {source} is malformed")
        try:
            roots.append(Path(raw_root).resolve())
        except (OSError, ValueError):
            raise SignatureError(f"bundle target root in {source} is malformed") from None
    return roots


def _ssh(args: list[str], payload: bytes) -> bytes:
    executable = shutil.which("ssh-keygen")
    if not executable:
        raise SignatureError("ssh-keygen is unavailable; install OpenSSH to use attestations")
    try:
        result = subprocess.run(
            [executable, *args],
            input=payload,
            capture_output=True,
            timeout=30,
            start_new_session=True,
            check=False,
            env={**os.environ, "SSH_ASKPASS_REQUIRE": "never"},
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SignatureError(
            f"SSH signing tool unavailable or timed out: {type(error).__name__}"
        ) from None
    if result.returncode:
        raise SignatureError(f"SSH signature operation failed with exit {result.returncode}")
    return result.stdout


def sign(bundle: Path, key: Path, output: Path) -> dict[str, Any]:
    """Sign intact manifest bytes with an explicitly selected key; never overwrite."""
    bundle = bundle.resolve()
    output = output.absolute()
    output_resolved = output.resolve()
    if output_resolved.is_relative_to(bundle):
        raise SignatureError("detached signature must be outside the sealed bundle")
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    payload, loaded = _manifest(bundle)
    for target_root in _target_roots(loaded):
        if output_resolved.is_relative_to(target_root):
            raise SignatureError("detached signature must be outside the evaluated target")
    _require_regular(key, "signing key")
    signature = _ssh(["-Y", "sign", "-f", str(key.resolve()), "-n", NAMESPACE], payload)
    # Recheck evidence after the external operation before publishing the signature.
    after, _ = _manifest(bundle)
    if payload != after:
        raise SignatureError("manifest changed during signing")
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(signature)
    return {
        "signed": True,
        "authority": "ADVISORY",
        "run_id": loaded["result"]["run_id"],
        "namespace": NAMESPACE,
        "manifest_sha256": hashlib.sha256(payload).hexdigest(),
        "signature": str(output),
    }


def verify(bundle: Path, signature: Path, allowed_signers: Path, identity: str) -> dict[str, Any]:
    """Verify integrity and authenticate the exact manifest using caller-owned trust."""
    if (
        not identity.strip()
        or identity.startswith("-")
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in identity)
    ):
        raise SignatureError(
            "an explicit signer identity without leading '-' or control characters is required"
        )
    bundle = bundle.resolve()
    payload, loaded = _manifest(bundle)
    _read_bounded(
        signature,
        "signature",
        MAX_SIGNATURE_BYTES,
        SignatureError,
        follow_symlinks=True,
    )
    _require_regular(allowed_signers, "allowed signers file")
    _ssh(
        [
            "-Y",
            "verify",
            "-f",
            str(allowed_signers.resolve()),
            "-I",
            identity,
            "-n",
            NAMESPACE,
            "-s",
            str(signature.resolve()),
        ],
        payload,
    )
    after, _ = _manifest(bundle)
    if payload != after:
        raise SignatureError("manifest changed during signature verification")
    outcome = {
        "authenticated": True,
        "authority": "ADVISORY",
        "identity": identity,
        "namespace": NAMESPACE,
        "run_id": loaded["result"]["run_id"],
        "verdict": loaded["result"]["verdict"],
        "manifest_sha256": hashlib.sha256(payload).hexdigest(),
    }
    if "scope" in loaded:
        outcome["scope_sha256"] = loaded["manifest"]["scope_sha256"]
        outcome["scope"] = loaded["scope"]
    return outcome
