"""Bounded ingestion into Plane's existing reconciliation CLI; never promotion."""

from __future__ import annotations

import json
import math
import os
import stat
import subprocess
from pathlib import Path
from typing import Any, TextIO

from howlproof.handoff import render
from howlproof.model import EXIT_CODES, Verdict
from howlproof.process import stop


def _open_private(path: Path) -> TextIO:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        return os.fdopen(fd, "w", encoding="utf-8")
    except BaseException:
        os.close(fd)
        raise


def _write_private(path: Path, content: str) -> None:
    with _open_private(path) as handle:
        handle.write(content)


def _is_regular(path: Path) -> bool:
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except FileNotFoundError:
        return False


def ingest(
    result: dict[str, Any],
    run_dir: Path,
    *,
    executable: str = "howlplane",
    timeout: float = 120,
    authentication: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Persist an advisory handoff in a fresh directory and reconcile it in Plane."""
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a finite positive number")
    proof_exit = EXIT_CODES[Verdict(result["verdict"])]
    if run_dir.is_symlink():
        raise FileExistsError(f"Plane run directory must not be a symbolic link: {run_dir}")
    run_dir = run_dir.parent.resolve() / run_dir.name
    run_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
    if os.name == "posix":
        run_dir.chmod(0o700)
    record = {
        "schema": "howlproof.plane_ingestion/v1",
        "authority": "ADVISORY",
        "run_id": result["run_id"],
        "verdict": result["verdict"],
        "proof_exit_code": proof_exit,
        "status": "ERROR",
        "authentication": authentication or {"authenticated": False, "reason": "not requested"},
    }
    process = None
    try:
        _write_private(run_dir / "proof-result.json", json.dumps(result, indent=2))
        _, content = render(result, "plane")
        handoff = run_dir / "findings.yaml"
        _write_private(handoff, content)
        command = [
            executable,
            "reconcile",
            "--findings-file",
            str(handoff),
            "--output",
            str(run_dir / "reconciliation.md"),
        ]
        record["command"] = command
        # File-backed output prevents an unexpectedly verbose tool exhausting memory.
        with (
            _open_private(run_dir / "stdout.txt") as stdout,
            _open_private(run_dir / "stderr.txt") as stderr,
        ):
            try:
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=stdout,
                    stderr=stderr,
                    cwd=run_dir,
                    start_new_session=True,
                    text=True,
                )
            except OSError as error:
                raise ValueError(f"Plane could not start: {error}") from None
            try:
                code = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                raise ValueError(f"Plane timed out after {timeout}s") from None
        record["plane_exit_code"] = code
        if code not in (0, 1):
            raise ValueError(f"Plane reconciliation failed with exit {code}")
        if not _is_regular(run_dir / "reconciliation.md"):
            raise ValueError("Plane returned without a reconciliation report")
        record.update(status="RECONCILED", exit_code=proof_exit or code)
        return record
    except (ValueError, OSError) as error:
        record["error"] = str(error)
        raise
    finally:
        if process is not None:
            stop(process)
        try:
            record_path = run_dir / "plane-ingestion.json"
            record_path.unlink(missing_ok=True)
            _write_private(record_path, json.dumps(record, indent=2))
        finally:
            if os.name == "posix":
                for path in run_dir.iterdir():
                    if _is_regular(path):
                        path.chmod(0o600)
