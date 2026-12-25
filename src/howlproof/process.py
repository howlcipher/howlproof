"""Lifecycle cleanup for commands and services started in dedicated sessions."""

from __future__ import annotations

import os
import signal
import subprocess
import time
from collections.abc import Callable
from contextlib import suppress


def stop(process: subprocess.Popen[str], *, timeout: int = 10, kill: bool = False) -> None:
    """Reap the leader and stop descendants remaining in its POSIX process group.

    This is lifecycle management, not a sandbox: hostile code can escape a group.
    """
    if os.name == "posix":
        _signal_group(process.pid, signal.SIGKILL if kill else signal.SIGTERM)
    elif process.poll() is None:
        process.kill() if kill else process.terminate()
    try:
        if _ends_within(process, timeout):
            return
        if os.name == "posix":
            _signal_group(process.pid, signal.SIGKILL)
        else:
            process.kill()
        if not _ends_within(process, timeout):
            raise subprocess.TimeoutExpired(process.args, timeout)
    finally:
        if os.name == "posix":
            _signal_group(process.pid, signal.SIGKILL)


def _ends_within(process: subprocess.Popen[str], timeout: float) -> bool:
    """Wait for the process, and reap it if Popen can.

    A signal handler that raises just after Popen took its own lock leaves it taken. No later
    wait of that object sees the process end, so the system is asked too.
    """
    deadline = time.monotonic() + timeout
    while True:
        try:
            process.wait(timeout=0.1)
            return True
        except subprocess.TimeoutExpired:
            if _has_ended(process.pid):
                return True
        if time.monotonic() >= deadline:
            return False


def _has_ended(pid: int) -> bool:
    """Whether a child has ended, asked without reaping it."""
    if not hasattr(os, "waitid"):
        return False
    try:
        return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is not None
    except ChildProcessError:
        return True


def stop_detached(find: Callable[[], list[int]], *, timeout: float = 5) -> None:
    """Stop what left the process group. `find` names only processes known to be our own."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for pid in find():
            with suppress(ProcessLookupError, PermissionError):
                os.kill(pid, sig)
        deadline = time.monotonic() + timeout
        while find():
            if time.monotonic() > deadline:
                break
            time.sleep(0.05)
        else:
            return


def _signal_group(pid: int, sig: int) -> None:
    try:
        os.killpg(pid, sig)
    except ProcessLookupError:
        pass
