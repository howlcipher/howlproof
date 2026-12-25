"""Whose process is listening on a port, read from Linux's /proc.

The port can be taken between the check before a start and the start itself, so an answer
alone does not show that it came from the service this evaluation started.
"""

from __future__ import annotations

import ipaddress
import os
import sys
from enum import Enum
from pathlib import Path

LISTEN = "0A"


class Owner(Enum):
    OURS = "ours"
    FOREIGN = "foreign"
    UNKNOWN = "unknown"


def listener_owner(proc: Path, host: str, port: int, session: int, marker: str) -> Owner:
    """Judge the sockets that `host` can reach; ours by session id or environment marker.

    A session survives a cleared environment, and the marker survives a new session.
    """
    unclaimed = _listening(proc, host, port)
    if not unclaimed:
        return Owner.UNKNOWN
    try:
        processes = [path for path in proc.iterdir() if path.name.isdigit()]
    except OSError:
        return Owner.UNKNOWN
    # The session first, as it is cheap and usually answers without reading anything else.
    for ours in (lambda p: _session(p) == session, lambda p: _has_marker(p, marker)):
        for process in processes:
            if ours(process):
                unclaimed -= _sockets(process)
                if not unclaimed:
                    return Owner.OURS
    # What is left is held by none of ours, so any holder we can see is someone else.
    if any(unclaimed & _sockets(process) for process in processes):
        return Owner.FOREIGN
    return Owner.UNKNOWN


def marked_processes(proc: Path, marker: str) -> list[int]:
    """The processes with the marker in their environment, so started by this evaluation."""
    try:
        processes = [path for path in proc.iterdir() if path.name.isdigit()]
    except OSError:
        return []
    return [int(process.name) for process in processes if _has_marker(process, marker)]


def _listening(proc: Path, host: str, port: int) -> set[str]:
    """Inodes of the listening sockets that a connection to `host` ends up at."""
    # Linux picks the most specific address, and an IPv4 socket before `::`. Whether `::`
    # takes IPv4 at all cannot be read here, so it counts when nothing else listens.
    routes: list[tuple[str, ...]] = [("127.0.0.1", "0.0.0.0", "::")]  # nosec B104
    if host == "localhost":
        routes.append(("::1", "::"))
    inodes: dict[str, set[str]] = {}
    for table in ("tcp", "tcp6"):
        try:
            rows = (proc / "net" / table).read_text().splitlines()[1:]
        except OSError:
            continue
        for row in rows:
            fields = row.split()
            if len(fields) < 10 or fields[3] != LISTEN:
                continue
            address, _, local_port = fields[1].partition(":")
            if int(local_port, 16) != port:
                continue
            # The kernel prints each 32-bit word of the address as a number in host order.
            words = (int(address[i : i + 8], 16) for i in range(0, len(address), 8))
            ip = ipaddress.ip_address(b"".join(w.to_bytes(4, sys.byteorder) for w in words))
            local = str(getattr(ip, "ipv4_mapped", None) or ip)
            inodes.setdefault(local, set()).add(fields[9])
    reached = (next((inodes[a] for a in route if a in inodes), set()) for route in routes)
    return set().union(*reached)


def _session(process: Path) -> int | None:
    try:
        stat = (process / "stat").read_bytes()
        # The command name may hold spaces and brackets; the fields start after the last one.
        return int(stat.rpartition(b")")[2].split()[3])
    except (OSError, IndexError, ValueError):
        return None


def _has_marker(process: Path, marker: str) -> bool:
    try:
        return marker.encode() in (process / "environ").read_bytes().split(b"\0")
    except OSError:
        return False


def _sockets(process: Path) -> set[str]:
    """Inodes of the sockets a process holds, as far as we are allowed to look."""
    inodes: set[str] = set()
    try:
        descriptors = list((process / "fd").iterdir())
    except OSError:
        return inodes
    for descriptor in descriptors:
        try:
            link = os.readlink(descriptor)
        except OSError:
            continue
        if link.startswith("socket:["):
            inodes.add(link[len("socket:[") : -1])
    return inodes
