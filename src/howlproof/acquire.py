"""Evidence acquisition: the only place HowlProof records where a source's bytes came from.

Nothing here runs during `evaluate`. Retrieval is an explicit operator action
(`howlproof acquire`) that writes an *acquisition record* and the raw bytes into an
**acquisition store**: a directory the operator owns, outside any claim bundle. An
evaluation later verifies a bundle's evidence against that store.

What this does and does not establish:

* A RETRIEVED record says HowlProof's own fetcher received these bytes from that
  location at that time, through validated redirects. It does not say the bytes are true.
* An OPERATOR_FILE record says an operator handed HowlProof a file and attested to where
  it came from. The origin is as attested, not observed.
* Records carry a digest over their own content, so an edited record or swapped bytes is
  detected. That is tamper *evidence*, not authentication: anyone who can write to the
  store can forge a record. There is no signing key and no execution boundary here, and
  this module does not pretend otherwise.

Fetching is bounded and SSRF-resistant: http(s) only, default ports only, no credentials in
the URL, every resolved address and every redirect hop must be a global unicast address,
the connection is pinned to the address that was validated, size, time and redirects are
capped, and only inert text content types are kept. Downloaded content is stored verbatim
and never executed or interpreted.
"""

from __future__ import annotations

import errno
import getpass
import hashlib
import http.client
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import stat
import time
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from howlproof import __version__

ID_PATTERN = re.compile(r"^acq-[0-9a-f]{16}$")
_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
#: A stored artifact larger than this is refused on read, whatever wrote it.
MAX_RAW_BYTES = 4 * 1024 * 1024
#: An acquisition record larger than this is refused on write and read.
MAX_RECORD_BYTES = 256 * 1024
_READ_CHUNK_BYTES = 64 * 1024
_O_NONBLOCK: int = getattr(os, "O_NONBLOCK", 0)
_O_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY: int = getattr(os, "O_DIRECTORY", 0)
_TAMPERED_ERRNOS = frozenset({errno.ELOOP, errno.ENOTDIR, errno.ENXIO, errno.EISDIR})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
SAFE_CONTENT_TYPES = frozenset(
    {
        "text/html",
        "text/plain",
        "text/markdown",
        "text/x-markdown",
        "text/csv",
        "text/xml",
        "application/xml",
        "application/xhtml+xml",
        "application/json",
    }
)
_HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*$")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_SIX_TO_FOUR = ipaddress.ip_network("2002::/16")
_TEREDO = ipaddress.ip_network("2001::/32")


class AcquireError(ValueError):
    """A retrieval or store operation was refused or failed. The message says why."""


@dataclass(frozen=True)
class FetchLimits:
    max_bytes: int = 2 * 1024 * 1024
    timeout: float = 10.0
    redirects: int = 3


@dataclass(frozen=True)
class Response:
    status: int
    headers: dict[str, str]
    body: bytes


Transport = Callable[[str, str, int, str, str, dict[str, str], FetchLimits], Response]
Resolver = Callable[[str, int], list[Any]]


def utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


class _NotRegularFileError(Exception):
    """Internal signal that an opened descriptor does not refer to a regular file."""


class _TooLargeError(Exception):
    """Internal signal that a file exceeds its configured byte limit."""


def _is_tampered_errno(error: OSError) -> bool:
    return error.errno in _TAMPERED_ERRNOS


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"unsupported JSON constant: {token}")


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON float: {token}")
    return value


def _open_dir(name: str, dir_fd: int) -> int:
    """Open an immediate child directory without following symlinks."""
    flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_NONBLOCK
    fd = os.open(name, flags, dir_fd=dir_fd)
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise NotADirectoryError(errno.ENOTDIR, "Not a directory", name)
    except OSError:
        os.close(fd)
        raise
    return fd


def _read_bounded(fd: int, max_bytes: int) -> bytes:
    """Verify `fd` is a regular file and read at most `max_bytes` bytes in bounded chunks."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise _NotRegularFileError()
    if st.st_size > max_bytes:
        raise _TooLargeError()
    chunks: list[bytes] = []
    total = 0
    limit = max_bytes + 1
    while total < limit:
        chunk = os.read(fd, min(_READ_CHUNK_BYTES, limit - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total > max_bytes:
        raise _TooLargeError()
    return b"".join(chunks)


def _read_store_file(dir_fd: int, name: str, max_bytes: int) -> tuple[str, bytes]:
    """Read a regular non-symlink file inside a store directory."""
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError as bad:
        if _is_tampered_errno(bad):
            return "RECORD_TAMPERED", b""
        return "MISSING", b""
    try:
        return "OK", _read_bounded(fd, max_bytes)
    except _NotRegularFileError:
        return "RECORD_TAMPERED", b""
    except _TooLargeError:
        return "TOO_LARGE", b""
    except OSError as bad:
        if _is_tampered_errno(bad):
            return "RECORD_TAMPERED", b""
        return "MISSING", b""
    finally:
        os.close(fd)


def _check_writable_target(dir_fd: int, name: str, display_path: Path) -> None:
    """Verify a store target is either absent or a non-symlink regular file."""
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    except OSError as bad:
        raise AcquireError(f"refused store target {display_path}: {bad}") from bad
    if not stat.S_ISREG(st.st_mode):
        raise AcquireError(f"refused store target {display_path}: not a regular file")


def _write_regular_file(
    dir_fd: int,
    name: str,
    data: bytes,
    display_path: Path,
    *,
    append: bool = False,
) -> None:
    """Open a regular non-symlink store file and write or append `data`."""
    flags = os.O_WRONLY | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK
    if append:
        flags |= os.O_APPEND
    try:
        fd = os.open(name, flags, 0o666, dir_fd=dir_fd)
    except OSError as bad:
        raise AcquireError(f"refused store target {display_path}: {bad}") from bad
    transferred = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AcquireError(f"refused store target {display_path}: not a regular file")
        if not append:
            os.ftruncate(fd, 0)
        handle = os.fdopen(fd, "ab" if append else "wb")
        transferred = True
        with handle:
            handle.write(data)
    except AcquireError:
        raise
    except OSError as bad:
        raise AcquireError(f"cannot write store target {display_path}: {bad}") from bad
    finally:
        if not transferred:
            os.close(fd)


# -- policy -----------------------------------------------------------------------------


def check_address(address: str) -> None:
    """Refuse anything that is not a global unicast address, including embedded IPv4."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError as bad:
        raise AcquireError(f"{address!r} is not an IP address") from bad
    candidates = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            candidates.append(ip.ipv4_mapped)
        if ip in _NAT64 or ip in _SIX_TO_FOUR or ip in _TEREDO:
            raise AcquireError(f"{address} is a non-public (translated or tunnelled) address")
    for candidate in candidates:
        if not candidate.is_global or candidate.is_multicast:
            raise AcquireError(f"{address} is a non-public address")


@dataclass(frozen=True)
class ParsedUrl:
    scheme: str
    host: str
    port: int
    target: str
    url: str


def validate_url(url: str) -> ParsedUrl:
    """Syntax-level policy. Name resolution is checked separately, per request."""
    if not isinstance(url, str) or not url or len(url) > 2000 or re.search(r"[\s\x00-\x1f]", url):
        raise AcquireError("url is empty, too long or contains whitespace or control characters")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise AcquireError(f"scheme {parts.scheme!r} is not supported; use http or https")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise AcquireError("credentials in a url are not allowed")
    host = (parts.hostname or "").lower()
    if not host:
        raise AcquireError("url has no host")
    try:
        port = parts.port
    except ValueError as bad:
        raise AcquireError("url has an invalid port") from bad
    default = 443 if parts.scheme == "https" else 80
    if port not in (None, default):
        raise AcquireError(f"port {port} is not allowed; only the default port is permitted")
    if _is_ip(host):
        check_address(host)  # a literal IP is judged directly
    elif re.fullmatch(r"[0-9a-fx.]+", host):
        # decimal, hex and octal spellings of an address (2130706433, 0x7f000001, 0177.0.0.1)
        raise AcquireError(f"numeric host form {host!r} is not accepted")
    elif not _HOSTNAME.match(host) or host.endswith(".localhost"):
        raise AcquireError(f"host {host!r} is not a public DNS name")
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return ParsedUrl(parts.scheme, host, default, target, parts.geturl())


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _resolve(host: str, port: int, resolve: Resolver) -> str:
    """Resolve and validate every answer; return the one address the connection is pinned to."""
    if _is_ip(host):
        check_address(host)
        return host
    try:
        infos = resolve(host, port)
    except OSError as bad:
        raise AcquireError(f"cannot resolve {host}: {bad}") from bad
    addresses = [str(info[4][0]) for info in infos]
    if not addresses:
        raise AcquireError(f"{host} resolved to no addresses")
    for address in addresses:
        check_address(address)  # one private answer refuses the whole name
    return addresses[0]


def _default_resolve(host: str, port: int) -> list[Any]:
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


def _default_transport(
    scheme: str,
    ip: str,
    port: int,
    host: str,
    target: str,
    headers: dict[str, str],
    limits: FetchLimits,
) -> Response:
    deadline = time.monotonic() + limits.timeout
    sock = socket.create_connection((ip, port), timeout=limits.timeout)
    try:
        if scheme == "https":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        connection = http.client.HTTPConnection(host, port, timeout=limits.timeout)
        connection.sock = sock  # already connected to the validated address
        connection.request("GET", target, headers=headers)
        reply = connection.getresponse()
        chunks: list[bytes] = []
        size = 0
        while size <= limits.max_bytes:
            if time.monotonic() > deadline:
                raise TimeoutError("overall time limit exceeded")
            chunk = reply.read(65536)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        return Response(
            reply.status, {k.lower(): v for k, v in reply.getheaders()}, b"".join(chunks)
        )
    finally:
        sock.close()


# -- retrieval --------------------------------------------------------------------------


def acquire_url(
    url: str,
    *,
    limits: FetchLimits | None = None,
    transport: Transport | None = None,
    resolve: Resolver | None = None,
    now: str | None = None,
) -> tuple[dict[str, Any], bytes]:
    """Fetch one URL under the policy above. Returns (record without id, raw bytes)."""
    limits = limits or FetchLimits()
    transport = transport or _default_transport
    resolve = resolve or _default_resolve
    current = validate_url(url)
    requested = current.url
    redirects: list[str] = []
    headers = {
        "User-Agent": f"howlproof-acquire/{__version__}",
        "Accept": "text/html,text/plain,text/markdown,application/json,application/xml",
        "Accept-Encoding": "identity",
    }
    for hop in range(limits.redirects + 1):
        ip = _resolve(current.host, current.port, resolve)
        try:
            reply = transport(
                current.scheme, ip, current.port, current.host, current.target, headers, limits
            )
        except (OSError, TimeoutError, http.client.HTTPException, ssl.SSLError) as bad:
            raise AcquireError(f"request to {current.url} failed: {bad}") from bad
        if reply.status in REDIRECT_STATUSES:
            location = reply.headers.get("location", "")
            if not location:
                raise AcquireError(f"redirect from {current.url} carried no location")
            if hop == limits.redirects:
                raise AcquireError(f"too many redirects (more than {limits.redirects})")
            current = validate_url(urljoin(current.url, location))
            redirects.append(current.url)
            continue
        if reply.status != 200:
            raise AcquireError(f"{current.url} returned status {reply.status}")
        content_type = reply.headers.get("content-type", "")
        if content_type.split(";")[0].strip().lower() not in SAFE_CONTENT_TYPES:
            raise AcquireError(
                f"content type {content_type or '(none)'!r} is not an accepted text type"
            )
        if len(reply.body) > limits.max_bytes:
            raise AcquireError(f"response is larger than {limits.max_bytes} bytes")
        record = {
            "kind": "RETRIEVED",
            "method": f"{current.scheme}_get",
            "requested_url": requested,
            "observed_url": current.url,
            "redirects": redirects,
            "retrieved_at": now or utc_now(),
            "http_status": reply.status,
            "content_type": content_type,
            "content_sha256": hashlib.sha256(reply.body).hexdigest(),
            "size": len(reply.body),
            "tool": f"howlproof/{__version__}",
            "limitations": [
                (
                    "bytes were received from the observed location at the recorded time; "
                    "this does not show the content is accurate or current"
                )
            ],
        }
        return record, reply.body
    raise AcquireError("redirect handling ended unexpectedly")  # pragma: no cover


def acquire_file(
    path: Path,
    *,
    source_url: str | None = None,
    operator: str | None = None,
    limits: FetchLimits | None = None,
    now: str | None = None,
) -> tuple[dict[str, Any], bytes]:
    """Register a file the operator already holds. Its origin is attested, not observed."""
    limits = limits or FetchLimits()
    try:
        fd = os.open(path, os.O_RDONLY | _O_NONBLOCK)
    except IsADirectoryError as bad:
        raise AcquireError(f"{path} is not a regular file") from bad
    except (OSError, ValueError) as bad:
        raise AcquireError(f"cannot read {path}: {bad}") from bad
    try:
        raw = _read_bounded(fd, limits.max_bytes)
    except _NotRegularFileError as bad:
        raise AcquireError(f"{path} is not a regular file") from bad
    except _TooLargeError as bad:
        raise AcquireError(f"{path} is larger than {limits.max_bytes} bytes") from bad
    except OSError as bad:
        raise AcquireError(f"cannot read {path}: {bad}") from bad
    finally:
        os.close(fd)
    try:
        who = operator or getpass.getuser()
    except (KeyError, OSError):
        who = "unknown"
    record = {
        "kind": "OPERATOR_FILE",
        "method": "operator_supplied_file",
        "requested_url": None,
        "observed_url": None,
        "claimed_source_url": source_url,
        "attested_by": who,
        "redirects": [],
        "retrieved_at": now or utc_now(),
        "http_status": None,
        "content_type": None,
        "content_sha256": hashlib.sha256(raw).hexdigest(),
        "size": len(raw),
        "tool": f"howlproof/{__version__}",
        "limitations": [
            (
                "file was supplied by the operator and not fetched by howlproof; "
                "where it came from is as attested, not observed"
            )
        ],
    }
    return record, raw


# -- the store --------------------------------------------------------------------------


@dataclass
class Verified:
    status: str
    record: dict[str, Any] | None = None
    raw: bytes = b""


class AcquisitionStore:
    """`raw/<sha256>` holds bytes; `records/<id>.json` holds one acquisition event each."""

    def __init__(self, root: Path):
        self.root = Path(root)

    @staticmethod
    def record_digest(record: dict[str, Any]) -> str:
        body = {k: v for k, v in record.items() if k != "record_sha256"}
        return hashlib.sha256(canonical_json(body)).hexdigest()

    def _open_root_for_write(self) -> int:
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            return os.open(self.root, os.O_RDONLY | _O_DIRECTORY | _O_NONBLOCK)
        except (OSError, ValueError) as bad:
            raise AcquireError(f"cannot open acquisition store {self.root}: {bad}") from bad

    def _ensure_subdir(self, root_fd: int, name: str) -> int:
        subpath = self.root / name
        try:
            os.mkdir(name, dir_fd=root_fd)
        except FileExistsError:
            pass
        except OSError as bad:
            raise AcquireError(f"cannot create store directory {subpath}: {bad}") from bad
        try:
            return _open_dir(name, root_fd)
        except OSError as bad:
            raise AcquireError(f"refused store directory {subpath}: {bad}") from bad

    def add(self, record: dict[str, Any], raw: bytes) -> dict[str, Any]:
        if hashlib.sha256(raw).hexdigest() != record.get("content_sha256"):
            raise AcquireError("record digest does not match the bytes being stored")
        try:
            sealed = dict(record)
            sealed["id"] = "acq-" + hashlib.sha256(canonical_json(record)).hexdigest()[:16]
            sealed["record_sha256"] = self.record_digest(sealed)
            record_bytes = (
                json.dumps(sealed, indent=2, sort_keys=True, allow_nan=False) + "\n"
            ).encode("utf-8")
        except (ValueError, TypeError, RecursionError) as bad:
            raise AcquireError(f"cannot serialize acquisition record: {bad}") from bad
        if len(record_bytes) > MAX_RECORD_BYTES:
            raise AcquireError(f"acquisition record is larger than {MAX_RECORD_BYTES} bytes")

        digest = str(sealed["content_sha256"])
        record_name = f"{sealed['id']}.json"
        with ExitStack() as stack:
            root_fd = self._open_root_for_write()
            stack.callback(os.close, root_fd)
            raw_fd = self._ensure_subdir(root_fd, "raw")
            stack.callback(os.close, raw_fd)
            records_fd = self._ensure_subdir(root_fd, "records")
            stack.callback(os.close, records_fd)

            raw_path = self.root / "raw" / digest
            record_path = self.root / "records" / record_name
            _check_writable_target(raw_fd, digest, raw_path)
            _check_writable_target(records_fd, record_name, record_path)

            _write_regular_file(raw_fd, digest, raw, raw_path)
            _write_regular_file(records_fd, record_name, record_bytes, record_path)
        return sealed

    def log_failure(self, source: str, error: str, now: str | None = None) -> None:
        """Failed attempts are recorded too; a missing source must be explainable."""
        entry = {"at": now or utc_now(), "source": source, "error": error}
        line = (json.dumps(entry, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
        with ExitStack() as stack:
            root_fd = self._open_root_for_write()
            stack.callback(os.close, root_fd)
            attempts_path = self.root / "attempts.jsonl"
            _check_writable_target(root_fd, "attempts.jsonl", attempts_path)
            _write_regular_file(root_fd, "attempts.jsonl", line, attempts_path, append=True)

    def verify(self, acquisition_id: Any, pointer_sha256: Any) -> Verified:
        """Check a bundle's pointer against the store. Never raises on bad input."""
        if not isinstance(acquisition_id, str) or not ID_PATTERN.fullmatch(acquisition_id):
            return Verified("MISSING")
        with ExitStack() as stack:
            try:
                root_fd = os.open(self.root, os.O_RDONLY | _O_DIRECTORY | _O_NONBLOCK)
            except (OSError, ValueError):
                return Verified("MISSING")
            stack.callback(os.close, root_fd)

            try:
                records_fd = _open_dir("records", root_fd)
            except OSError as bad:
                if _is_tampered_errno(bad):
                    return Verified("RECORD_TAMPERED")
                return Verified("MISSING")
            stack.callback(os.close, records_fd)

            rec_status, record_bytes = _read_store_file(
                records_fd, f"{acquisition_id}.json", MAX_RECORD_BYTES
            )
            if rec_status == "MISSING":
                return Verified("MISSING")
            if rec_status != "OK":
                return Verified("RECORD_TAMPERED")

            try:
                record = json.loads(
                    record_bytes.decode("utf-8"),
                    parse_constant=_reject_json_constant,
                    parse_float=_parse_finite_float,
                )
            except (ValueError, RecursionError):
                return Verified("RECORD_TAMPERED")
            if not isinstance(record, dict):
                return Verified("RECORD_TAMPERED")
            try:
                expected_digest = self.record_digest(record)
            except (ValueError, TypeError, RecursionError):
                return Verified("RECORD_TAMPERED")
            if record.get("record_sha256") != expected_digest:
                return Verified("RECORD_TAMPERED")

            if record.get("id") != acquisition_id or record.get("content_sha256") != pointer_sha256:
                return Verified("POINTER_MISMATCH", record)
            digest = record.get("content_sha256")
            if not isinstance(digest, str) or not _SHA256_PATTERN.fullmatch(digest):
                return Verified("RECORD_TAMPERED")

            try:
                raw_fd = _open_dir("raw", root_fd)
            except OSError as bad:
                if _is_tampered_errno(bad):
                    return Verified("RECORD_TAMPERED")
                return Verified("MISSING", record)
            stack.callback(os.close, raw_fd)

            raw_status, raw = _read_store_file(raw_fd, digest, MAX_RAW_BYTES)
            if raw_status == "TOO_LARGE":
                return Verified("TOO_LARGE", record)
            if raw_status == "RECORD_TAMPERED":
                return Verified("RECORD_TAMPERED")
            if raw_status != "OK":
                return Verified("MISSING", record)

        if hashlib.sha256(raw).hexdigest() != digest:
            return Verified("BYTES_MISMATCH", record)
        return Verified("OBSERVED", record, raw)
