"""Bringing the artifact up, and talking to it.

Live adversaries need a running artifact. It is started inside the workspace copy,
never the original tree, and a failure to start is recorded as an unavailable
surface rather than quietly treated as nothing to test.
"""

from __future__ import annotations

import http.client
import json
import math
import os
import secrets
import socket
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from threading import Thread
from typing import IO, TYPE_CHECKING, Any, Self
from urllib.parse import SplitResult, urlsplit

from howlproof.listeners import Owner, listener_owner, marked_processes
from howlproof.process import stop, stop_detached
from howlproof.target import TargetError

if TYPE_CHECKING:  # pragma: no cover - import cycle only matters for type checking
    from howlproof.registry import Context

DEFAULT_HTTP_TIMEOUT = 15
#: Upper bound on an HTTP response body read from an artifact under evaluation.
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_FORBIDDEN_HTTP_CHARS = ("\r", "\n", "\x00")

#: Requests only ever reach an artifact this evaluation started on this machine.
LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost"})

PROC = Path("/proc")
#: Set in the service's environment, so a process that detaches is still known as ours.
TOKEN_VARIABLE = "HOWLPROOF_SERVICE_TOKEN"
#: Long enough for a service that could not bind to exit, when the listener cannot be read.
UNREAD_OWNER_PAUSE_SECONDS = 0.5


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass
class HttpResponse:
    status: int
    body: str
    headers: dict[str, str]
    elapsed_ms: int
    error: str = ""
    truncated: bool = False

    def json(self) -> Any:
        try:
            return json.loads(self.body)
        except (ValueError, TypeError):
            return None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "status": self.status,
            "elapsed_ms": self.elapsed_ms,
            "headers": self.headers,
            "body": self.body[:20_000],
            "error": self.error,
        }
        if self.truncated:
            result["truncated"] = True
        return result


def _read_bounded(stream: Any, limit: int = MAX_RESPONSE_BYTES) -> tuple[str, bool]:
    data = stream.read(limit + 1)
    truncated = len(data) > limit
    if not truncated:
        remaining = getattr(stream, "length", None)
        if remaining is None and hasattr(stream, "fp"):
            remaining = getattr(stream.fp, "length", None)
        if isinstance(remaining, int) and not isinstance(remaining, bool) and remaining > 0:
            raise http.client.IncompleteRead(data, remaining)
    return data[:limit].decode("utf-8", errors="replace"), truncated


def _checked_port(parts: SplitResult, url: str) -> int:
    try:
        port = parts.port
    except ValueError as error:
        raise ValueError(f"invalid port in URL {url!r}: {error}") from error
    if port is None:
        return 80
    if port <= 0:
        raise ValueError(f"invalid port in URL {url!r}: port must be between 1 and 65535")
    return port


def _validate_http_text(value: Any, label: str) -> None:
    if not isinstance(value, str) or any(ch in value for ch in _FORBIDDEN_HTTP_CHARS):
        raise ValueError(f"invalid HTTP {label}: {value!r}")


def request(
    base_url: str,
    method: str,
    path: str,
    body: Any = None,
    headers: dict[str, str] | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    raw_body: bytes | None = None,
    content_type: str = "application/json",
) -> HttpResponse:
    """One HTTP call against the artifact under evaluation, never following redirects."""
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not (0 < timeout < math.inf)
    ):
        raise ValueError(f"invalid HTTP timeout: {timeout!r}; expected a positive finite number")
    _validate_http_text(base_url, "base_url")
    _validate_http_text(method, "method")
    _validate_http_text(path, "path")
    if path and not path.startswith(("/", "?", "#")):
        raise ValueError(f"invalid HTTP path {path!r}: must be empty or start with '/', '?' or '#'")
    url = base_url.rstrip("/") + path
    payload = raw_body
    if payload is None and body is not None:
        payload = json.dumps(body).encode()
    sent_headers = {"Content-Type": content_type} if payload is not None else {}
    sent_headers.update(headers or {})
    for header_name, header_value in sent_headers.items():
        _validate_http_text(header_name, "header name")
        _validate_http_text(header_value, "header value")
    parts = urlsplit(url)
    if (
        parts.scheme != "http"
        or parts.hostname not in LOCAL_HOSTS
        or parts.username is not None
        or parts.password is not None
    ):
        raise ValueError(
            f"refusing to send an evaluation request outside this machine: {url}. "
            "HowlProof attacks artifacts the operator started locally, not remote hosts."
        )
    _checked_port(parts, url)
    call = urllib.request.Request(url, data=payload, headers=sent_headers, method=method)
    started = time.monotonic()
    try:
        # Ignore ambient proxies and return redirects as evidence without following them.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        with opener.open(call, timeout=timeout) as response:  # nosec B310
            content, truncated = _read_bounded(response)
            return HttpResponse(
                status=response.status,
                body=content,
                headers=dict(response.headers.items()),
                elapsed_ms=int((time.monotonic() - started) * 1000),
                truncated=truncated,
            )
    except urllib.error.HTTPError as error:
        try:
            content, truncated = _read_bounded(error)
            return HttpResponse(
                status=error.code,
                body=content,
                headers=dict(error.headers.items()) if error.headers else {},
                elapsed_ms=int((time.monotonic() - started) * 1000),
                truncated=truncated,
            )
        finally:
            error.close()
    except (urllib.error.URLError, OSError, ValueError) as error:
        return HttpResponse(
            status=0,
            body="",
            headers={},
            elapsed_ms=int((time.monotonic() - started) * 1000),
            error=f"{type(error).__name__}: {error}",
        )


def port_is_free(base_url: str) -> bool:
    parts = urlsplit(base_url)
    host = parts.hostname or "127.0.0.1"
    port = _checked_port(parts, base_url)
    # Check both IPv4 and IPv6 loopback for `localhost` so an IPv6-only listener is caught.
    hosts = ("127.0.0.1", "::1") if host == "localhost" else (host,)
    for target in hosts:
        try:
            with socket.create_connection((target, port), timeout=2):
                return False
        except OSError:
            continue
    return True


class ServiceRunner:
    """Context manager that starts the artifact's service in the workspace copy."""

    def __init__(self, context: Context) -> None:
        self.context = context
        self.config = context.config.service
        self.process: subprocess.Popen[str] | None = None
        self.running = False
        self.note = ""
        #: Another process holds the port, so nothing there says anything about the artifact.
        self.displaced = False
        self.marker = ""
        self.base_url = self.config.base_url if self.config else ""
        self.startup_log = ""
        self.log_reader: Thread | None = None

    def __enter__(self) -> Self:
        if self.config is None or not self.config.start:
            self.note = "no service is declared, so live adversaries have nothing to attack"
            return self
        if not port_is_free(self.config.base_url):
            self.displaced = True
            self.note = (
                f"{self.config.base_url} is already in use; refusing to attack a process this "
                "evaluation did not start"
            )
            return self
        self.marker = f"{TOKEN_VARIABLE}={secrets.token_hex(16)}"
        try:
            workdir = self.context.target.working_directory(self.config.workdir)
            self.process = subprocess.Popen(
                list(self.config.start),
                cwd=str(workdir),
                env={**os.environ, TOKEN_VARIABLE: self.marker.partition("=")[2]},
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                start_new_session=os.name == "posix",
            )
        except (OSError, ValueError, TargetError) as error:
            self.note = f"service failed to start: {type(error).__name__}: {error}"
            return self
        self.startup_log = ""
        assert self.process.stdout is not None
        self.log_reader = Thread(target=self._capture_log, args=(self.process.stdout,), daemon=True)
        self.log_reader.start()
        try:
            answered = self._await_ready()
            owner = self._owner() if answered else None
            if owner is Owner.UNKNOWN:
                time.sleep(UNREAD_OWNER_PAUSE_SECONDS)
            if owner is Owner.FOREIGN:
                self.displaced = True
                self.note = (
                    f"{self.config.base_url} is answered by a process this evaluation did not "
                    "start; refusing to attack it"
                )
                self.stop()
            elif owner is Owner.UNKNOWN and self.process.poll() is not None:
                self.displaced = True
                self.note = (
                    f"{self.config.base_url} is answered although the declared service has "
                    "exited; refusing to attack a process this evaluation did not start"
                )
                self.stop()
            elif answered:
                self.running = True
                self._seed()
            else:
                ended = self.process.poll()
                self.stop()
                self.note = (
                    f"service did not become ready at {self.config.ready_path} within "
                    f"{self.config.ready_timeout_seconds}s"
                    if ended is None
                    else f"service ended with exit code {ended} before it answered at "
                    f"{self.config.ready_path}{self._last_words()}"
                )
        except BaseException:
            self.stop()
            raise
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()

    def _await_ready(self) -> bool:
        assert self.config is not None
        deadline = time.monotonic() + self.config.ready_timeout_seconds
        while time.monotonic() < deadline:
            if self.process is not None and self.process.poll() is not None:
                self.startup_log = self._drain()
                return False
            probe = request(
                self.config.base_url,
                self.config.ready_method,
                self.config.ready_path,
                body={} if self.config.ready_method == "POST" else None,
                timeout=3,
            )
            if probe.status and probe.status < 500:
                return True
            time.sleep(0.25)
        return False

    def _owner(self) -> Owner:
        """Whether what answered is what we started; asked before anything else is sent."""
        assert self.config is not None and self.process is not None
        parts = urlsplit(self.config.base_url)
        return listener_owner(
            PROC,
            parts.hostname or "127.0.0.1",
            parts.port or 80,
            self.process.pid,
            self.marker,
        )

    def _seed(self) -> None:
        assert self.config is not None
        if not self.config.seed:
            return
        method, _, path = self.config.seed[0].partition(" ")
        response = request(self.config.base_url, method or "POST", path or "/", body={})
        if response.status >= 400 or response.error:
            self.note = f"seed request returned {response.status or response.error}"

    def _capture_log(self, stream: IO[str]) -> None:
        try:
            while chunk := stream.read(4096):
                self.startup_log = (self.startup_log + chunk)[-20_000:]
        except (OSError, ValueError):
            pass
        finally:
            stream.close()

    def _last_words(self) -> str:
        """The last line that the service printed, which is where an error names itself."""
        lines = self.startup_log.strip().splitlines()
        return f": {lines[-1].strip()[:200]}" if lines else ""

    def _drain(self) -> str:
        return self.startup_log

    def stop(self) -> None:
        if self.process is None:
            return
        stop(self.process)
        # What left the process group would keep the port, and outlive the evaluation.
        stop_detached(lambda: marked_processes(PROC, self.marker))
        if self.log_reader is not None:
            self.log_reader.join(timeout=3)
        self.process = None
        self.running = False

    def restart(self) -> bool:
        """Stop and start again, for the reliability adversary's recovery probe."""
        self.stop()
        self.note, self.displaced = "", False
        entered = self.__enter__()
        return entered.running
