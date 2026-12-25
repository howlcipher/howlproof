"""Live checks only ever talk to the service that this evaluation started.

The port is checked before the service starts. Another process can take it in between, for
example a second evaluation, and would then be attacked and judged in place of the artifact.
"""

import os
import shutil
import signal
import socket
import sys
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest
from test_runtime import alive, context_for, unused_port, wait_dead

from howlproof import service as service_module
from howlproof.evaluators.httpsurface import ServiceRestart, StoreCorruption
from howlproof.model import CheckStatus
from howlproof.service import ServiceRunner

linux = pytest.mark.skipif(sys.platform != "linux", reason="socket owners are read from /proc")
IDLE = [sys.executable, "-c", "import time; time.sleep(60)"]


class _Server(ThreadingHTTPServer):
    def __init__(self, host, port, handler, only_ipv6=False):
        self.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.only_ipv6 = only_ipv6
        super().__init__((host, port), handler)

    def server_bind(self):
        if self.only_ipv6:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()


@contextmanager
def other_server(port, host="127.0.0.1", only_ipv6=False):
    """A server of another process, and each request that reaches it."""
    visited = []

    class Handler(BaseHTTPRequestHandler):
        def _answer(self):
            visited.append(f"{self.command} {self.path}")
            self.send_response(200)
            self.end_headers()

        do_GET = do_POST = _answer

        def log_message(self, *_):
            pass

    server = _Server(host, port, Handler, only_ipv6)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield visited
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def serve(host, port):
    """A command that serves on host and port, or fails when that is taken."""
    family = "socket.AF_INET6" if ":" in host else "socket.AF_INET"
    return (
        "import socket; from http.server import ThreadingHTTPServer as S,SimpleHTTPRequestHandler; "
        f"S.address_family={family}; "
        f"S(('{host}',{port}),SimpleHTTPRequestHandler).serve_forever()"
    )


def runner(tmp_path, port, start, *, host="127.0.0.1", **settings):
    base = {"base_url": f"http://{host}:{port}", "start": start, "ready_timeout_seconds": 5}
    return ServiceRunner(context_for(tmp_path, service={**base, **settings}))


@pytest.fixture
def port_seemed_free(monkeypatch):
    """The check before the start found the port free; it was taken right after."""
    monkeypatch.setattr(service_module, "port_is_free", lambda _: True)


@linux
def test_a_server_that_took_the_port_is_not_attacked(tmp_path, port_seemed_free):
    port = unused_port()
    with (
        other_server(port) as visited,
        runner(tmp_path, port, IDLE, seed=["POST /seed"]) as service,
    ):
        assert not service.running
        assert "did not start" in service.note
        assert service.process is None
        assert "POST /seed" not in visited


@linux
def test_a_service_that_lost_the_port_is_not_running(tmp_path, port_seemed_free):
    port = unused_port()
    command = [sys.executable, "-c", serve("127.0.0.1", port)]
    with (
        other_server(port) as visited,
        runner(tmp_path, port, command, seed=["POST /seed"]) as service,
    ):
        assert not service.running
        assert service.note
        assert "POST /seed" not in visited


@linux
@pytest.mark.parametrize("taken", ["before", "after-the-check"])
def test_localhost_does_not_lead_to_another_server(tmp_path, monkeypatch, taken):
    """`localhost` can mean ::1, where another process may listen on the same port."""
    if taken == "after-the-check":
        monkeypatch.setattr(service_module, "port_is_free", lambda _: True)
    port = unused_port()
    command = [sys.executable, "-c", serve("127.0.0.1", port)]
    try:
        other = other_server(port, "::1")
        visited = other.__enter__()
    except OSError:
        pytest.skip("this machine has no IPv6 loopback")
    try:
        with runner(tmp_path, port, command, host="localhost", seed=["POST /seed"]) as service:
            assert not service.running
            assert service.note
            assert "POST /seed" not in visited
    finally:
        other.__exit__(None, None, None)


@pytest.mark.parametrize(
    ("bound", "asked"),
    [
        ("127.0.0.1", "127.0.0.1"),
        ("0.0.0.0", "127.0.0.1"),
        ("::", "127.0.0.1"),
        ("::", "localhost"),
    ],
)
def test_the_artifact_itself_is_recognised(tmp_path, bound, asked):
    port = unused_port()
    command = [sys.executable, "-c", serve(bound, port)]
    with runner(tmp_path, port, command, host=asked) as service:
        assert service.running, service.note
        assert service.note == ""


@linux
def test_a_service_without_an_environment_is_recognised(tmp_path):
    env = shutil.which("env")
    assert env
    port = unused_port()
    command = [env, "-i", sys.executable, "-c", serve("127.0.0.1", port)]
    with runner(tmp_path, port, command) as service:
        assert service.running, service.note


@linux
def test_a_listener_that_the_address_does_not_lead_to_is_ignored(tmp_path):
    """A server on `::` for IPv6 only cannot answer 127.0.0.1."""
    port = unused_port()
    command = [sys.executable, "-c", serve("127.0.0.1", port)]
    try:
        other = other_server(port, "::", only_ipv6=True)
        other.__enter__()
    except OSError:
        pytest.skip("this machine has no IPv6")
    try:
        with runner(tmp_path, port, command) as service:
            assert service.running, service.note
    finally:
        other.__exit__(None, None, None)


@linux
def test_a_service_that_detaches_from_its_launcher_is_recognised_and_stopped(tmp_path):
    port = unused_port()
    code = (
        "import subprocess,sys,pathlib,time; "
        f"child=subprocess.Popen([sys.executable,'-c',{serve('127.0.0.1', port)!r}],"
        "start_new_session=True); pathlib.Path('child.pid').write_text(str(child.pid)); "
        "time.sleep(60)"
    )
    started = runner(tmp_path, port, [sys.executable, "-c", code])
    path = started.context.target.workspace / "child.pid"
    children = []
    try:
        with started as service:
            assert service.running, service.note
            children.append(int(path.read_text()))
            assert service.restart(), service.note
            children.append(int(path.read_text()))
        assert children[0] != children[1]
        for child in children:
            wait_dead(child)
    finally:
        for child in children:
            if alive(child):
                os.kill(child, signal.SIGKILL)


@pytest.mark.parametrize("known", ["nothing", "listeners"])
def test_an_owner_that_cannot_be_read_needs_a_running_service(tmp_path, monkeypatch, known):
    """Another system, or a server of another user: then the started process has to be alive."""
    proc = tmp_path / "proc"
    if known == "listeners":
        if sys.platform != "linux":
            pytest.skip("needs /proc/net")
        (proc / "net").mkdir(parents=True)
    monkeypatch.setattr(service_module, "PROC", proc)
    port = unused_port()
    code = serve("127.0.0.1", port)
    if known == "listeners":
        copy = f"import shutil,pathlib; p=pathlib.Path({str(proc / 'net')!r}); "
        code = (
            "import socket,time,threading; from http.server import ThreadingHTTPServer as S,"
            f"SimpleHTTPRequestHandler; s=S(('127.0.0.1',{port}),SimpleHTTPRequestHandler); {copy}"
            "[shutil.copyfile('/proc/net/'+n, p/n) for n in ('tcp','tcp6')]; s.serve_forever()"
        )

    with runner(tmp_path, port, [sys.executable, "-c", code]) as service:
        assert service.running, service.note


def test_an_unread_owner_and_a_dead_service_is_not_running(tmp_path, monkeypatch, port_seemed_free):
    monkeypatch.setattr(service_module, "PROC", Path(tmp_path / "absent"))
    port = unused_port()
    command = [sys.executable, "-c", "raise SystemExit(1)"]
    with (
        other_server(port) as visited,
        runner(tmp_path, port, command, seed=["POST /seed"]) as service,
    ):
        assert not service.running
        assert service.note
        assert "POST /seed" not in visited
        assert "exited" in service.note


@contextmanager
def restartable(tmp_path, port, code):
    """A running service as the checks see it, which wrote a store that can be corrupted."""
    code = f"import pathlib; pathlib.Path('howl.json').write_text('{{}}' * 20); {code}"
    with runner(tmp_path, port, [sys.executable, "-c", code], ready_method="POST") as service:
        assert service.running, service.note
        context = service.context
        context.service_running, context.service_runner = True, service
        context.service_base_url = service.base_url
        yield context, service


def serve_post(port):
    return (
        "from http.server import ThreadingHTTPServer as S,SimpleHTTPRequestHandler as H; "
        f"H.do_POST=H.do_GET; S(('127.0.0.1',{port}),H).serve_forever()"
    )


@linux
@pytest.mark.parametrize("taken", ["before", "after-the-check"])
@pytest.mark.parametrize("check", [ServiceRestart, StoreCorruption])
def test_a_server_that_took_the_port_of_a_restart_is_not_judged(
    tmp_path, monkeypatch, check, taken
):
    port = unused_port()
    others = []
    with restartable(tmp_path, port, serve_post(port)) as (context, service):
        stop = service.stop

        def stop_and_lose_the_port():
            running = service.process is not None
            stop()
            if running and not others:
                other = other_server(port)
                others.append((other, other.__enter__()))

        monkeypatch.setattr(service, "stop", stop_and_lose_the_port)
        if taken == "after-the-check":
            monkeypatch.setattr(service_module, "port_is_free", lambda _: True)
        try:
            outcome = check().evaluate(context)
        finally:
            for other, _ in others:
                other.__exit__(None, None, None)

    [result] = outcome.checks
    assert result.status is CheckStatus.UNAVAILABLE
    assert "did not start" in result.reason
    assert outcome.findings == []
    [(_, visited)] = others
    # Only the readiness probe can reach it, before its owner is known.
    assert visited == (["POST /"] if taken == "after-the-check" else [])


@linux
def test_a_service_that_does_not_come_back_is_reported(tmp_path):
    port = unused_port()
    once = "import sys; p=pathlib.Path('lock'); p.exists() and sys.exit('locked'); p.touch(); "
    with restartable(tmp_path, port, once + serve_post(port)) as (context, _):
        outcome = ServiceRestart().evaluate(context)

    assert [check.status for check in outcome.checks] == [CheckStatus.FAILED]
    assert [finding.rule for finding in outcome.findings] == ["service.restart.no_recovery"]
