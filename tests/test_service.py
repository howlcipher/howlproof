"""HTTP probes stay on the declared local surface, including redirects."""

import errno
import http.client
import io
import socket
import urllib.error
from contextlib import contextmanager
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Event, Thread

import pytest

from howlproof.service import (
    MAX_RESPONSE_BYTES,
    HttpResponse,
    _read_bounded,
    port_is_free,
    request,
)


@contextmanager
def local_server():
    visited = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            visited.append(self.path)
            self.send_response(302 if self.path == "/redirect" else 200)
            if self.path == "/redirect":
                self.send_header("Location", "/destination")
            self.end_headers()
            self.wfile.write(b"response")

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", visited
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost.example.invalid",
        "http://127.0.0.1.example.invalid",
        "http://localhost@remote.invalid",
        "https://localhost",
        "http://127.0.0.10",
    ],
)
def test_request_rejects_hosts_that_only_share_a_local_prefix(url, monkeypatch):
    def unexpected_network(*args, **kwargs):
        pytest.fail("invalid destination reached the HTTP transport")

    monkeypatch.setattr("urllib.request.OpenerDirector.open", unexpected_network)
    with pytest.raises(ValueError, match="outside this machine"):
        request(url, "GET", "/")


def test_request_returns_redirect_without_following_it():
    with local_server() as (url, visited):
        response = request(url, "GET", "/redirect")
    assert response.status == 302
    assert visited == ["/redirect"]


def test_local_requests_ignore_environment_proxies(monkeypatch):
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    monkeypatch.setenv("no_proxy", "")
    with local_server() as (url, visited):
        response = request(url, "GET", "/")
    assert response.status == 200
    assert visited == ["/"]


@contextmanager
def raw_response_server(
    status: int,
    content_length: int,
    payload: bytes,
    hold: Event | None = None,
):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(status)
            self.send_header("Content-Length", str(content_length))
            self.end_headers()
            try:
                self.wfile.write(payload)
                self.wfile.flush()
            except OSError:
                return
            if hold is not None:
                hold.wait(timeout=10)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        if hold is not None:
            hold.set()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize("status", [200, 500])
def test_request_bounds_oversized_responses_without_reading_full_stream(status):
    hold = Event()
    payload = b"a" * (MAX_RESPONSE_BYTES + 1)
    with raw_response_server(status, 10 * MAX_RESPONSE_BYTES, payload, hold=hold) as url:
        response = request(url, "GET", "/", timeout=3)
    assert response.status == status
    assert response.truncated is True
    assert len(response.body) == MAX_RESPONSE_BYTES
    assert response.body == "a" * MAX_RESPONSE_BYTES


@pytest.mark.parametrize("status", [200, 500])
def test_request_raises_incomplete_read_on_short_body(status):
    with (
        raw_response_server(status, 100, b"12345") as url,
        pytest.raises(http.client.IncompleteRead),
    ):
        request(url, "GET", "/", timeout=3)


def test_read_bounded_exact_limit_is_not_truncated():
    text, truncated = _read_bounded(io.BytesIO(b"abcd"), limit=4)
    assert text == "abcd"
    assert truncated is False

    text, truncated = _read_bounded(io.BytesIO(b"abcde"), limit=4)
    assert text == "abcd"
    assert truncated is True


def test_http_error_stream_is_closed(monkeypatch):
    stream = io.BytesIO(b"error body")

    def raise_http_error(*args, **kwargs):
        raise urllib.error.HTTPError(
            "http://127.0.0.1:8080/",
            500,
            "Internal Server Error",
            Message(),
            stream,
        )

    monkeypatch.setattr("urllib.request.OpenerDirector.open", raise_http_error)
    response = request("http://127.0.0.1:8080", "GET", "/")
    assert response.status == 500
    assert response.body == "error body"
    assert response.truncated is False
    assert stream.closed is True


def test_http_response_to_dict_preserves_backward_compatibility():
    normal = HttpResponse(200, "ok", {"X-Test": "1"}, 12, "")
    assert normal.truncated is False
    assert normal.to_dict() == {
        "status": 200,
        "elapsed_ms": 12,
        "headers": {"X-Test": "1"},
        "body": "ok",
        "error": "",
    }

    truncated = HttpResponse(200, "ok", {}, 5, "", truncated=True)
    assert truncated.to_dict() == {
        "status": 200,
        "elapsed_ms": 5,
        "headers": {},
        "body": "ok",
        "error": "",
        "truncated": True,
    }


@pytest.mark.parametrize(
    "bad_timeout",
    [
        True,
        False,
        0,
        -1,
        float("nan"),
        float("inf"),
        float("-inf"),
        "5",
        None,
    ],
)
def test_request_rejects_invalid_timeout_before_network(bad_timeout, monkeypatch):
    def unexpected_network(*args, **kwargs):
        pytest.fail("invalid timeout reached the HTTP transport")

    monkeypatch.setattr("urllib.request.OpenerDirector.open", unexpected_network)
    with pytest.raises(ValueError, match="timeout"):
        request("http://127.0.0.1:8080", "GET", "/", timeout=bad_timeout)


def test_request_accepts_positive_float_timeout():
    with local_server() as (url, visited):
        response = request(url, "GET", "/", timeout=0.5)
    assert response.status == 200
    assert visited == ["/"]


@pytest.mark.parametrize("bad_path", ["@evil.com", ".evil.com", "health", ":1/"])
def test_request_rejects_path_without_leading_delimiter_before_network(bad_path, monkeypatch):
    def unexpected_network(*args, **kwargs):
        pytest.fail("invalid path reached the HTTP transport")

    monkeypatch.setattr("urllib.request.OpenerDirector.open", unexpected_network)
    with pytest.raises(ValueError, match="path") as exc_info:
        request("http://127.0.0.1:8080", "GET", bad_path)
    assert "outside this machine" not in str(exc_info.value)


@pytest.mark.parametrize("path", ["", "/", "?q=1", "#x"])
def test_request_allows_empty_root_query_and_fragment_paths(path):
    with local_server() as (url, visited):
        response = request(url, "GET", path)
    assert response.status == 200
    assert visited


@pytest.mark.parametrize("ctrl", ["\r", "\n", "\x00"])
@pytest.mark.parametrize(
    "field",
    ["base_url", "method", "path", "header_name", "header_value", "content_type"],
)
def test_request_rejects_control_characters_before_network(ctrl, field, monkeypatch):
    def unexpected_network(*args, **kwargs):
        pytest.fail("control character input reached the HTTP transport")

    monkeypatch.setattr("urllib.request.OpenerDirector.open", unexpected_network)
    kwargs = {}
    base_url = "http://127.0.0.1:8080"
    method = "GET"
    path = "/"
    if field == "base_url":
        base_url = f"http://127.0.0.1:8080{ctrl}"
    elif field == "method":
        method = f"GET{ctrl}"
    elif field == "path":
        path = f"/health{ctrl}"
    elif field == "header_name":
        kwargs["headers"] = {f"X-Bad{ctrl}": "value"}
    elif field == "header_value":
        kwargs["headers"] = {"X-Test": f"value{ctrl}"}
    elif field == "content_type":
        kwargs["body"] = {"ok": True}
        kwargs["content_type"] = f"application/json{ctrl}"

    with pytest.raises(ValueError):
        request(base_url, method, path, **kwargs)


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1:0",
        "http://127.0.0.1:99999",
        "http://127.0.0.1:abc",
    ],
)
def test_request_and_port_is_free_reject_invalid_ports(bad_url, monkeypatch):
    def unexpected_network(*args, **kwargs):
        pytest.fail("invalid port reached the network layer")

    monkeypatch.setattr("urllib.request.OpenerDirector.open", unexpected_network)
    monkeypatch.setattr("socket.create_connection", unexpected_network)
    with pytest.raises(ValueError, match="port"):
        request(bad_url, "GET", "/")
    with pytest.raises(ValueError, match="port"):
        port_is_free(bad_url)


def test_port_is_free_detects_real_bound_local_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    port = sock.getsockname()[1]
    try:
        assert not port_is_free(f"http://127.0.0.1:{port}")
        assert not port_is_free(f"http://localhost:{port}")
    finally:
        sock.close()
    assert port_is_free(f"http://127.0.0.1:{port}")
    assert port_is_free(f"http://localhost:{port}")


def test_port_is_free_detects_ipv6_only_listener_on_localhost(monkeypatch):
    class _Connected:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

    def fake_create_connection(address, timeout=None):
        if address == ("::1", 18080):
            return _Connected()
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr("socket.create_connection", fake_create_connection)
    assert not port_is_free("http://localhost:18080")
    assert port_is_free("http://127.0.0.1:18080")


def test_port_is_free_tolerates_missing_ipv6_support(monkeypatch):
    def fake_create_connection(address, timeout=None):
        host, _ = address
        if host == "::1":
            raise OSError(errno.EAFNOSUPPORT, "Address family not supported")
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr("socket.create_connection", fake_create_connection)
    assert port_is_free("http://localhost:18080")
