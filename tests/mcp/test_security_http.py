"""Security checks for the MCP HTTP server: bind addresses, the
authentication requirement, uvicorn limits, session binding on the SDK and
fastmcp flavors, ``--registry`` loading and bearer token parsing.

Nothing here starts a server or waits on a timeout. uvicorn is mocked, the
ASGI middleware is driven with fake scope / receive / send, and the
validators are called directly.
"""

from __future__ import annotations

import logging
import os
import sys
import textwrap
import types
from pathlib import Path
from typing import Any

import click
import pytest
from click.testing import CliRunner

from cloudg.mcp.cli import mcp_group
from cloudg.mcp.cli_common import _load_registry
from cloudg.mcp.core import Registry
from cloudg.mcp.native._http_io import MAX_HEADER_BYTES, OriginHostGuard, is_loopback
from cloudg.mcp.native._http_sessions import HTTPConfig
from cloudg.mcp.native.asgi import SessionBindings, SessionRecorder
from cloudg.mcp.native.auth import TokenAuth, parse_token_spec
from cloudg.mcp.native.http import warn_unauthenticated_bind
from cloudg.mcp.server import ServeOptions, TokenAuthASGIMiddleware, validate_serve_options

REG = ["--registry", "tests.mcp._adapter_testkit:build_registry"]
FLAVORS = ("native", "sdk", "fastmcp")
HTTP_TRANSPORTS = ("http", "streamable-http", "sse")
EXPOSED = ("0.0.0.0", "::", "[::]", "203.0.113.7", "mcp.example.com", "10.1.2.3")
LOOPBACK = ("127.0.0.1", "127.0.0.2", "127.255.255.254", "::1", "[::1]", "localhost", "LocalHost")


# ---------------------------------------------------------------------------
# A3: what counts as loopback
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("host", LOOPBACK)
def test_loopback_hosts(host: str) -> None:
    assert is_loopback(host) is True


@pytest.mark.parametrize("host", ["", " ", "\t", *EXPOSED, "localhost.example.com", "127.0.0.1x"])
def test_hosts_that_are_not_loopback(host: str) -> None:
    assert is_loopback(host) is False


def test_rebinding_guard_follows_the_bind_address() -> None:
    # an empty host binds every interface, so the Host header cannot be
    # pinned to loopback names (the server is reached by other names)
    for host in ("", "0.0.0.0", "::", "203.0.113.7"):
        assert OriginHostGuard(host).hosts is None, host
    for host in ("127.0.0.1", "localhost", "[::1]", "::1"):
        guard = OriginHostGuard(host)
        assert guard.hosts is not None and "localhost:*" in guard.hosts, host
        assert guard.check("evil.example", None) == (421, "Invalid Host header")
        assert guard.check("127.0.0.1:8765", None) is None
    # an explicit allow-list wins whatever the bind
    assert OriginHostGuard("", None, ["mcp.example.com"]).hosts == ["mcp.example.com"]


@pytest.mark.parametrize("flavor", FLAVORS)
@pytest.mark.parametrize("host", ["", " ", "\t\n"])
def test_empty_host_is_refused(flavor: str, host: str) -> None:
    for authenticated, allowed in ((False, False), (True, False), (False, True)):
        with pytest.raises(ValueError, match="use 0.0.0.0 to bind all interfaces"):
            validate_serve_options(
                flavor,
                "http",
                host=host,
                authenticated=authenticated,
                allow_unauthenticated=allowed,
            )


def test_stdio_ignores_the_host() -> None:
    for host in ("", "0.0.0.0", "203.0.113.7"):
        assert validate_serve_options("native", "stdio", host=host) == "native"


# ---------------------------------------------------------------------------
# A4: no token, no network bind
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("flavor", FLAVORS)
@pytest.mark.parametrize("transport", HTTP_TRANSPORTS)
@pytest.mark.parametrize("host", EXPOSED)
def test_exposed_bind_without_token_is_refused(flavor: str, transport: str, host: str) -> None:
    with pytest.raises(ValueError, match="without authentication") as info:
        validate_serve_options(flavor, transport, host=host)
    assert "--allow-unauthenticated" in str(info.value) and host in str(info.value)


@pytest.mark.parametrize("flavor", FLAVORS)
@pytest.mark.parametrize("host", EXPOSED)
def test_exposed_bind_with_token_or_override_is_allowed(flavor: str, host: str) -> None:
    assert validate_serve_options(flavor, "http", host=host, authenticated=True) == flavor
    assert validate_serve_options(flavor, "http", host=host, allow_unauthenticated=True) == flavor


@pytest.mark.parametrize("flavor", FLAVORS)
@pytest.mark.parametrize("host", LOOPBACK)
def test_loopback_bind_without_token_still_works(flavor: str, host: str) -> None:
    assert validate_serve_options(flavor, "http", host=host) == flavor


def test_other_option_errors_still_come_first() -> None:
    with pytest.raises(ValueError, match="Unknown transport"):
        validate_serve_options("native", "pigeon", host="")
    with pytest.raises(ValueError, match="Unknown flavor"):
        validate_serve_options("bogus", "http", host="0.0.0.0")


def test_serve_options_decide_what_counts_as_authenticated() -> None:
    exposed = {"host": "0.0.0.0"}
    opts = ServeOptions(flavor="native", auth_tokens=["tok:analyst"], **exposed)
    assert opts.validate("http") == "native"
    for opts in (
        ServeOptions(flavor="sdk", **exposed),
        ServeOptions(flavor="sdk", auth_tokens=[], **exposed),
        ServeOptions(flavor="sdk", auth=TokenAuth(), **exposed),  # no tokens at all
        ServeOptions(flavor="sdk", auth=TokenAuth({"t": "r"}, required=False), **exposed),
    ):
        with pytest.raises(ValueError, match="without authentication"):
            opts.validate("http")
    assert ServeOptions(flavor="sdk", auth=TokenAuth({"t": "r"}), **exposed).validate("sse")
    assert ServeOptions(flavor="fastmcp", allow_unauthenticated=True, **exposed).validate("http")
    # stdio has no network side
    assert ServeOptions(flavor="native", **exposed).validate("stdio") == "native"


def test_token_auth_enforced_flag() -> None:
    assert TokenAuth({"t": "r"}).enforced is True
    assert TokenAuth({"t": "r"}, required=False).enforced is False
    assert TokenAuth().enforced is False


async def _serve_with_stubs(monkeypatch: pytest.MonkeyPatch, **kwargs: Any) -> list[str]:
    from cloudg.mcp import server

    served: list[str] = []

    def stub(name: str) -> Any:
        async def run(layer: Any, transport: str, opts: Any) -> None:
            served.append(name)

        return run

    for name in FLAVORS:
        monkeypatch.setattr(server, f"_serve_{name}", stub(name))
    layer = types.SimpleNamespace(policy=None)
    await server.serve_async(layer, "http", **kwargs)  # type: ignore[arg-type]
    return served


@pytest.mark.parametrize("flavor", FLAVORS)
async def test_serve_async_refuses_before_binding(
    monkeypatch: pytest.MonkeyPatch, flavor: str
) -> None:
    with pytest.raises(ValueError, match="without authentication"):
        await _serve_with_stubs(monkeypatch, flavor=flavor, host="0.0.0.0")
    with pytest.raises(ValueError, match="use 0.0.0.0"):
        await _serve_with_stubs(monkeypatch, flavor=flavor, host="")
    assert await _serve_with_stubs(
        monkeypatch, flavor=flavor, host="0.0.0.0", allow_unauthenticated=True
    ) == [flavor]
    assert await _serve_with_stubs(
        monkeypatch, flavor=flavor, host="0.0.0.0", auth_tokens=["tok"]
    ) == [flavor]
    assert await _serve_with_stubs(monkeypatch, flavor=flavor) == [flavor]


async def test_serve_async_accepts_a_token_generator(monkeypatch: pytest.MonkeyPatch) -> None:
    # the tokens are read once; a generator must not be used up by validation
    tokens = (t for t in ["tok:analyst"])
    assert await _serve_with_stubs(
        monkeypatch, flavor="native", host="0.0.0.0", auth_tokens=tokens
    ) == ["native"]


def test_warning_helper(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING, logger="cloudg.mcp.native.http")
    assert warn_unauthenticated_bind("127.0.0.1", None) is False
    assert warn_unauthenticated_bind("0.0.0.0", TokenAuth({"t": "r"})) is False
    assert caplog.records == []
    assert warn_unauthenticated_bind("0.0.0.0", None) is True
    assert warn_unauthenticated_bind("0.0.0.0", TokenAuth({"t": "r"}, required=False)) is True
    assert warn_unauthenticated_bind("", None) is True
    text = caplog.text
    assert "WITHOUT AUTHENTICATION" in text and "every interface" in text


async def test_native_server_warns_before_it_binds(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from cloudg.mcp.native import http as native_http

    async def no_socket(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("no socket in this test")

    monkeypatch.setattr(native_http.asyncio, "start_server", no_socket)
    caplog.set_level(logging.WARNING, logger="cloudg.mcp.native.http")
    server = native_http.NativeHTTPServer(
        types.SimpleNamespace(),
        native_http.HTTPConfig(host="0.0.0.0"),  # type: ignore[arg-type]
    )
    with pytest.raises(RuntimeError, match="no socket"):
        await server.start()
    assert "WITHOUT AUTHENTICATION" in caplog.text


# -- the CLI ---------------------------------------------------------------


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    calls: list[Any] = []
    monkeypatch.setattr("cloudg.mcp.server.serve", lambda *a, **k: calls.append((a, k)))
    monkeypatch.delenv("CLOUDG_MCP_AUTH_TOKENS", raising=False)
    monkeypatch.delenv("CLOUDG_MCP_ALLOW_UNAUTHENTICATED", raising=False)
    return calls


def _serve(*args: str, env: dict[str, str] | None = None) -> Any:
    return CliRunner().invoke(mcp_group, ["serve", *args, *REG], env=env)


@pytest.mark.parametrize("flavor", FLAVORS)
def test_cli_refuses_exposed_bind_without_token(served: list[Any], flavor: str) -> None:
    for host in ("0.0.0.0", "::", "mcp.example.com"):
        result = _serve("--transport", "http", "--flavor", flavor, "--host", host)
        assert result.exit_code == 2, result.output
        assert "without authentication" in result.output
    result = _serve("--transport", "http", "--flavor", flavor, "--host", "")
    assert result.exit_code == 2 and "use 0.0.0.0" in result.output
    assert served == []


@pytest.mark.parametrize("flavor", FLAVORS)
def test_cli_allow_unauthenticated_flag_and_env(served: list[Any], flavor: str) -> None:
    result = _serve(
        "--transport", "sse", "--flavor", flavor, "--host", "0.0.0.0", "--allow-unauthenticated"
    )
    assert result.exit_code == 0, result.output
    assert served[-1][1]["options"].allow_unauthenticated is True
    env = {"CLOUDG_MCP_ALLOW_UNAUTHENTICATED": "1"}
    result = _serve("--transport", "http", "--flavor", flavor, "--host", "0.0.0.0", env=env)
    assert result.exit_code == 0, result.output
    env = {"CLOUDG_MCP_ALLOW_UNAUTHENTICATED": "0"}
    result = _serve("--transport", "http", "--flavor", flavor, "--host", "0.0.0.0", env=env)
    assert result.exit_code == 2
    # the flag does not make an empty host acceptable
    result = _serve("--transport", "http", "--host", "", "--allow-unauthenticated")
    assert result.exit_code == 2 and "use 0.0.0.0" in result.output


def test_cli_loopback_token_and_stdio_paths(served: list[Any]) -> None:
    assert _serve("--transport", "http").exit_code == 0
    assert _serve("--transport", "http", "--host", "localhost").exit_code == 0
    result = _serve("--transport", "http", "--host", "0.0.0.0", "--auth-token", "tok:r")
    assert result.exit_code == 0, result.output
    assert served[-1][1]["options"].allow_unauthenticated is False
    env = {"CLOUDG_MCP_AUTH_TOKENS": "tok1 tok2:analyst"}
    result = _serve("--transport", "http", "--host", "0.0.0.0", env=env)
    assert result.exit_code == 0, result.output
    assert served[-1][1]["options"].auth_tokens == ["tok1", "tok2:analyst"]
    assert _serve("--host", "0.0.0.0").exit_code == 0  # stdio: no network bind


# ---------------------------------------------------------------------------
# A4: uvicorn limits (uvicorn mocked)
# ---------------------------------------------------------------------------


class _FakeServer:
    started: list[Any] = []

    def __init__(self, config: Any) -> None:
        self.config = config

    async def serve(self) -> None:
        _FakeServer.started.append(self.config)


@pytest.fixture
def uvicorn_spy(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    uvicorn = pytest.importorskip("uvicorn")
    captured: dict[str, Any] = {}
    real = uvicorn.Config

    def config(*args: Any, **kwargs: Any) -> Any:
        captured.update(kwargs, app=args[0] if args else kwargs.get("app"))
        return real(*args, **kwargs)

    config.__wrapped__ = real  # type: ignore[attr-defined]  # signature of the real Config
    monkeypatch.setattr(uvicorn, "Config", config)
    monkeypatch.setattr(uvicorn, "Server", _FakeServer)
    _FakeServer.started = []
    return captured


async def test_uvicorn_gets_the_native_limits(uvicorn_spy: dict[str, Any]) -> None:
    from cloudg.mcp.server import _run_uvicorn

    caps = HTTPConfig()
    await _run_uvicorn(object(), ServeOptions(flavor="sdk", auth=TokenAuth({"t": "r"})))
    assert len(_FakeServer.started) == 1
    assert uvicorn_spy["limit_concurrency"] == caps.max_connections
    assert uvicorn_spy["h11_max_incomplete_event_size"] == MAX_HEADER_BYTES
    assert 0 < uvicorn_spy["timeout_keep_alive"] <= caps.header_timeout
    assert uvicorn_spy["lifespan"] == "on" and uvicorn_spy["host"] == "127.0.0.1"
    app = uvicorn_spy["app"]
    assert isinstance(app, TokenAuthASGIMiddleware)
    assert app.sessions.capacity == caps.max_sessions == app.max_bound_sessions
    config = _FakeServer.started[0]
    assert config.limit_concurrency == caps.max_connections
    assert config.h11_max_incomplete_event_size == MAX_HEADER_BYTES


async def test_uvicorn_without_newer_options(monkeypatch: pytest.MonkeyPatch) -> None:
    """An older uvicorn without some of the knobs still starts."""
    uvicorn = pytest.importorskip("uvicorn")
    from cloudg.mcp.server import _run_uvicorn

    captured: dict[str, Any] = {}

    class OldConfig:
        def __init__(
            self,
            app: Any,
            host: str,
            port: int,
            log_level: str,
            lifespan: str,
            limit_concurrency=None,
        ) -> None:
            captured.update(limit_concurrency=limit_concurrency)

    monkeypatch.setattr(uvicorn, "Config", OldConfig)
    monkeypatch.setattr(uvicorn, "Server", _FakeServer)
    await _run_uvicorn(object(), ServeOptions(flavor="fastmcp"))
    assert captured == {"limit_concurrency": HTTPConfig().max_connections}


@pytest.mark.parametrize("flavor", ["sdk", "fastmcp"])
async def test_uvicorn_flavors_warn_when_unauthenticated(
    uvicorn_spy: dict[str, Any], caplog: pytest.LogCaptureFixture, flavor: str
) -> None:
    from cloudg.mcp.server import _run_uvicorn

    caplog.set_level(logging.WARNING, logger="cloudg.mcp.native.http")
    await _run_uvicorn(object(), ServeOptions(flavor=flavor))
    assert caplog.text == ""  # loopback
    opts = ServeOptions(flavor=flavor, host="0.0.0.0", allow_unauthenticated=True)
    await _run_uvicorn(object(), opts)
    assert "WITHOUT AUTHENTICATION" in caplog.text and "0.0.0.0" in caplog.text


# ---------------------------------------------------------------------------
# A7: session binding in the ASGI middleware
# ---------------------------------------------------------------------------

AUTH = TokenAuth({"alice-token": "analyst", "bob-token": "analyst"})


class FakeApp:
    """Hands out session ids the way the SDK does: in a header on a POST
    without one, as an SSE ``endpoint`` event on GET /sse."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.issued = 0
        self.during_stream: Any = None
        self.status = 200

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        self.calls.append(scope)
        if scope["path"] == "/sse":
            await self._sse(send)
            return
        names = {k for k, _ in scope["headers"]}
        headers: list[tuple[bytes, bytes]] = [(b"content-type", b"application/json")]
        if scope["method"] == "POST" and b"mcp-session-id" not in names and scope["path"] == "/mcp":
            self.issued += 1
            headers.append((b"Mcp-Session-Id", f"sid-{self.issued}".encode()))
        elif b"mcp-session-id" in names:
            headers.append((b"mcp-session-id", dict(scope["headers"])[b"mcp-session-id"]))
        await send({"type": "http.response.start", "status": self.status, "headers": headers})
        await send({"type": "http.response.body", "body": b"{}"})

    async def _sse(self, send: Any) -> None:
        start = [(b"content-type", b"text/event-stream; charset=utf-8")]
        await send({"type": "http.response.start", "status": 200, "headers": start})
        for chunk in (
            b": ping\r\n\r\nevent: endp",
            b"oint\r\ndata: /messages/?session_id=",
            b"abc",
        ):
            await send({"type": "http.response.body", "body": chunk, "more_body": True})
        await send({"type": "http.response.body", "body": b"123\r\n\r\n", "more_body": True})
        if self.during_stream is not None:
            await self.during_stream()
        await send({"type": "http.response.body", "body": b"", "more_body": False})


async def call(
    mw: Any,
    token: str | None,
    *,
    sid: str | None = None,
    method: str = "POST",
    path: str = "/mcp",
    query: bytes = b"",
) -> tuple[int, list[dict[str, Any]]]:
    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    headers = [(b"host", b"127.0.0.1:8765")]
    if token:
        headers.append((b"authorization", f"Bearer {token}".encode()))
    if sid is not None:
        headers.append((b"mcp-session-id", sid.encode()))
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "query_string": query,
        "headers": headers,
    }
    await mw(scope, None, send)
    return sent[0]["status"], sent


def middleware(app: Any = None, auth: TokenAuth | None = AUTH, **kwargs: Any) -> Any:
    return TokenAuthASGIMiddleware(app or FakeApp(), auth, OriginHostGuard("127.0.0.1"), **kwargs)


async def test_initialize_binds_and_owner_can_reuse() -> None:
    mw = middleware()
    status, sent = await call(mw, "alice-token")  # initialize: no session id yet
    assert status == 200 and (b"Mcp-Session-Id", b"sid-1") in sent[0]["headers"]
    assert "sid-1" in mw.sessions
    assert (await call(mw, "alice-token", sid="sid-1"))[0] == 200


async def test_unknown_session_id_gets_404_without_reaching_the_app() -> None:
    app = FakeApp()
    mw = middleware(app)
    for sid in ("sid-404", "x" * 5000, "../../etc", "sid-1\x00"):
        status, sent = await call(mw, "alice-token", sid=sid)
        assert status == 404, sid
        assert b"Session not found" in sent[1]["body"]
    assert app.calls == []


async def test_another_principals_session_is_refused() -> None:
    mw = middleware()
    await call(mw, "alice-token")
    assert (await call(mw, "bob-token", sid="sid-1"))[0] == 404
    assert (await call(mw, "bob-token", sid="sid-1", method="DELETE"))[0] == 404
    assert (await call(mw, "bob-token", sid="sid-1", method="GET"))[0] == 404
    assert (await call(mw, None, sid="sid-1"))[0] == 401
    assert (await call(mw, "mallory", sid="sid-1"))[0] == 401
    assert (await call(mw, "alice-token", sid="sid-1"))[0] == 200


async def test_evicted_session_is_unusable_and_recent_use_keeps_one() -> None:
    mw = middleware(max_bound_sessions=2)
    for _ in range(2):
        await call(mw, "alice-token")  # sid-1, sid-2
    assert (await call(mw, "alice-token", sid="sid-1"))[0] == 200  # sid-1 is now the newest
    await call(mw, "alice-token")  # sid-3 pushes out sid-2
    assert len(mw.sessions) == 2
    assert (await call(mw, "alice-token", sid="sid-2"))[0] == 404
    assert (await call(mw, "bob-token", sid="sid-2"))[0] == 404
    assert (await call(mw, "alice-token", sid="sid-1"))[0] == 200
    assert (await call(mw, "alice-token", sid="sid-3"))[0] == 200


async def test_delete_forgets_the_session() -> None:
    mw = middleware()
    await call(mw, "alice-token")
    assert (await call(mw, "alice-token", sid="sid-1", method="DELETE"))[0] == 200
    assert "sid-1" not in mw.sessions
    assert (await call(mw, "alice-token", sid="sid-1"))[0] == 404


async def test_error_responses_do_not_bind() -> None:
    app = FakeApp()
    app.status = 503
    mw = middleware(app)
    assert (await call(mw, "alice-token"))[0] == 503
    assert len(mw.sessions) == 0


async def test_legacy_sse_session_ids_are_bound_while_the_stream_lives() -> None:
    app = FakeApp()
    mw = middleware(app)
    seen: dict[str, int] = {}

    async def during() -> None:
        post = {"path": "/messages/", "query": b"session_id=abc123"}
        seen["alice"] = (await call(mw, "alice-token", **post))[0]
        seen["bob"] = (await call(mw, "bob-token", **post))[0]
        dashed = {"path": "/messages/", "query": b"session_id=abc-123"}
        seen["respelled"] = (await call(mw, "alice-token", **dashed))[0]
        both = {"path": "/messages/", "query": b"session_id=abc123&session_id=nope"}
        seen["smuggled"] = (await call(mw, "alice-token", **both))[0]

    app.during_stream = during
    status, sent = await call(mw, "alice-token", method="GET", path="/sse")
    assert status == 200 and sent[-1]["more_body"] is False
    assert seen == {"alice": 200, "bob": 404, "respelled": 404, "smuggled": 404}
    # the stream ended, and the SDK session with it
    assert "abc123" not in mw.sessions
    post = {"path": "/messages/", "query": b"session_id=abc123"}
    assert (await call(mw, "alice-token", **post))[0] == 404


async def test_legacy_post_without_session_or_with_unknown_one() -> None:
    mw = middleware()
    assert (await call(mw, "alice-token", path="/messages/", query=b"session_id=zzz"))[0] == 404
    # no session named: the app answers (the SDK itself replies 400 there)
    assert (await call(mw, "alice-token", path="/messages/", query=b"other=1"))[0] == 200
    assert (await call(mw, "alice-token", path="/messages/", query=b"session_id="))[0] == 200
    assert (await call(mw, "alice-token", query=b"\xff\xfe%%%"))[0] == 200


def _recorder(bindings: SessionBindings) -> tuple[SessionRecorder, list[Any]]:
    sent: list[Any] = []

    async def send(message: Any) -> None:
        sent.append(message)

    return SessionRecorder(bindings, "alice", "GET", send), sent


async def _stream(recorder: SessionRecorder, *chunks: bytes) -> None:
    start = {
        "type": "http.response.start",
        "status": 200,
        "headers": [(b"Content-Type", b"text/event-stream")],
    }
    await recorder(start)
    for chunk in chunks:
        await recorder({"type": "http.response.body", "body": chunk, "more_body": True})


async def test_recorder_only_trusts_a_first_endpoint_event() -> None:
    bindings = SessionBindings()
    # Streamable HTTP stream: first event is a message, later text is ignored
    recorder, sent = _recorder(bindings)
    await _stream(
        recorder,
        b'event: message\ndata: {"x": 1}\n\n',
        b"event: endpoint\ndata: /messages/?session_id=late\n\n",
    )
    assert len(bindings) == 0 and len(sent) == 3  # everything still forwarded
    # an endpoint event that never ends within the sniff limit is dropped
    recorder, _ = _recorder(bindings)
    await _stream(
        recorder, b"event: endpoint\ndata: /m?session_id=" + b"a" * SessionRecorder.SNIFF_LIMIT
    )
    await recorder({"type": "http.response.body", "body": b"\n\n"})
    assert len(bindings) == 0
    # endpoint without a session id, and bare LF framing with no space
    recorder, _ = _recorder(bindings)
    await _stream(recorder, b"event:endpoint\ndata:/messages/\n\n")
    assert len(bindings) == 0
    recorder, _ = _recorder(bindings)
    await _stream(recorder, b"event:endpoint\ndata:/messages/?session_id=s1\n\n")
    assert bindings.owns("s1", "alice") and recorder.sse_session == "s1"
    recorder.finish()
    assert "s1" not in bindings


async def test_non_sse_bodies_are_not_scanned() -> None:
    bindings = SessionBindings()
    recorder, sent = _recorder(bindings)
    await recorder({"type": "http.response.start", "status": 200, "headers": []})
    await recorder(
        {"type": "http.response.body", "body": b"event: endpoint\ndata: ?session_id=x\n\n"}
    )
    assert len(bindings) == 0 and len(sent) == 2


async def test_without_auth_sessions_are_not_checked() -> None:
    """Loopback without tokens: every caller is the same anonymous user, so
    there is nothing to bind (the app's own 404 handles unknown ids)."""
    app = FakeApp()
    mw = middleware(app, auth=None)
    assert (await call(mw, None, sid="anything"))[0] == 200
    assert len(mw.sessions) == 0 and len(app.calls) == 1


async def test_optional_auth_keeps_anonymous_and_token_sessions_apart() -> None:
    mw = middleware(auth=TokenAuth({"alice-token": "analyst"}, required=False))
    await call(mw, None)  # anonymous: sid-1
    await call(mw, "alice-token")  # alice: sid-2
    assert (await call(mw, None, sid="sid-1"))[0] == 200
    assert (await call(mw, "alice-token", sid="sid-1"))[0] == 404
    assert (await call(mw, None, sid="sid-2"))[0] == 404


async def test_non_http_scopes_pass_through() -> None:
    seen: list[str] = []

    async def app(scope: Any, receive: Any, send: Any) -> None:
        seen.append(scope["type"])

    mw = middleware(app)
    await mw({"type": "lifespan"}, None, None)
    await mw({"type": "websocket", "headers": []}, None, None)
    assert seen == ["lifespan", "websocket"]


def test_bindings_capacity_is_validated() -> None:
    assert SessionBindings().capacity == HTTPConfig.max_sessions
    with pytest.raises(ValueError):
        SessionBindings(0)
    with pytest.raises(ValueError):
        middleware(max_bound_sessions=-1)
    one = SessionBindings(1)
    one.bind("a", "alice")
    one.bind("b", "bob")
    assert not one.owns("a", "alice") and one.owns("b", "bob") and not one.owns("b", "alice")
    one.forget("missing")  # forgetting an unknown id is fine
    # an id that turns up again for another principal is unusable for both
    two = SessionBindings(4)
    two.bind("s", "alice")
    two.bind("s", "alice")
    assert two.owns("s", "alice")
    two.bind("s", "bob")
    assert not two.owns("s", "bob") and not two.owns("s", "alice") and "s" not in two


# ---------------------------------------------------------------------------
# Hardening: --registry and bearer tokens
# ---------------------------------------------------------------------------

_REGISTRY_MODULE = """
from cloudg.mcp.core import Registry

CALLS = []
INSTANCE = Registry()


def annotated() -> Registry:
    CALLS.append("annotated")
    return Registry()


def unannotated():
    CALLS.append("unannotated")
    return Registry()


def marked():
    CALLS.append("marked")
    return Registry()


marked.cloudg_registry_factory = True


def marked_loosely():
    CALLS.append("marked_loosely")
    return Registry()


marked_loosely.cloudg_registry_factory = "yes"


def lying() -> Registry:
    CALLS.append("lying")
    return 42


def wrong_type() -> int:
    CALLS.append("wrong_type")
    return Registry()


class Custom(Registry):
    pass


class NotARegistry:
    def __init__(self):
        CALLS.append("NotARegistry")


class Callable:
    def __call__(self):
        CALLS.append("callable instance")
        return Registry()


call_me = Callable()
"""

_POSTPONED_MODULE = """
from __future__ import annotations

from typing import TYPE_CHECKING

from cloudg.mcp import core
from cloudg.mcp.core import Registry

if TYPE_CHECKING:
    from cloudg.mcp.core import Registry as HiddenRegistry

CALLS = []


def plain() -> Registry:
    CALLS.append("plain")
    return Registry()


def dotted() -> core.Registry:
    CALLS.append("dotted")
    return Registry()


def optional() -> Registry | None:
    CALLS.append("optional")
    return Registry()


def hidden() -> HiddenRegistry:
    CALLS.append("hidden")
    return Registry()


def expression() -> __import__("os").getpid():
    CALLS.append("expression")
    return Registry()
"""


@pytest.fixture
def registry_modules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Any, Any]:
    (tmp_path / "sec_regs_now.py").write_text(textwrap.dedent(_REGISTRY_MODULE))
    (tmp_path / "sec_regs_later.py").write_text(textwrap.dedent(_POSTPONED_MODULE))
    monkeypatch.syspath_prepend(str(tmp_path))
    for name in ("sec_regs_now", "sec_regs_later"):
        sys.modules.pop(name, None)
    import sec_regs_later  # type: ignore[import-not-found]
    import sec_regs_now  # type: ignore[import-not-found]

    yield sec_regs_now, sec_regs_later
    for name in ("sec_regs_now", "sec_regs_later"):
        sys.modules.pop(name, None)


def test_registry_instances_and_marked_factories_load(registry_modules: Any) -> None:
    now, later = registry_modules
    assert _load_registry("sec_regs_now:INSTANCE") is now.INSTANCE
    for ref in ("sec_regs_now:annotated", "sec_regs_now:marked", "sec_regs_now:Custom"):
        assert isinstance(_load_registry(ref), Registry), ref
    assert isinstance(_load_registry("sec_regs_now:Custom"), now.Custom)
    for ref in ("sec_regs_later:plain", "sec_regs_later:dotted"):
        assert isinstance(_load_registry(ref), Registry), ref
    assert now.CALLS == ["annotated", "marked"]
    assert later.CALLS == ["plain", "dotted"]
    assert _load_registry(None) is None
    built_in = _load_registry("cloudg.mcp.catalog:default_registry")
    assert isinstance(built_in, Registry) and built_in.tools


@pytest.mark.parametrize(
    "ref",
    [
        "sec_regs_now:unannotated",
        "sec_regs_now:marked_loosely",
        "sec_regs_now:wrong_type",
        "sec_regs_now:NotARegistry",
        "sec_regs_now:call_me",
        "sec_regs_now:CALLS",
        "sec_regs_later:optional",
        "sec_regs_later:hidden",
        "sec_regs_later:expression",
    ],
)
def test_unmarked_callables_are_never_called(registry_modules: Any, ref: str) -> None:
    now, later = registry_modules
    with pytest.raises(click.BadParameter, match="registry factory"):
        _load_registry(ref)
    assert now.CALLS == [] and later.CALLS == []


def test_marked_factory_returning_junk_is_refused(registry_modules: Any) -> None:
    now, _ = registry_modules
    with pytest.raises(click.BadParameter, match="not a cloudg.mcp.core.Registry"):
        _load_registry("sec_regs_now:lying")
    assert now.CALLS == ["lying"]  # called (it is marked), then refused


def test_os_fork_style_callables_are_not_called(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def fork() -> int:
        calls.append("fork")
        return 0

    def system(command: str = "true") -> int:
        calls.append("system")
        return 0

    monkeypatch.setattr(os, "fork", fork, raising=False)
    monkeypatch.setattr(os, "system", system)
    for ref in ("os:fork", "os:system", "os:getpid", "os:path", "builtins:object", "builtins:dict"):
        with pytest.raises(click.BadParameter):
            _load_registry(ref)
    assert calls == []


def test_registry_cli_errors(registry_modules: Any) -> None:
    now, _ = registry_modules
    runner = CliRunner()
    result = runner.invoke(mcp_group, ["tools", "--registry", "sec_regs_now:unannotated"])
    assert result.exit_code == 2 and "registry factory" in result.output
    result = runner.invoke(mcp_group, ["tools", "--json", "--registry", "sec_regs_now:INSTANCE"])
    assert result.exit_code == 0, result.output
    assert now.CALLS == []


@pytest.mark.parametrize("token", ["abc def", "abc\tdef", "abc\ndef", "a b", "a b"])
def test_whitespace_inside_a_token_is_refused(token: str) -> None:
    with pytest.raises(ValueError, match="whitespace"):
        TokenAuth({token: "analyst"})
    with pytest.raises(ValueError, match="whitespace"):
        TokenAuth.from_specs([f"{token}:analyst"])


def test_whitespace_token_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SEC_TEST_TOKEN", "abc def")
    with pytest.raises(ValueError, match="whitespace"):
        TokenAuth.from_specs(["env:SEC_TEST_TOKEN:analyst"])
    monkeypatch.setenv("SEC_TEST_TOKEN", "abcdef")
    token, principal = parse_token_spec("env:SEC_TEST_TOKEN:analyst")
    assert token == "abcdef" and "analyst" in principal.roles


def test_roles_may_still_contain_spaces() -> None:
    auth = TokenAuth.from_specs(["tok:analyst, admin:bot"])
    principal = auth.authenticate("Bearer tok")
    assert principal is not None and {"analyst", "admin"} <= principal.roles


def test_cli_rejects_whitespace_tokens(served: list[Any]) -> None:
    for spec in ("abc def", "abc\tdef:analyst", "env:SEC_TEST_TOKEN"):
        result = _serve("--transport", "http", "--auth-token", spec, env={"SEC_TEST_TOKEN": "x y"})
        assert result.exit_code == 2, spec
        assert "whitespace" in result.output, (spec, result.output)
    # surrounding spaces are a quoting slip, not part of the token
    result = _serve("--transport", "http", "--auth-token", "  tok:analyst  ")
    assert result.exit_code == 0, result.output
    assert served[-1][1]["options"].auth_tokens == ["tok:analyst"]
    result = _serve("--transport", "http", "--auth-token", "   ")
    assert result.exit_code == 2 and "empty token" in result.output


def _asgi_scope(method: str, path: str, token: bytes, query: bytes = b"") -> dict[str, Any]:
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "query_string": query,
        "headers": [
            (b"host", b"127.0.0.1:8765"),
            (b"authorization", b"Bearer " + token),
            (b"content-type", b"application/json"),
        ],
        "client": ("127.0.0.1", 1),
        "server": ("127.0.0.1", 8765),
    }


async def test_real_sdk_sse_session_ids_are_bound() -> None:
    """The SDK's own HTTP+SSE app, driven in process: the endpoint event it
    sends is bound to the caller, and only that caller can post to it."""
    import asyncio
    import json

    pytest.importorskip("mcp")
    starlette = pytest.importorskip("starlette.applications")
    from cloudg.mcp.adapters import build_server
    from cloudg.mcp.server import _security_settings, _sse_routes, create_layer_from_options
    from tests.mcp._adapter_testkit import _permissive_policy, build_registry

    layer = create_layer_from_options(registry=build_registry(), policy=_permissive_policy())
    app = starlette.Starlette(
        routes=_sse_routes(build_server(layer, "lowlevel"), _security_settings())
    )
    mw = middleware(app, auth=TokenAuth({"a": "x", "b": "y"}))
    hang_up = asyncio.Event()
    endpoint: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()

    async def stream_receive() -> dict[str, Any]:
        await hang_up.wait()
        return {"type": "http.disconnect"}

    async def stream_send(message: dict[str, Any]) -> None:
        body = message.get("body") or b""
        if b"event: endpoint" in body and not endpoint.done():
            endpoint.set_result(body)

    async def post(token: bytes, sid: str) -> int:
        out: list[dict[str, Any]] = []
        ping = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode()

        async def receive() -> dict[str, Any]:
            return {"type": "http.request", "body": ping, "more_body": False}

        async def send(message: dict[str, Any]) -> None:
            out.append(message)

        scope = _asgi_scope("POST", "/messages/", token, f"session_id={sid}".encode())
        await mw(scope, receive, send)
        return out[0]["status"]

    stream = asyncio.create_task(mw(_asgi_scope("GET", "/sse", b"a"), stream_receive, stream_send))
    try:
        body = await asyncio.wait_for(endpoint, 30)  # guards against a hang only
        sid = body.decode().split("session_id=", 1)[1].split()[0]
        assert sid in mw.sessions
        assert await post(b"a", sid) == 202
        assert await post(b"b", sid) == 404
    finally:
        hang_up.set()
        await asyncio.wait_for(stream, 30)
    assert sid not in mw.sessions
    assert await post(b"a", sid) == 404
