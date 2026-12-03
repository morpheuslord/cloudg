"""ASGI front door for the SDK and fastmcp HTTP flavors.

:class:`TokenAuthASGIMiddleware` (re-exported by :mod:`cloudg.mcp.server`)
gives those apps the native server's DNS-rebinding guard, bearer-token auth
and session binding. The SDK and fastmcp apps do not tell cloudg who created
a session, so the middleware watches their responses instead:
:class:`SessionRecorder` notes each session id an app hands out and
:class:`SessionBindings` remembers which principal it belongs to. Standard
library only.
"""

from __future__ import annotations

import json
from collections import OrderedDict
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qs, urlsplit

from cloudg.mcp.native._http_sessions import HTTPConfig
from cloudg.mcp.native.auth import PRINCIPAL_SCOPE_KEY, TokenAuth

__all__ = ["SessionBindings", "SessionRecorder", "TokenAuthASGIMiddleware"]


class SessionBindings:
    """Session id to owner map with a fixed size.

    Ids are kept in least recently used order. Past ``capacity`` the
    stalest id is dropped, and a dropped id is treated like one that was
    never issued, so its owner has to start a new session. The default
    capacity is the native server's session cap.
    """

    def __init__(self, capacity: int | None = None) -> None:
        self.capacity = HTTPConfig.max_sessions if capacity is None else capacity
        if self.capacity < 1:
            raise ValueError("the session binding map needs room for at least one session")
        self._owners: OrderedDict[str, str] = OrderedDict()

    def __len__(self) -> int:
        return len(self._owners)

    def __contains__(self, sid: object) -> bool:
        return sid in self._owners

    def bind(self, sid: str, owner: str) -> None:
        if self._owners.get(sid, owner) != owner:
            # never hand a bound id to someone else; nobody gets it now
            self._owners.pop(sid)
            return
        self._owners[sid] = owner
        self._owners.move_to_end(sid)
        while len(self._owners) > self.capacity:
            self._owners.popitem(last=False)

    def owns(self, sid: str, owner: str) -> bool:
        """True when ``sid`` is bound to ``owner``. Unknown and dropped ids
        belong to nobody."""
        if self._owners.get(sid) != owner:
            return False
        self._owners.move_to_end(sid)
        return True

    def forget(self, sid: str) -> None:
        self._owners.pop(sid, None)


class SessionRecorder:
    """An ASGI ``send`` that binds the session id one response hands out.

    Streamable HTTP sends it in the ``Mcp-Session-Id`` response header. The
    legacy HTTP+SSE transport sends it as ``?session_id=`` in the first
    ``endpoint`` event of the ``text/event-stream`` body. That session ends
    with the stream, so :meth:`finish` drops it again.
    """

    #: Bytes of an event stream read while looking for the endpoint event.
    SNIFF_LIMIT = 4096

    def __init__(
        self,
        bindings: SessionBindings,
        owner: str,
        method: str,
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        self.bindings = bindings
        self.owner = owner
        self.method = method.upper()
        self.send = send
        self.sse_session: str | None = None
        self._sniff: bytearray | None = None

    async def __call__(self, message: dict[str, Any]) -> None:
        kind = message.get("type")
        if kind == "http.response.start":
            self._on_start(message)
        elif kind == "http.response.body" and self._sniff is not None:
            self._on_body(bytes(message.get("body") or b""))
        await self.send(message)

    def finish(self) -> None:
        """The app is done with the request; a legacy SSE session ends here."""
        if self.sse_session:
            self.bindings.forget(self.sse_session)

    def _on_start(self, message: dict[str, Any]) -> None:
        headers = {
            bytes(k).lower(): bytes(v).decode("latin-1") for k, v in message.get("headers") or ()
        }
        if headers.get(b"content-type", "").lower().startswith("text/event-stream"):
            self._sniff = bytearray()
        sid = headers.get(b"mcp-session-id")
        if not sid or int(message.get("status", 200)) >= 400:
            return  # an error response hands out nothing
        if self.method == "DELETE":
            self.bindings.forget(sid)
        else:
            self.bindings.bind(sid, self.owner)

    def _on_body(self, chunk: bytes) -> None:
        """Read events until the first real one (comments are skipped)."""
        buffer = (bytes(self._sniff or b"") + chunk).replace(b"\r\n", b"\n")
        fields: dict[str, str] = {}
        while not fields:
            event, sep, buffer = buffer.partition(b"\n\n")
            if not sep:
                # wait for the rest of the event, but only up to a point
                self._sniff = bytearray(event) if len(event) <= self.SNIFF_LIMIT else None
                return
            fields = self._fields(event)
        self._sniff = None
        sid = self._endpoint_session(fields)
        if sid:
            self.sse_session = sid
            self.bindings.bind(sid, self.owner)

    @staticmethod
    def _fields(event: bytes) -> dict[str, str]:
        """The ``name: value`` fields of one event, without comment lines."""
        fields: dict[str, str] = {}
        for line in event.decode("utf-8", "replace").split("\n"):
            if line and not line.startswith(":"):
                name, _, value = line.partition(":")
                fields[name] = value[1:] if value.startswith(" ") else value
        return fields

    @staticmethod
    def _endpoint_session(fields: dict[str, str]) -> str | None:
        if fields.get("event") != "endpoint":
            return None
        values = parse_qs(urlsplit(fields.get("data", "")).query).get("session_id")
        return values[0] if values else None


class TokenAuthASGIMiddleware:
    """ASGI middleware for SDK / fastmcp HTTP apps: DNS-rebinding guard,
    bearer-token auth and session binding.

    ``guard`` (an :class:`~cloudg.mcp.native.http.OriginHostGuard`) rejects
    bad ``Host`` (421) and ``Origin`` (403) headers exactly like the native
    server. With ``auth``, a missing or unknown bearer token gets 401; on
    success the principal is stored in ``scope["cloudg.principal"]`` and
    ``scope["state"]["cloudg.principal"]``, where the adapters' default
    principal resolution finds it. Lifespan and non-HTTP scopes pass through.

    Session binding (with ``auth``): every session id the app hands out is
    bound to the caller's principal id, whether it comes in the
    ``Mcp-Session-Id`` header or in the ``endpoint`` event of the legacy
    HTTP+SSE stream. A request naming a session id, in that header or in a
    ``session_id`` query parameter, gets 404 unless the id is bound to the
    same principal. Unknown ids and ids dropped from the map (it holds the
    ``max_bound_sessions`` most recently used) count as not found, so the
    client starts a new session as the MCP spec says.
    """

    def __init__(
        self,
        app: Any,
        auth: TokenAuth | None,
        guard: Any = None,
        *,
        max_bound_sessions: int | None = None,
    ) -> None:
        self.app = app
        self.auth = auth
        self.guard = guard
        self.sessions = SessionBindings(max_bound_sessions)
        self.max_bound_sessions = self.sessions.capacity

    @staticmethod
    async def _reject(
        send: Any, status: int, message: str, extra: list[tuple[bytes, bytes]] | None = None
    ) -> None:
        body = json.dumps(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": message}}
        ).encode()
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode()),
            *(extra or []),
        ]
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    @staticmethod
    def _session_ids(scope: dict[str, Any], headers: dict[str, str]) -> list[str]:
        """Session ids a request names: the header and the legacy query parameter."""
        query = parse_qs(bytes(scope.get("query_string") or b"").decode("latin-1"))
        return [sid for sid in (headers.get("mcp-session-id"), *query.get("session_id", ())) if sid]

    def _screen(
        self, scope: dict[str, Any], headers: dict[str, str]
    ) -> tuple[tuple[Any, ...] | None, str]:
        """``(rejection to send or None, session owner)`` for one request."""
        if self.guard is not None:
            rejected = self.guard.check(headers.get("host"), headers.get("origin"))
            if rejected is not None:
                return rejected, ""
        if not self.auth:
            return None, ""
        principal = self.auth.authenticate(headers.get("authorization"))
        if principal is None and self.auth.required:
            challenge = [(b"www-authenticate", b'Bearer realm="cloudg-mcp"')]
            return (401, "Unauthorized", challenge), ""
        owner = ""
        if principal is not None:
            scope[PRINCIPAL_SCOPE_KEY] = principal
            scope.setdefault("state", {})[PRINCIPAL_SCOPE_KEY] = principal
            owner = principal.id
        if any(not self.sessions.owns(sid, owner) for sid in self._session_ids(scope, headers)):
            return (404, "Session not found"), owner
        return None, owner

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or not (self.auth or self.guard):
            await self.app(scope, receive, send)
            return
        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])
        }
        rejected, owner = self._screen(scope, headers)
        if rejected is not None:
            await self._reject(send, *rejected)
            return
        if not self.auth:
            await self.app(scope, receive, send)
            return
        recorder = SessionRecorder(self.sessions, owner, str(scope.get("method") or ""), send)
        try:
            await self.app(scope, receive, recorder)
        finally:
            recorder.finish()
