"""Run the cloudg MCP layer as a standalone MCP server.

:func:`serve` (blocking) / :func:`serve_async` host a
:class:`~cloudg.mcp.layer.CloudGMCPLayer` over one of:

* ``stdio``: newline-delimited JSON-RPC on stdin/stdout (what desktop
  clients such as Claude Desktop / Claude Code / Cursor launch);
* ``http`` / ``streamable-http``: Streamable HTTP on ``/mcp``;
* ``sse``: Streamable HTTP plus the deprecated HTTP+SSE endpoints
  (``/sse`` + ``/messages/``) for old clients.

with one of these implementations (``flavor``):

* ``native``: the dependency-free server in :mod:`cloudg.mcp.native`;
* ``sdk``: the official ``mcp`` SDK's low-level server (1.x or 2.x) with
  uvicorn for HTTP;
* ``fastmcp``: the standalone ``fastmcp`` package;
* ``auto``: ``sdk`` when ``mcp`` is importable, otherwise ``native``.

Whatever the flavor: HTTP binds ``127.0.0.1`` by default, validates
``Origin`` / ``Host`` against loopback (DNS-rebinding protection), and
optional static bearer tokens (``auth_tokens=["TOKEN:role1,role2", ...]``)
map callers to principals with roles for the policy. Binding anything other
than loopback needs those tokens, or ``allow_unauthenticated=True``.

:func:`create_layer_from_options` builds a layer from CLI-style options
(a :class:`LayerBuildOptions`, or keywords with the same names) and is what
``cloudg mcp serve`` uses.
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterable, Mapping, Sequence

from cloudg.mcp.core import Capability, Registry
from cloudg.mcp.native.asgi import TokenAuthASGIMiddleware
from cloudg.mcp.native.auth import PrincipalResolver, TokenAuth

if TYPE_CHECKING:  # pragma: no cover
    from cloudg.mcp.layer import CloudGMCPLayer

logger = logging.getLogger("cloudg.mcp.server")

__all__ = [
    "FLAVORS",
    "LayerBuildOptions",
    "ServeOptions",
    "TRANSPORTS",
    "TokenAuthASGIMiddleware",
    "create_layer_from_options",
    "read_only_registry",
    "resolve_flavor",
    "serve",
    "validate_serve_options",
    "serve_async",
]

TRANSPORTS = ("stdio", "http", "streamable-http", "sse")
FLAVORS = ("auto", "native", "sdk", "fastmcp")
#: Capabilities a read-only deployment drops (in-memory workspace changes,
#: such as loading a dataset, stay allowed).
READ_ONLY_DENIED = frozenset({Capability.WRITE_FS, Capability.CLOUD_ACCESS, Capability.EXEC})


# ---------------------------------------------------------------------------
# Layer construction (CLI options)
# ---------------------------------------------------------------------------


def read_only_registry(registry: Registry) -> Registry:
    """Copy ``registry`` without tools that write files, call cloud APIs,
    run processes, or are marked destructive."""
    out = Registry()
    for spec in registry.tools.values():
        if spec.capabilities & READ_ONLY_DENIED or spec.annotations.destructive:
            continue
        out.add(spec)
    for other in (
        *registry.resources.values(),
        *registry.templates.values(),
        *registry.prompts.values(),
    ):
        out.add(other)
    return out


def _load_dataset(layer: "CloudGMCPLayer", spec: str) -> None:
    name, sep, path = spec.partition("=")
    if not sep:
        name, path = "", spec
    target = Path(path).expanduser()
    if not target.exists():
        raise FileNotFoundError(f"Dataset not found: {target}")
    ws = layer.workspace
    try:
        from cloudg.mcp.state import load_dataset_file  # type: ignore[attr-defined]
    except ImportError:
        load_dataset_file = None
    if load_dataset_file is not None and hasattr(ws, "add"):
        # Operator-supplied path: load it even if it lies outside the
        # workspace's allowed roots (those restrict what *tools* may open).
        base = (
            name
            or (target.parent.name if target.name == "inventory-map.json" else target.stem)
            or "dataset"
        )
        unique = ws.unique_name(base) if hasattr(ws, "unique_name") and not name else base
        ws.add(load_dataset_file(target.resolve(), unique))
    elif hasattr(ws, "load"):
        ws.load(str(target), name or None)
    else:  # pragma: no cover (stub workspace)
        raise RuntimeError("This workspace cannot load datasets")


def _resolve_config(config: Any, config_path: str | None) -> Any:
    if config is None and config_path:
        from cloudg.config import load_config

        return load_config(config_path)
    return config


def _middleware_stack(
    audit_log: str | Path | None,
    metrics: bool,
    max_concurrency: int | None,
    cache_ttl: float | None,
    extra: Sequence[Any],
) -> tuple[list[Any], Any, Any]:
    """``(stack, metrics middleware, cache middleware)`` for the CLI options."""
    from cloudg.mcp.middleware import (
        AuditLogMiddleware,
        CachingMiddleware,
        ConcurrencyLimitMiddleware,
        MetricsMiddleware,
    )

    stack: list[Any] = []
    if audit_log:
        stack.append(AuditLogMiddleware(audit_log))
    metrics_mw = MetricsMiddleware() if metrics else None
    if metrics_mw is not None:
        stack.append(metrics_mw)
    if max_concurrency:
        stack.append(ConcurrencyLimitMiddleware(max_concurrency))
    cache_mw = CachingMiddleware(ttl=cache_ttl) if cache_ttl else None
    if cache_mw is not None:
        stack.append(cache_mw)
    stack.extend(extra)
    return stack, metrics_mw, cache_mw


def _attach_middleware(layer: "CloudGMCPLayer", metrics_mw: Any, cache_mw: Any) -> None:
    from cloudg.mcp.middleware import register_metrics_resource

    if cache_mw is not None:
        cache_mw.attach(layer)
    if metrics_mw is not None and "cloudg://metrics" not in layer.registry.resources:
        try:
            register_metrics_resource(layer, metrics_mw)
        except Exception:  # pragma: no cover (registry is shared / frozen)
            logger.debug("could not register cloudg://metrics", exc_info=True)


def _select_registry(registry: Registry | None, read_only: bool) -> Registry:
    """The registry to serve: ``registry`` or the built-in catalog, minus
    the tools a read-only deployment drops."""
    if registry is None:
        from cloudg.mcp.catalog import default_registry

        registry = default_registry()
    return read_only_registry(registry) if read_only else registry


@dataclass(frozen=True)
class LayerBuildOptions:
    """Everything :func:`create_layer_from_options` takes, as one value.

    Attributes:
        config / config_path: cloudg configuration (or a ``config.yaml`` path).
        policy: Policy object, profile name, file path or dict.
        datasets: Files to preload, ``PATH`` or ``NAME=PATH``.
        prefix / include_categories / exclude_categories / include_tools /
            exclude_tools: Name prefix and catalog filters.
        read_only: Drop tools that write files, call cloud APIs, run
            scanners or are destructive.
        audit_log: JSONL audit file (see
            :class:`~cloudg.mcp.middleware.AuditLogMiddleware`).
        metrics: Count calls and expose ``cloudg://metrics``.
        cache_ttl: Cache read-only idempotent tool results for N seconds.
        max_concurrency: Cap concurrent tool calls.
        registry: Serve this registry instead of the built-in catalog.
        middleware: Extra middleware (innermost).
        default_timeout / workspace: Passed to the layer.
        layer_kwargs: Any other keyword for the layer.
    """

    config: Any = None
    config_path: str | None = None
    policy: Any = None
    datasets: Iterable[str] = ()
    prefix: str = ""
    include_categories: Iterable[str] | None = None
    exclude_categories: Iterable[str] | None = None
    include_tools: Iterable[str] | None = None
    exclude_tools: Iterable[str] | None = None
    read_only: bool = False
    audit_log: str | Path | None = None
    metrics: bool = True
    cache_ttl: float | None = None
    max_concurrency: int | None = None
    registry: Registry | None = None
    middleware: Sequence[Any] = ()
    default_timeout: float | None = 300.0
    workspace: Any = None
    layer_kwargs: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def build(
        cls, options: "LayerBuildOptions | None", kwargs: dict[str, Any]
    ) -> "LayerBuildOptions":
        """``options`` with ``kwargs`` applied. Keywords that are not option
        names go to the layer itself."""
        names = {f.name for f in dataclasses.fields(cls)} - {"layer_kwargs"}
        base = options or cls()
        extra = {k: v for k, v in kwargs.items() if k not in names}
        known = {k: v for k, v in kwargs.items() if k in names}
        return dataclasses.replace(base, **known, layer_kwargs={**base.layer_kwargs, **extra})

    def create_layer(self) -> "CloudGMCPLayer":
        """Build the layer these options describe."""
        from cloudg.mcp.layer import CloudGMCPLayer, LayerOptions

        registry = _select_registry(self.registry, self.read_only)
        stack, metrics_mw, cache_mw = _middleware_stack(
            self.audit_log, self.metrics, self.max_concurrency, self.cache_ttl, self.middleware
        )
        options = LayerOptions(
            workspace=self.workspace,
            policy=self.policy,
            registry=registry,
            include_categories=self.include_categories,
            exclude_categories=self.exclude_categories,
            include_tools=self.include_tools,
            exclude_tools=self.exclude_tools,
            prefix=self.prefix,
            middleware=stack,
            default_timeout=self.default_timeout,
        )
        config = _resolve_config(self.config, self.config_path)
        layer = CloudGMCPLayer(config, options=options, **self.layer_kwargs)
        _attach_middleware(layer, metrics_mw, cache_mw)
        for spec in self.datasets:
            _load_dataset(layer, spec)
        return layer


def create_layer_from_options(
    options: LayerBuildOptions | None = None, /, **kwargs: Any
) -> "CloudGMCPLayer":
    """Build a :class:`CloudGMCPLayer` from CLI-style options: a
    :class:`LayerBuildOptions`, keywords with its field names, or both
    (keywords win). Other keywords are passed to the layer."""
    if options is not None and not isinstance(options, LayerBuildOptions):
        raise TypeError("create_layer_from_options() takes a LayerBuildOptions or keywords")
    return LayerBuildOptions.build(options, kwargs).create_layer()


# ---------------------------------------------------------------------------
# Serving
# ---------------------------------------------------------------------------


@dataclass
class ServeOptions:
    """Every keyword argument of :func:`serve_async` / :func:`serve`.

    Attributes:
        flavor: ``auto`` | ``native`` | ``sdk`` | ``fastmcp``.
        host / port / path: HTTP bind address and endpoint.
        auth / auth_tokens: Bearer-token auth (``TokenAuth`` or
            ``["TOKEN:role,role[:id]", "env:VAR:role"]``).
        allowed_origins / allowed_hosts: DNS-rebinding allow-lists, enforced
            the same way by every flavor (see
            :class:`~cloudg.mcp.native.http.OriginHostGuard`).
        cors_origins: Origins granted CORS (native flavor only).
        json_response: Answer POSTs with plain JSON instead of SSE.
        stateless: Session-less Streamable HTTP.
        page_size: List page size (native flavor).
        principal_resolver: Custom ``fn(RequestInfo) -> Principal``.
        allow_unauthenticated: Serve HTTP on a non-loopback address without
            a bearer token (for example behind a proxy that does its own
            authentication). Off by default, and a warning is logged when on.
        log_level: Level of the ``cloudg`` logger (stderr).
        ready: Future resolved with the bound ``(host, port)`` once an HTTP
            server listens (native flavor), for tests and embedding.
    """

    flavor: str = "auto"
    host: str = "127.0.0.1"
    port: int = 8765
    path: str = "/mcp"
    # secrets: kept out of repr() so logging the options cannot leak them
    auth: TokenAuth | None = field(default=None, repr=False)
    auth_tokens: Iterable[str] | None = field(default=None, repr=False)
    allowed_origins: Sequence[str] | None = None
    allowed_hosts: Sequence[str] | None = None
    cors_origins: Sequence[str] = ()
    json_response: bool = False
    stateless: bool = False
    page_size: int = 100
    principal_resolver: PrincipalResolver | None = None
    allow_unauthenticated: bool = False
    log_level: str = "INFO"
    ready: "asyncio.Future[Any] | None" = None

    @classmethod
    def build(cls, options: "ServeOptions | None", kwargs: dict[str, Any]) -> "ServeOptions":
        """``options`` updated with ``kwargs``; unknown keywords raise
        :class:`TypeError` like a regular signature would."""
        unknown = sorted(set(kwargs) - {f.name for f in dataclasses.fields(cls)})
        if unknown:
            raise TypeError(
                f"serve_async() got unexpected keyword argument(s): {', '.join(unknown)}"
            )
        return dataclasses.replace(options or cls(), **kwargs)

    def validate(self, transport: str) -> str:
        """Check these options for ``transport`` with
        :func:`validate_serve_options` and return the resolved flavor."""
        auth = _token_auth(self.auth, self.auth_tokens)
        return validate_serve_options(
            self.flavor,
            transport,
            cors_origins=self.cors_origins,
            json_response=self.json_response,
            stateless=self.stateless,
            host=self.host,
            authenticated=auth is not None and auth.enforced,
            allow_unauthenticated=self.allow_unauthenticated,
        )


def resolve_flavor(flavor: str = "auto") -> str:
    if flavor not in FLAVORS:
        raise ValueError(f"Unknown flavor {flavor!r}; choose from {FLAVORS}")
    if flavor != "auto":
        return flavor
    from cloudg.mcp.native._shared import sdk_installed

    return "sdk" if sdk_installed() else "native"


_STDERR_HANDLER_FLAG = "_cloudg_mcp_stderr"


def _ensure_stderr_logging(level: str | int = "INFO") -> None:
    """Set the level of the ``cloudg`` logger and, only when no handler is
    configured anywhere (root or ``cloudg``), give ``cloudg`` a stderr handler.

    Root logging and handlers owned by the host application are left alone.
    On stdio the protocol stays safe regardless: the native and SDK stdio
    transports redirect file descriptor 1 to stderr while serving, so even a
    handler bound to ``sys.stdout`` cannot reach the protocol stream.
    """
    cloudg_logger = logging.getLogger("cloudg")
    if isinstance(level, str):
        level = logging.getLevelName(level.upper())
    cloudg_logger.setLevel(level)
    has_ours = any(getattr(h, _STDERR_HANDLER_FLAG, False) for h in cloudg_logger.handlers)
    if not has_ours and not logging.getLogger().handlers and not cloudg_logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        setattr(handler, _STDERR_HANDLER_FLAG, True)
        cloudg_logger.addHandler(handler)


def _token_auth(auth: TokenAuth | None, auth_tokens: Iterable[str] | None) -> TokenAuth | None:
    if auth is not None:
        return auth
    tokens = list(auth_tokens or ())
    return TokenAuth.from_specs(tokens) if tokens else None


def validate_serve_options(
    flavor: str,
    transport: str,
    *,
    cors_origins: Sequence[str] = (),
    json_response: bool = False,
    stateless: bool = False,
    host: str = "127.0.0.1",
    authenticated: bool = False,
    allow_unauthenticated: bool = False,
) -> str:
    """Resolve ``flavor`` and refuse option combinations a flavor cannot
    honour, instead of silently ignoring them. Returns the resolved flavor.

    For HTTP it also refuses an empty ``host`` and a non-loopback ``host``
    without ``authenticated`` (a bearer token is enforced), unless
    ``allow_unauthenticated`` is set. This applies to every flavor.

    Raises:
        ValueError: with a message naming the option and the alternatives.
    """
    if transport not in TRANSPORTS:
        raise ValueError(f"Unknown transport {transport!r}; choose from {TRANSPORTS}")
    resolved = resolve_flavor(flavor)
    if transport == "stdio":
        return resolved
    _check_http_bind(host, authenticated, allow_unauthenticated)
    if cors_origins and resolved != "native":
        raise ValueError(
            "--cors-origin is only supported by the native flavor (use --flavor native)"
        )
    if resolved == "fastmcp" and transport == "sse" and (json_response or stateless):
        raise ValueError(
            "--json-response / --stateless apply to Streamable HTTP; the fastmcp "
            "flavor cannot combine them with --transport sse"
        )
    return resolved


def _check_http_bind(host: str, authenticated: bool, allow_unauthenticated: bool) -> None:
    """Refuse an HTTP bind that would put every tool on the network
    without a bearer token."""
    from cloudg.mcp.native._http_io import is_loopback

    if not (host or "").strip():
        raise ValueError(
            "--host is empty, which binds every interface; use 0.0.0.0 to bind all "
            "interfaces, or 127.0.0.1 for this machine only"
        )
    if authenticated or allow_unauthenticated or is_loopback(host):
        return
    raise ValueError(
        f"refusing to serve on {host} without authentication: anyone who can reach it "
        "could call every cloudg tool. Set --auth-token (or $CLOUDG_MCP_AUTH_TOKENS), "
        "bind 127.0.0.1, or pass --allow-unauthenticated if something in front of the "
        "server already authenticates callers"
    )


def serve(layer: "CloudGMCPLayer", transport: str = "stdio", **kwargs: Any) -> None:
    """Blocking wrapper around :func:`serve_async` (Ctrl+C stops it)."""
    try:
        asyncio.run(serve_async(layer, transport, **kwargs))
    except KeyboardInterrupt:  # pragma: no cover (interactive)
        logger.info("MCP server stopped (interrupted)")


async def serve_async(
    layer: "CloudGMCPLayer",
    transport: str = "stdio",
    *,
    options: ServeOptions | None = None,
    **kwargs: Any,
) -> None:
    """Serve ``layer`` until the transport closes (stdio EOF) or cancelled.

    ``transport`` is ``stdio`` | ``http`` | ``streamable-http`` | ``sse``.
    The other settings are the fields of :class:`ServeOptions`, passed as
    ``options=`` or as keywords (``flavor``, ``host``, ``port``, ``path``,
    ``auth``, ``auth_tokens``, ``allowed_origins``, ``allowed_hosts``,
    ``cors_origins``, ``json_response``, ``stateless``, ``page_size``,
    ``principal_resolver``, ``allow_unauthenticated``, ``log_level``,
    ``ready``).

    HTTP on an address other than loopback needs ``auth`` / ``auth_tokens``
    or ``allow_unauthenticated=True``; otherwise :class:`ValueError` is
    raised before anything binds.

    ``Origin`` is always validated: loopback origins are accepted by default,
    and same-origin requests when the ``Host`` header is validated. ``Host``
    is restricted to loopback names on a loopback bind; on any other bind it
    is only checked when ``allowed_hosts`` is given.
    """
    opts = ServeOptions.build(options, kwargs)
    opts = dataclasses.replace(opts, auth=_token_auth(opts.auth, opts.auth_tokens))
    opts = dataclasses.replace(opts, flavor=opts.validate(transport))
    _ensure_stderr_logging(opts.log_level)
    if transport == "stdio" and opts.auth:
        logger.info("auth tokens are ignored on stdio (the local user launched the server)")
    serve_fn = {"native": _serve_native, "sdk": _serve_sdk}.get(opts.flavor, _serve_fastmcp)
    try:
        await serve_fn(layer, transport, opts)
    finally:
        _save_vault(layer)


def _save_vault(layer: "CloudGMCPLayer") -> None:
    """Persist pseudonyms issued during the session (policies with a vault
    path); atexit covers interpreter exits that skip this."""
    save = getattr(layer.policy, "save_vault", None)
    if save is None:
        return
    try:
        saved = save()
        if saved:
            logger.info("pseudonym vault saved to %s", saved)
    except Exception:
        logger.warning("could not save the pseudonym vault", exc_info=True)


async def _serve_native(layer: "CloudGMCPLayer", transport: str, opts: ServeOptions) -> None:
    from cloudg.mcp.native import HTTPConfig, NativeHTTPServer, NativeMCPServer, run_stdio_async

    server = NativeMCPServer(
        layer, page_size=opts.page_size, principal_resolver=opts.principal_resolver
    )
    if transport == "stdio":
        await run_stdio_async(server)
        return
    config = HTTPConfig(
        host=opts.host,
        port=opts.port,
        path=opts.path,
        auth=opts.auth,
        allowed_origins=_listed(opts.allowed_origins),
        allowed_hosts=_listed(opts.allowed_hosts),
        cors_origins=list(opts.cors_origins),
        json_response=opts.json_response,
        stateless=opts.stateless,
        enable_sse=transport == "sse",
    )
    http = NativeHTTPServer(server, config)
    bound = await http.start()
    print(f"cloudg MCP server (native, {transport}) listening on {http.url}", file=sys.stderr)
    if opts.ready is not None and not opts.ready.done():
        opts.ready.set_result(bound)
    await http.serve_forever()


def _listed(values: Sequence[str] | None) -> list[str] | None:
    return list(values) if values is not None else None


# -- SDK flavor ---------------------------------------------------------------


def _security_settings() -> Any:
    """SDK transport-security settings with its DNS-rebinding check turned off.

    The SDK can only check Host and Origin together, so on a non-loopback
    bind it would have to drop the Origin check as well. cloudg instead runs
    its own :class:`~cloudg.mcp.native.http.OriginHostGuard` in front of the
    SDK app (same rules as the native server), so the SDK check is redundant.
    """
    try:
        from mcp.server.transport_security import TransportSecuritySettings
    except ImportError:  # mcp < 1.10
        return None
    return TransportSecuritySettings(enable_dns_rebinding_protection=False)


def _sdk_major() -> int:
    from cloudg.mcp.adapters._common import major_version

    return major_version("mcp") or 1


async def _sdk_stdio(server: Any, major: int) -> None:
    from mcp.server.stdio import stdio_server

    if major >= 2:  # 2.x stdio_server() diverts fd 1 to stderr itself
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())
        return
    import io

    import anyio

    from cloudg.mcp.native.stdio import protected_stdout

    with protected_stdout() as proto_out:
        text = io.TextIOWrapper(proto_out, encoding="utf-8", line_buffering=True)
        async with stdio_server(stdout=anyio.wrap_file(text)) as (read, write):
            await server.run(read, write, server.create_initialization_options())


def _sdk_v1_app(server: Any, opts: ServeOptions, security: Any, routes: list[Any]) -> Any:
    """Starlette app hosting an mcp 1.x Streamable HTTP session manager."""
    from contextlib import asynccontextmanager

    from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
    from starlette.applications import Starlette
    from starlette.routing import Route

    manager = StreamableHTTPSessionManager(
        app=server,
        json_response=opts.json_response,
        stateless=opts.stateless,
        security_settings=security,
    )

    async def handle(scope: Any, receive: Any, send: Any) -> None:
        await manager.handle_request(scope, receive, send)

    @asynccontextmanager
    async def lifespan(_: Any) -> Any:
        async with manager.run():
            yield

    endpoint = Route(opts.path, endpoint=_asgi_endpoint(handle), methods=["GET", "POST", "DELETE"])
    return Starlette(routes=[*routes, endpoint], lifespan=lifespan)


def _sse_routes(server: Any, security: Any) -> list[Any]:
    """The deprecated HTTP+SSE endpoints (``/sse`` + ``/messages/``)."""
    from mcp.server.sse import SseServerTransport
    from starlette.routing import Mount, Route

    sse = SseServerTransport("/messages/", security_settings=security)

    async def sse_endpoint(scope: Any, receive: Any, send: Any) -> None:
        async with sse.connect_sse(scope, receive, send) as (read, write):
            await server.run(read, write, server.create_initialization_options())

    return [
        Route("/sse", endpoint=_asgi_endpoint(sse_endpoint), methods=["GET"]),
        Mount("/messages/", app=sse.handle_post_message),
    ]


async def _serve_sdk(layer: "CloudGMCPLayer", transport: str, opts: ServeOptions) -> None:
    from cloudg.mcp.adapters import build_server

    server = build_server(layer, "lowlevel", principal_resolver=opts.principal_resolver)
    major = _sdk_major()
    if transport == "stdio":
        await _sdk_stdio(server, major)
        return
    security = _security_settings()
    routes = _sse_routes(server, security) if transport == "sse" else []
    if major >= 2:
        app = server.streamable_http_app(
            streamable_http_path=opts.path,
            json_response=opts.json_response,
            stateless_http=opts.stateless,
            transport_security=security,
            host=opts.host,
        )
        app.router.routes[:0] = routes
    else:
        app = _sdk_v1_app(server, opts, security, routes)
    print(
        f"cloudg MCP server (mcp SDK {major}.x, {transport}) listening on "
        f"http://{opts.host}:{opts.port}{opts.path}",
        file=sys.stderr,
    )
    await _run_uvicorn(app, opts)


async def _run_uvicorn(app: Any, opts: ServeOptions) -> None:
    """Serve an SDK / fastmcp ASGI app behind the cloudg guard and auth,
    with the native server's connection, keep-alive and header caps."""
    import inspect

    import uvicorn

    from cloudg.mcp.native.http import MAX_HEADER_BYTES, HTTPConfig, warn_unauthenticated_bind

    warn_unauthenticated_bind(opts.host, opts.auth)
    guard = _guard(opts.host, opts.allowed_origins, opts.allowed_hosts)
    caps = HTTPConfig()
    asgi = TokenAuthASGIMiddleware(app, opts.auth, guard, max_bound_sessions=caps.max_sessions)
    accepted = inspect.signature(uvicorn.Config).parameters
    keep_alive = accepted.get("timeout_keep_alive")
    limits = {
        "limit_concurrency": caps.max_connections,
        # never looser than uvicorn's own idle keep-alive default
        "timeout_keep_alive": min(
            int(caps.header_timeout), getattr(keep_alive, "default", caps.header_timeout)
        ),
        "h11_max_incomplete_event_size": MAX_HEADER_BYTES,
    }
    config = uvicorn.Config(
        asgi,
        host=opts.host,
        port=opts.port,
        log_level=opts.log_level.lower(),
        lifespan="on",
        **{name: value for name, value in limits.items() if name in accepted},
    )
    await uvicorn.Server(config).serve()


def _asgi_endpoint(fn: Any) -> Any:
    """Wrap a raw ASGI callable so Starlette's ``Route`` treats it as an app
    (not a request/response function)."""

    class _App:
        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            await fn(scope, receive, send)

    return _App()


# -- fastmcp flavor -------------------------------------------------------------


def _fastmcp_http_kwargs(server: Any, transport: str, opts: ServeOptions) -> dict[str, Any]:
    import inspect

    kind = "sse" if transport == "sse" else "http"
    accepted = set(inspect.signature(server.http_app).parameters)
    kwargs: dict[str, Any] = {"transport": kind}
    if kind == "http":
        kwargs["path"] = opts.path
        for name, value in (
            ("json_response", opts.json_response),
            ("stateless_http", opts.stateless),
        ):
            if value:
                if name not in accepted:  # pragma: no cover (all known fastmcp accept them)
                    raise ValueError(f"this fastmcp version cannot serve {name}")
                kwargs[name] = value
    if "host_origin_protection" in accepted:
        # the cloudg guard enforces Host / Origin, identically to the other
        # flavors; fastmcp's own check would double-filter
        kwargs["host_origin_protection"] = False
    return kwargs


async def _serve_fastmcp(layer: "CloudGMCPLayer", transport: str, opts: ServeOptions) -> None:
    from cloudg.mcp.adapters import build_server

    server = build_server(layer, "fastmcp", principal_resolver=opts.principal_resolver)
    if transport == "stdio":
        try:
            await server.run_async(transport="stdio", show_banner=False)
        except TypeError:  # older fastmcp without show_banner
            await server.run_async(transport="stdio")
        return
    app = server.http_app(**_fastmcp_http_kwargs(server, transport, opts))
    print(
        f"cloudg MCP server (fastmcp, {transport}) listening on "
        f"http://{opts.host}:{opts.port}{opts.path}",
        file=sys.stderr,
    )
    await _run_uvicorn(app, opts)


def _guard(host: str, allowed_origins: Any, allowed_hosts: Any) -> Any:
    from cloudg.mcp.native.http import OriginHostGuard

    return OriginHostGuard(host, allowed_origins, allowed_hosts)
