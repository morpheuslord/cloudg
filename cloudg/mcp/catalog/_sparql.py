"""Read-only SPARQL for the ontology tools: query vetting, bounded result
collection and a runner that can stop a query.

Vetting refuses SPARQL UPDATE, FROM / FROM NAMED and SERVICE before the
query reaches rdflib. The UPDATE check is a linear scan of the query's
prologue (no backtracking regular expression), so a hostile query string
cannot stall it.

Result collection is bounded: rows are read one at a time and the read
stops at ``limit`` rows or when the deadline passes. rdflib evaluates
SELECT patterns lazily, so a query whose pattern multiplies out (a
cartesian product of unrelated triple patterns) stops after the first
``limit`` rows instead of enumerating every combination.

Clauses that need the whole solution set first (ORDER BY, GROUP BY,
aggregates, DISTINCT over a large set) and CONSTRUCT / DESCRIBE do all
their work before the first row, so the row deadline never gets a chance
to fire. :class:`SparqlRunner` covers those: each query runs in a forked
worker that is killed at the deadline, and only a few queries may run at
once.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import select
import signal
import threading
import time
from typing import Any, Callable, Iterable, NoReturn

from cloudg.mcp.core import InvalidArgumentsError, MCPLayerError, RateLimitedError

logger = logging.getLogger(__name__)

QUERY_DEADLINE_S = 60.0
"""Seconds a query may run. Rows stop streaming here, and a worker still
busy with an eager query (ORDER BY, GROUP BY, CONSTRUCT) is killed
:data:`KILL_GRACE_S` later. Keep the sum under the tool's 120 s timeout."""

KILL_GRACE_S = 2.0
"""Extra seconds a worker gets after the deadline to send back the rows it
already has before it is killed."""

MAX_CONCURRENT_QUERIES = 2
"""SPARQL queries that may run at the same time in this server process.
A call over the cap fails at once with a busy error rather than queueing."""

MAX_QUERIES_PER_PRINCIPAL = 1
"""SPARQL queries one principal (by id) may have running at the same time."""

WORKER_MEMORY_HEADROOM = 1 << 30
"""Bytes of address space a worker may allocate on top of what it inherited
from the server (Linux only). A query past it fails with a memory error
instead of pushing the host into swap."""

_FORBIDDEN_NODES = {"ServiceGraphPattern"}
_COMMENT = re.compile(r"#[^\n]*")
_UPDATE_KEYWORDS = frozenset(
    {"INSERT", "DELETE", "LOAD", "CLEAR", "DROP", "CREATE", "ADD", "MOVE", "COPY", "WITH"}
)
_PROLOGUE_KEYWORDS = frozenset({"PREFIX", "BASE"})


def namespaces() -> dict[str, Any]:
    from rdflib.namespace import OWL, RDF, RDFS, XSD

    from cloudg.graph.ontology import CM, CMP, CMR

    return {"cm": CM, "cmr": CMR, "cmp": CMP, "rdf": RDF, "rdfs": RDFS, "owl": OWL, "xsd": XSD}


def compact(term: Any) -> str:
    s = str(term)
    for prefix, ns in namespaces().items():
        if s.startswith(str(ns)):
            return f"{prefix}:{s[len(str(ns)) :]}"
    return s


def _skip_space(text: str, i: int) -> int:
    while i < len(text) and text[i].isspace():
        i += 1
    return i


def _word_end(text: str, i: int) -> int:
    while i < len(text) and text[i].isalpha():
        i += 1
    return i


def first_keyword(text: str) -> str:
    """The first keyword after the PREFIX / BASE prologue, upper-cased.

    Each PREFIX / BASE declaration is skipped up to the ``>`` that closes
    its IRI. The scan only moves forward, so it is linear in the length of
    ``text``."""
    i = 0
    while True:
        i = _skip_space(text, i)
        end = _word_end(text, i)
        word = text[i:end].upper()
        if word not in _PROLOGUE_KEYWORDS:
            return word
        close = text.find(">", end)
        if close < 0:
            return ""
        i = close + 1


def _walk(node: Any) -> Any:
    from rdflib.plugins.sparql.parserutils import CompValue

    if isinstance(node, CompValue):
        yield node.name
        for v in node.values():
            yield from _walk(v)
    elif isinstance(node, (list, tuple)):
        for v in node:
            yield from _walk(v)


def _literal_end(query: str, start: int, unterminated: set[str]) -> int:
    """End of the string literal opening at ``start``, or -1 when none
    does. ``unterminated`` remembers the quote forms already known to have
    no closing quote further on, so no stretch of the query is scanned
    twice for the same form."""
    quote = query[start]
    triple = quote * 3
    if query.startswith(triple, start) and triple not in unterminated:
        close = query.find(triple, start + 3)
        if close >= 0:
            return close + 3
        unterminated.add(triple)
    if quote in unterminated:
        return -1
    pos = start + 1
    while pos < len(query):
        char = query[pos]
        if char == "\\":
            pos += 2
        elif char == quote:
            return pos + 1
        else:
            pos += 1
    unterminated.add(quote)
    return -1


def _blank_strings(query: str) -> str:
    """``query`` with every SPARQL string literal (``"..."``, ``'...'`` and
    their triple-quoted forms) replaced by ``""``, in linear time. A regular
    expression doing the same backtracks quadratically on a query full of
    unterminated quotes."""
    out: list[str] = []
    pos = 0
    unterminated: set[str] = set()
    while pos < len(query):
        end = _literal_end(query, pos, unterminated) if query[pos] in "\"'" else -1
        if end < 0:
            out.append(query[pos])
            pos += 1
        else:
            out.append('""')
            pos = end
    return "".join(out)


def prepare_readonly(query: str) -> Any:
    """Parse a SPARQL query and refuse anything that is not a local,
    read-only SELECT / ASK / CONSTRUCT / DESCRIBE."""
    from rdflib.plugins.sparql import prepareQuery

    stripped = _COMMENT.sub(" ", _blank_strings(query))
    if first_keyword(stripped) in _UPDATE_KEYWORDS:
        raise InvalidArgumentsError(
            "Only read-only queries are allowed (SELECT, ASK, "
            "CONSTRUCT, DESCRIBE); SPARQL UPDATE is rejected."
        )
    try:
        prepared = prepareQuery(query, initNs=namespaces())
    except Exception as exc:  # rdflib raises pyparsing / ValueError / custom errors
        msg = str(exc).splitlines()[0][:300]
        raise InvalidArgumentsError(
            f"SPARQL parse error: {msg}. Only SELECT / ASK / CONSTRUCT / DESCRIBE are allowed; "
            "prefixes cm:, cmr:, cmp:, rdf:, rdfs:, owl:, xsd: are predefined."
        ) from None
    algebra = prepared.algebra
    if algebra.get("datasetClause"):
        raise InvalidArgumentsError(
            "FROM / FROM NAMED clauses are not allowed (they would load "
            "external data). Query the dataset's graph directly."
        )
    if _FORBIDDEN_NODES & set(_walk(algebra)):
        raise InvalidArgumentsError(
            "SERVICE (federated queries to remote endpoints) is not allowed."
        )
    return prepared


def collect(
    rows: Iterable[Any],
    limit: int,
    convert: Callable[[Any], dict[str, Any]],
    deadline: float,
) -> tuple[list[dict[str, Any]], bool, bool]:
    """Read at most ``limit`` converted rows before ``deadline``
    (``time.monotonic()``). Returns (rows, truncated, timed_out)."""
    out: list[dict[str, Any]] = []
    for row in rows:
        if len(out) >= limit:
            return out, True, False
        if time.monotonic() > deadline:
            return out, True, True
        out.append(convert(row))
    return out, False, False


def _kind(val: Any) -> str:
    from rdflib import BNode, Literal

    if isinstance(val, Literal):
        return "literal"
    if isinstance(val, BNode):
        return "bnode"
    return "uri"


class SparqlRunner:
    """Runs vetted queries a few at a time, each in a worker process that is
    killed at the deadline.

    A Python thread cannot be stopped from outside, so an eager query run in
    one keeps a CPU busy long after the tool call has returned "timed out".
    A forked child shares the server's graph copy-on-write (nothing to
    serialise, about 0.1 s to fork with a 590k-triple graph loaded) and can
    be killed. Where ``os.fork`` is missing (Windows) the query runs in the
    calling thread, still held to the slot limits and the row deadline.
    """

    def __init__(self, isolate: bool | None = None) -> None:
        self.isolate = hasattr(os, "fork") if isolate is None else isolate
        self._lock = threading.Lock()
        self._running: dict[str, int] = {}

    @property
    def running(self) -> int:
        """Queries holding a slot right now."""
        with self._lock:
            return sum(self._running.values())

    def run(
        self, g: Any, prepared: Any, limit: int, compact_uris: bool, owner: str = ""
    ) -> dict[str, Any]:
        """Run a vetted query for ``owner`` (a principal id) with the row cap
        and deadline from the module docstring. Raises RateLimitedError when
        no slot is free; the slot is always given back."""
        self._acquire(owner)
        try:
            job = (g, prepared, limit, compact_uris, time.monotonic() + QUERY_DEADLINE_S)
            return self._run_forked(job) if self.isolate else self.evaluate(*job)
        finally:
            self._release(owner)

    def _acquire(self, owner: str) -> None:
        with self._lock:
            if self._running.get(owner, 0) >= MAX_QUERIES_PER_PRINCIPAL:
                raise RateLimitedError(
                    "SPARQL busy: you already have a query running "
                    f"(limit {MAX_QUERIES_PER_PRINCIPAL} per caller). Wait for it to finish."
                )
            if sum(self._running.values()) >= MAX_CONCURRENT_QUERIES:
                raise RateLimitedError(
                    f"SPARQL busy: {MAX_CONCURRENT_QUERIES} queries are already running "
                    "on this server. Try again when one finishes."
                )
            self._running[owner] = self._running.get(owner, 0) + 1

    def _release(self, owner: str) -> None:
        with self._lock:
            left = self._running.get(owner, 0) - 1
            if left > 0:
                self._running[owner] = left
            else:
                self._running.pop(owner, None)

    @staticmethod
    def evaluate(
        g: Any, prepared: Any, limit: int, compact_uris: bool, deadline: float
    ) -> dict[str, Any]:
        """Execute a vetted query and read at most ``limit`` rows before
        ``deadline`` (``time.monotonic()``). Runs in the worker."""
        res = g.query(prepared)
        qtype = prepared.algebra.name
        if qtype == "AskQuery":
            return {
                "query_type": qtype,
                "answer": bool(res.askAnswer),
                "rows": [],
                "returned": 0,
                "truncated": False,
            }
        fmt = compact if compact_uris else str
        kinds: dict[str, str] = {}
        if qtype == "SelectQuery":
            names = [str(v) for v in res.vars]

            def convert(row: Any) -> dict[str, Any]:
                for name, val in zip(names, row):
                    if val is not None:
                        kinds.setdefault(name, _kind(val))
                return {n: (fmt(v) if v is not None else None) for n, v in zip(names, row)}

            rows, truncated, timed_out = collect(res, limit, convert, deadline)
        else:  # CONSTRUCT / DESCRIBE -> triples
            kinds = {"subject": "uri", "predicate": "uri", "object": "term"}
            rows, truncated, timed_out = collect(
                res,
                limit,
                lambda t: {"subject": fmt(t[0]), "predicate": fmt(t[1]), "object": fmt(t[2])},
                deadline,
            )
        out: dict[str, Any] = {
            "query_type": qtype,
            "rows": rows,
            "returned": len(rows),
            "truncated": truncated,
            "variable_kinds": kinds,
        }
        if timed_out:
            out["hint"] = f"Stopped after {QUERY_DEADLINE_S:g}s. Narrow the patterns or add LIMIT."
        elif truncated:
            out["hint"] = "More rows exist: add LIMIT / OFFSET to the query or raise limit."
        return out

    def _run_forked(self, job: tuple[Any, ...]) -> dict[str, Any]:
        """Fork a worker for ``job``, wait for its JSON reply until the
        deadline plus :data:`KILL_GRACE_S`, then kill and reap it."""
        read_fd, write_fd = os.pipe()
        try:
            pid = os.fork()
        except OSError:
            os.close(read_fd)
            os.close(write_fd)
            raise
        if pid == 0:
            os.close(read_fd)
            self._child(write_fd, job)
        os.close(write_fd)
        try:
            reply = self._read_reply(read_fd, job[-1] + KILL_GRACE_S)
        finally:
            os.close(read_fd)
            self._reap(pid)
        return self._unpack(reply)

    def _child(self, fd: int, job: tuple[Any, ...]) -> NoReturn:
        """Worker body: evaluate, write one JSON reply, exit without running
        the server's atexit hooks or flushing its stdio buffers (the stdio
        transport would see the same bytes twice)."""
        status = 1
        try:
            self._prepare_child(job[-1])
            try:
                reply: dict[str, Any] = {"ok": self.evaluate(*job)}
            except Exception as exc:  # reported to the parent, never raised here
                reply = {"error": type(exc).__name__, "message": str(exc)[:300]}
            with os.fdopen(fd, "wb") as fh:
                fh.write(json.dumps(reply).encode())
            status = 0
        finally:
            os._exit(status)

    @staticmethod
    def _prepare_child(deadline: float) -> None:
        """Detach the worker from the server's signal handling, make it die
        on its own if the server is gone at the deadline, and cap its memory."""
        signal.set_wakeup_fd(-1)
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
            signal.signal(sig, signal.SIG_DFL)
        signal.alarm(math.ceil(max(deadline - time.monotonic(), 0) + KILL_GRACE_S) + 1)
        try:
            import resource

            with open("/proc/self/statm", encoding="ascii") as fh:
                size = int(fh.read().split()[0]) * os.sysconf("SC_PAGE_SIZE")
            hard = resource.getrlimit(resource.RLIMIT_AS)[1]
            soft = size + WORKER_MEMORY_HEADROOM
            if hard != resource.RLIM_INFINITY:
                soft = min(soft, hard)
            resource.setrlimit(resource.RLIMIT_AS, (soft, hard))
        except (ImportError, OSError, ValueError):
            pass  # no /proc (macOS): run without the cap

    @staticmethod
    def _read_reply(fd: int, deadline: float) -> bytes | None:
        """Everything the worker writes before it exits, or None when the
        deadline passes first. ``poll`` rather than ``select`` because the
        server may hold more than 1024 file descriptors."""
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        chunks: list[bytes] = []
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or not poller.poll(left * 1000):
                return None
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)

    @staticmethod
    def _reap(pid: int) -> None:
        """Kill the worker (a no-op once it has exited) and collect it."""
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass  # someone else reaped it

    @staticmethod
    def _unpack(reply: bytes | None) -> dict[str, Any]:
        """The worker's result, or an MCP error the caller can act on."""
        if reply is None:
            raise MCPLayerError(
                f"SPARQL query stopped after {QUERY_DEADLINE_S:g}s and was cancelled. "
                "ORDER BY, GROUP BY, DISTINCT and CONSTRUCT work through every match "
                "before the first row: narrow the patterns or add LIMIT."
            )
        if not reply:
            raise MCPLayerError(
                "SPARQL worker stopped without a result, most likely at its memory cap. "
                "Narrow the patterns or add LIMIT."
            )
        data = json.loads(reply)
        if "ok" in data:
            return data["ok"]
        logger.warning("SPARQL worker failed: %s: %s", data["error"], data["message"])
        if data["error"] == "MemoryError":
            raise MCPLayerError(
                f"SPARQL query needed more than {WORKER_MEMORY_HEADROOM >> 20} MiB of memory. "
                "Narrow the patterns or add LIMIT."
            )
        raise MCPLayerError(f"SPARQL query failed ({data['error']}); see the server log.")


RUNNER = SparqlRunner()
"""The process-wide runner; its slots are shared by every caller."""
