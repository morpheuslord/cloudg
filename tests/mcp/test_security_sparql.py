"""SPARQL cost limits: killable workers, slot caps and their release.

No test waits for a real deadline. Deadlines are set to zero or a mocked
``evaluate`` blocks on an Event, so every test finishes in milliseconds.
The one smoke test that runs a real runaway query is capped at 0.25 s.
"""

from __future__ import annotations

import asyncio
import os
import threading
import time

import pytest
from rdflib import Graph, Literal, URIRef

from cloudg.mcp.catalog import _sparql
from cloudg.mcp.catalog._sparql import RUNNER, SparqlRunner, prepare_readonly
from cloudg.mcp.context import Principal
from cloudg.mcp.core import InvalidArgumentsError, MCPLayerError, RateLimitedError

# The runner forks on purpose; pytest's worker threads make CPython warn.
pytestmark = pytest.mark.filterwarnings("ignore:.*use of fork\\(\\) may lead to deadlocks")

CARTESIAN = "SELECT * WHERE { ?a ?b ?c . ?d ?e ?f . ?g ?h ?i } ORDER BY ?a ?d ?g"
EX = "http://example.test/"


@pytest.fixture
def graph(sample_dataset) -> Graph:
    return sample_dataset.ontology().graph


@pytest.fixture
def forks(monkeypatch) -> list[int]:
    """Pids of the workers forked during the test."""
    real_fork, pids = os.fork, []

    def spy() -> int:
        pid = real_fork()
        if pid:
            pids.append(pid)
        return pid

    monkeypatch.setattr(os, "fork", spy)
    return pids


@pytest.fixture
def gate(monkeypatch):
    """Makes ``evaluate`` block until the test opens the gate; ``started``
    is set once a query holds its slot. In-thread only."""
    started, release = threading.Event(), threading.Event()

    def blocking(*_args):
        started.set()
        assert release.wait(5), "test never opened the gate"
        return {"query_type": "SelectQuery", "rows": [], "returned": 0, "truncated": False}

    monkeypatch.setattr(SparqlRunner, "evaluate", staticmethod(blocking))
    return started, release


def _patch_evaluate(monkeypatch, fn) -> None:
    monkeypatch.setattr(SparqlRunner, "evaluate", staticmethod(fn))


def _assert_reaped(pids: list[int]) -> None:
    assert pids, "no worker was forked"
    for pid in pids:
        with pytest.raises(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)


def _graph_with(*literals: str) -> Graph:
    g = Graph()
    for i, text in enumerate(literals):
        g.add((URIRef(f"{EX}s{i}"), URIRef(f"{EX}name"), Literal(text)))
    return g


# ---------------------------------------------------------------------------
# Good paths: normal queries are unchanged, forked or not
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("isolate", [True, False])
def test_select_ask_construct_with_limit(graph, isolate):
    runner = SparqlRunner(isolate=isolate)
    q = prepare_readonly("SELECT ?s ?n WHERE { ?s cmp:hasName ?n } ORDER BY ?n LIMIT 3")
    out = runner.run(graph, q, 100, True, "alice")
    assert out["returned"] == 3 and not out["truncated"]
    assert out["variable_kinds"] == {"s": "uri", "n": "literal"}
    assert out["rows"][0]["s"].startswith("cmr:")
    out = runner.run(graph, prepare_readonly("ASK { ?s a cm:RelationalDatabase }"), 5, True)
    assert out["answer"] is True and out["rows"] == []
    q = prepare_readonly("CONSTRUCT { ?s cmp:hasName ?n } WHERE { ?s cmp:hasName ?n } LIMIT 2")
    out = runner.run(graph, q, 100, False)
    assert out["returned"] == 2 and out["rows"][0]["subject"].startswith("https://")
    assert runner.running == 0


async def test_tool_still_answers_through_the_layer(call, forks):
    out = await call(
        "sparql_query", query="SELECT ?s WHERE { ?s cmp:hasName ?n } LIMIT 4", limit=10
    )
    assert out["returned"] == 4 and out["dataset"] == "sample"
    _assert_reaped(forks)
    assert RUNNER.running == 0


def test_row_cap_still_stops_a_lazy_cartesian_select(graph, forks):
    q = prepare_readonly("SELECT * WHERE { ?a ?b ?c . ?d ?e ?f . ?g ?h ?i }")
    out = SparqlRunner(isolate=True).run(graph, q, 5, True)
    assert out["returned"] == 5 and out["truncated"] and "LIMIT" in out["hint"]
    _assert_reaped(forks)


def test_unicode_literals_survive_the_worker():
    texts = ["café ☕", "東京 データ", "emoji 🧪🔥", "rtl שלום", 'quote " and \\ slash']
    q = prepare_readonly(f"SELECT ?n WHERE {{ ?s <{EX}name> ?n }} ORDER BY ?n")
    out = SparqlRunner(isolate=True).run(_graph_with(*texts), q, 100, True)
    assert sorted(r["n"] for r in out["rows"]) == sorted(texts)
    q = prepare_readonly(f'ASK {{ ?s <{EX}name> "東京 データ" }}')
    assert SparqlRunner(isolate=True).run(_graph_with(*texts), q, 1, True)["answer"] is True


@pytest.mark.parametrize("isolate", [True, False])
def test_empty_graph(isolate):
    runner, g = SparqlRunner(isolate=isolate), Graph()
    out = runner.run(g, prepare_readonly("SELECT ?s WHERE { ?s ?p ?o } ORDER BY ?s"), 10, True)
    assert out["rows"] == [] and out["returned"] == 0 and not out["truncated"]
    assert runner.run(g, prepare_readonly("ASK { ?s ?p ?o }"), 10, True)["answer"] is False
    q = prepare_readonly("CONSTRUCT { ?s ?p ?o } WHERE { ?s ?p ?o }")
    assert runner.run(g, q, 10, True)["rows"] == []


def test_reply_larger_than_a_pipe_buffer():
    big = _graph_with(*(f"{i:04d}-" + "x" * 300 for i in range(1000)))
    q = prepare_readonly(f"SELECT ?s ?n WHERE {{ ?s <{EX}name> ?n }}")
    out = SparqlRunner(isolate=True).run(big, q, 1000, False)
    assert out["returned"] == 1000 and len(out["rows"][0]["n"]) == 305


# ---------------------------------------------------------------------------
# Runaway queries: the worker is killed and the slot comes back
# ---------------------------------------------------------------------------


def test_worker_past_the_deadline_is_killed(graph, monkeypatch, forks):
    monkeypatch.setattr(_sparql, "QUERY_DEADLINE_S", 0.0)
    monkeypatch.setattr(_sparql, "KILL_GRACE_S", 0.0)
    _patch_evaluate(monkeypatch, lambda *_a: threading.Event().wait())  # never returns
    runner = SparqlRunner(isolate=True)
    with pytest.raises(MCPLayerError, match="cancelled"):
        runner.run(graph, prepare_readonly(CARTESIAN), 5, True, "alice")
    _assert_reaped(forks)
    assert runner.running == 0


def test_smoke_real_runaway_order_by_is_killed_fast(graph, monkeypatch, forks):
    """A real cartesian ORDER BY (about 1.7e9 rows) stopped at 0.2 s."""
    monkeypatch.setattr(_sparql, "QUERY_DEADLINE_S", 0.2)
    monkeypatch.setattr(_sparql, "KILL_GRACE_S", 0.05)
    runner = SparqlRunner(isolate=True)
    t0 = time.monotonic()
    with pytest.raises(MCPLayerError, match="cancelled"):
        runner.run(graph, prepare_readonly(CARTESIAN), 5, True)
    assert time.monotonic() - t0 < 0.9
    _assert_reaped(forks)
    assert runner.running == 0


async def test_runaway_query_through_the_layer(call, monkeypatch, forks):
    monkeypatch.setattr(_sparql, "QUERY_DEADLINE_S", 0.0)
    monkeypatch.setattr(_sparql, "KILL_GRACE_S", 0.0)
    _patch_evaluate(monkeypatch, lambda *_a: threading.Event().wait())
    msg = await call.error("sparql_query", query=CARTESIAN)
    assert "cancelled" in msg and "LIMIT" in msg
    _assert_reaped(forks)
    assert RUNNER.running == 0


def test_worker_that_dies_without_a_reply(graph, monkeypatch, forks):
    _patch_evaluate(monkeypatch, lambda *_a: os._exit(3))
    runner = SparqlRunner(isolate=True)
    with pytest.raises(MCPLayerError, match="memory cap"):
        runner.run(graph, prepare_readonly("SELECT ?s WHERE { ?s ?p ?o }"), 5, True)
    _assert_reaped(forks)
    assert runner.running == 0


def test_worker_out_of_memory(graph, monkeypatch):
    def oom(*_a):
        raise MemoryError

    _patch_evaluate(monkeypatch, oom)
    with pytest.raises(MCPLayerError, match="MiB of memory"):
        SparqlRunner(isolate=True).run(graph, prepare_readonly("ASK { ?s ?p ?o }"), 5, True)


def test_worker_error_text_stays_in_the_log(graph, monkeypatch, caplog):
    def boom(*_a):
        raise ValueError("arn:aws:iam::123456789012:role/secret")

    _patch_evaluate(monkeypatch, boom)
    runner = SparqlRunner(isolate=True)
    with pytest.raises(MCPLayerError) as err:
        runner.run(graph, prepare_readonly("ASK { ?s ?p ?o }"), 5, True, "alice")
    assert "ValueError" in err.value.message and "arn:" not in err.value.message
    assert "arn:aws" in caplog.text
    assert runner.running == 0


def test_fork_failure_frees_the_slot_and_the_pipe(graph, monkeypatch):
    def no_fork() -> int:
        raise OSError(11, "Resource temporarily unavailable")

    monkeypatch.setattr(os, "fork", no_fork)
    before = len(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else None
    runner = SparqlRunner(isolate=True)
    with pytest.raises(OSError):
        runner.run(graph, prepare_readonly("ASK { ?s ?p ?o }"), 5, True)
    if before is not None:
        assert len(os.listdir("/proc/self/fd")) == before
    assert runner.running == 0


def test_falls_back_to_a_thread_without_fork(monkeypatch, graph):
    monkeypatch.delattr(os, "fork")
    runner = SparqlRunner()
    assert runner.isolate is False
    assert runner.run(graph, prepare_readonly("ASK { ?s ?p ?o }"), 5, True)["answer"] is True


def test_deadline_fits_inside_the_tool_timeout(layer):
    timeout = layer.registry.tools["sparql_query"].timeout_seconds
    assert _sparql.QUERY_DEADLINE_S + _sparql.KILL_GRACE_S < timeout
    assert _sparql.MAX_QUERIES_PER_PRINCIPAL <= _sparql.MAX_CONCURRENT_QUERIES


# ---------------------------------------------------------------------------
# Slots: caps, per-principal limit and release on every exit path
# ---------------------------------------------------------------------------


def _hold(runner: SparqlRunner, g: Graph, owner: str) -> threading.Thread:
    q = prepare_readonly("ASK { ?s ?p ?o }")
    t = threading.Thread(target=runner.run, args=(g, q, 5, True, owner))
    t.start()
    return t


def test_calls_over_the_server_cap_are_busy(graph, gate):
    started, release = gate
    runner, q = SparqlRunner(isolate=False), prepare_readonly("ASK { ?s ?p ?o }")
    holders = []
    for owner in ("alice", "bob"):
        started.clear()
        holders.append(_hold(runner, graph, owner))
        assert started.wait(5)
    assert runner.running == 2
    with pytest.raises(RateLimitedError, match="already running on this server"):
        runner.run(graph, q, 5, True, "carol")
    release.set()
    for t in holders:
        t.join(5)
    assert runner.running == 0
    assert runner.run(graph, q, 5, True, "carol")["query_type"] == "SelectQuery"


def test_one_principal_cannot_hold_two_slots(graph, gate):
    started, release = gate
    runner, q = SparqlRunner(isolate=False), prepare_readonly("ASK { ?s ?p ?o }")
    holder = _hold(runner, graph, "alice")
    assert started.wait(5)
    with pytest.raises(RateLimitedError, match="you already have a query running"):
        runner.run(graph, q, 5, True, "alice")
    assert runner.running == 1  # the rejected call did not take or free a slot
    release.set()
    holder.join(5)
    assert runner.running == 0


def test_another_principal_still_gets_a_slot(graph, gate):
    started, release = gate
    runner = SparqlRunner(isolate=False)
    first = _hold(runner, graph, "alice")
    assert started.wait(5)
    started.clear()
    second = _hold(runner, graph, "bob")
    assert started.wait(5) and runner.running == 2
    release.set()
    first.join(5)
    second.join(5)
    assert runner.running == 0


async def test_busy_error_through_the_layer(layer, gate, monkeypatch):
    started, release = gate
    monkeypatch.setattr(RUNNER, "isolate", False)
    args = {"query": "ASK { ?s ?p ?o }"}
    first = asyncio.create_task(layer.call_tool("sparql_query", args, principal=Principal("a")))
    assert await asyncio.to_thread(started.wait, 5)
    res = await layer.call_tool("sparql_query", args, principal=Principal("a"))
    assert res.is_error and "SPARQL busy" in res.content[0].text
    assert res.meta["cloudg/error_code"] == RateLimitedError.code
    release.set()
    assert not (await first).is_error
    assert RUNNER.running == 0


@pytest.mark.parametrize("isolate", [True, False])
@pytest.mark.parametrize("exc", [RuntimeError("boom"), TimeoutError(), KeyError("x")])
def test_slot_freed_after_an_exception(graph, monkeypatch, isolate, exc):
    def fail(*_a):
        raise exc

    _patch_evaluate(monkeypatch, fail)
    monkeypatch.setattr(_sparql, "MAX_CONCURRENT_QUERIES", 1)
    runner, q = SparqlRunner(isolate=isolate), prepare_readonly("ASK { ?s ?p ?o }")
    for _ in range(3):  # a leaked slot would make the second round busy
        with pytest.raises((MCPLayerError, type(exc))):
            runner.run(graph, q, 5, True, "alice")
        assert runner.running == 0


async def test_slot_freed_after_a_tool_timeout(call, monkeypatch):
    def timed_out(*_a):
        raise asyncio.TimeoutError

    monkeypatch.setattr(RUNNER, "isolate", False)
    _patch_evaluate(monkeypatch, timed_out)
    msg = await call.error("sparql_query", query="ASK { ?s ?p ?o }")
    assert "timed out" in msg
    assert RUNNER.running == 0


def test_release_never_goes_negative():
    runner = SparqlRunner(isolate=False)
    runner._release("nobody")
    runner._release("")
    assert runner.running == 0


# ---------------------------------------------------------------------------
# Vetting still runs first and never takes a slot
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "query,needle",
    [
        ("INSERT DATA { cmr:x cmp:hasName 'x' }", "read-only"),
        ("PREFIX a: <http://a/> # c\n WITH <http://g> DELETE { ?s ?p ?o } WHERE {}", "read-only"),
        ("SELECT ?s WHERE { ?s ?p ?o ", "parse error"),
        ("SELECT ?s WHERE { ?s ?p 'unterminated }", "parse error"),
        ("\u0000﻿ SELECT", "parse error"),
        ("SELECT ?s WHERE { SERVICE <http://x/> { ?s ?p ?o } }", "SERVICE"),
    ],
)
async def test_bad_queries_get_a_clean_error_and_no_slot(call, monkeypatch, query, needle):
    monkeypatch.setattr(_sparql, "MAX_CONCURRENT_QUERIES", 0)  # any run would be busy
    msg = await call.error("sparql_query", query=query)
    assert needle in msg and "busy" not in msg
    with pytest.raises(InvalidArgumentsError):
        prepare_readonly(query)
