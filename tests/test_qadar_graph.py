"""Tests for qadar.graph — ProvenanceGraph.

Each test starts with the specific regression it catches (TDD discipline:
no test is written without an articulated failure mode).

INV2 is the core property: reachable_taints must return ONLY data-dep-connected
nodes, never pure-causal descendants.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from qadar.domain import ToolCallEvent

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _ev(
    event_id: str,
    run_id: str = "run-001",
    parent_event_id: str | None = None,
    tool: str = "tool.default",
) -> ToolCallEvent:
    """Create a minimal ToolCallEvent for graph tests."""
    return ToolCallEvent(
        event_id=event_id,
        run_id=run_id,
        parent_event_id=parent_event_id,
        ts=datetime.now(timezone.utc),
        tool=tool,
    )


# ---------------------------------------------------------------------------
# Unit tests — ProvenanceGraph
# ---------------------------------------------------------------------------


@pytest.fixture
def graph():
    """Fresh ProvenanceGraph per test — independent, no shared state."""
    from qadar.graph import ProvenanceGraph

    return ProvenanceGraph()


# --- Basic node/edge CRUD ---


def test_add_event_stores_node(graph):
    """Regression: add_event must store the node so it appears in the graph.

    A silent no-op in add_event would cause downstream reachability queries
    to always return empty — a silent fail-open that under-taints everything.
    """
    ev = _ev("ev-001")
    graph.add_event(ev)

    # Node is present
    assert graph.has_event("ev-001")


def test_add_event_idempotent(graph):
    """Regression: adding the same event_id twice must not crash or duplicate.

    If the graph created duplicate nodes, reachability queries would break
    (networkx treats duplicate nodes differently depending on internal state).
    """
    ev = _ev("ev-001")
    graph.add_event(ev)
    graph.add_event(ev)  # must not raise

    assert graph.has_event("ev-001")
    assert len(graph.nodes()) == 1  # no duplicate


def test_add_causal_edge_creates_directed_edge(graph):
    """Regression: causal edges must be directed (wasInformedBy direction).

    An undirected causal edge would permit backward traversal — a parent
    "tainted by" its child, which is absurd and would cause INV2 violations.
    """
    graph.add_event(_ev("ev-001"))
    graph.add_event(_ev("ev-002"))
    graph.add_causal_edge("ev-001", "ev-002")

    # Directed: ev-001 → ev-002
    assert graph.has_causal_edge("ev-001", "ev-002")
    # Reverse must NOT exist
    assert not graph.has_causal_edge("ev-002", "ev-001")


def test_add_datadep_edge_creates_directed_edge(graph):
    """Regression: data-dep edges must be directed too.

    Data flows one way — a later event consumes an earlier event's output.
    """
    graph.add_event(_ev("ev-001"))
    graph.add_event(_ev("ev-002"))
    graph.add_datadep_edge("ev-001", "ev-002")

    assert graph.has_datadep_edge("ev-001", "ev-002")
    assert not graph.has_datadep_edge("ev-002", "ev-001")


def test_causal_vs_datadep_edges_distinct(graph):
    """Regression: both edge types must use distinct attributes so they
    are never conflated.  If they shared the same tag, reachable_taints
    would traverse causal edges and violate INV2.
    """
    graph.add_event(_ev("ev-001"))
    graph.add_event(_ev("ev-002"))
    graph.add_causal_edge("ev-001", "ev-002")
    graph.add_datadep_edge("ev-001", "ev-002")  # both types between same nodes

    # Each edge type must be queryable independently
    assert graph.has_causal_edge("ev-001", "ev-002")
    assert graph.has_datadep_edge("ev-001", "ev-002")

    # Causal edge alone must NOT appear as a data-dep edge
    graph2 = type(graph)()
    graph2.add_event(_ev("ev-001"))
    graph2.add_event(_ev("ev-002"))
    graph2.add_causal_edge("ev-001", "ev-002")
    assert graph2.has_causal_edge("ev-001", "ev-002")
    assert not graph2.has_datadep_edge("ev-001", "ev-002")


# --- reachable_taints (INV2 — data-dep only) ---


def test_reachable_taints_data_dep_only(graph):
    """Regression (INV2): a node that is ONLY a causal descendant (parent→child
    without any data-dep edge) must NOT appear in reachable_taints.

    This is the core INV2 invariant — pure causality must not propagate taint.
    Catching this bug: if reachable_taints used all outgoing edges instead of
    only data-dep edges, it would false-flag every causal descendant.
    """
    ev_a = _ev("ev-a")
    ev_b = _ev("ev-b", parent_event_id="ev-a")  # B is causally after A
    ev_c = _ev("ev-c", parent_event_id="ev-b")  # C is causally after B

    graph.add_event(ev_a)
    graph.add_event(ev_b)
    graph.add_event(ev_c)

    # Add causal edges (wasInformedBy)
    graph.add_causal_edge("ev-a", "ev-b")
    graph.add_causal_edge("ev-b", "ev-c")

    # NO data-dep edges anywhere — A has no data flowing to B or C.

    # reachable_taints from ev-a via data-dep only → empty (no data-dep edges exist)
    reachable = graph.reachable_taints("ev-a")
    assert reachable == set(), (
        f"reachable_taints returned {reachable} with no data-dep edges; "
        f"causal descendants must not appear"
    )


def test_reachable_taints_mixed_path(graph):
    """Regression: in a mixed graph with BOTH causal and data-dep edges,
    reachable_taints must follow ONLY data-dep edges, skipping causal-only hops.

    Graph:
        ev-a  --data_dep-->  ev-b  --causal-->  ev-c  --data_dep-->  ev-d

    reachable_taints(ev-a) → {ev-b} only, because ev-b→ev-c is causal-only
    and must NOT be traversed.
    """
    for eid in ("ev-a", "ev-b", "ev-c", "ev-d"):
        graph.add_event(_ev(eid))

    graph.add_datadep_edge("ev-a", "ev-b")
    graph.add_causal_edge("ev-b", "ev-c")   # causal-only hop — barrier
    graph.add_datadep_edge("ev-c", "ev-d")  # data-dep after the barrier

    reachable = graph.reachable_taints("ev-a")
    assert reachable == {"ev-b"}, (
        f"reachable_taints returned {reachable}; expected {{'ev-b'}} because "
        f"ev-b→ev-c is causal-only — must not be traversed"
    )


def test_reachable_taints_multidata_dep_chain(graph):
    """Regression: a multi-hop data-dep chain must traverse all hops.

    ev-a --data_dep--> ev-b --data_dep--> ev-c

    reachable_taints(ev-a) → {ev-b, ev-c}
    """
    for eid in ("ev-a", "ev-b", "ev-c"):
        graph.add_event(_ev(eid))

    graph.add_datadep_edge("ev-a", "ev-b")
    graph.add_datadep_edge("ev-b", "ev-c")

    reachable = graph.reachable_taints("ev-a")
    assert reachable == {"ev-b", "ev-c"}


def test_reachable_taints_unknown_node(graph):
    """Regression: querying an unknown node must not crash (INV6 fail-closed).

    A crash would be non-deterministic depending on internal state, violating INV4.
    """
    # No nodes at all — query must return empty set, not raise
    reachable = graph.reachable_taints("nonexistent")
    assert reachable == set()


def test_reachable_taints_self_not_included(graph):
    """Regression: a node's own reachable_taints should not include itself
    unless there's a self-loop data-dep edge (which would be pathological).

    If self were included, taint-propagation would see "node tainted" at its
    origin before any data-dep edge exists — a tautological false positive.
    """
    graph.add_event(_ev("ev-a"))
    reachable = graph.reachable_taints("ev-a")
    assert "ev-a" not in reachable


# --- path (data-dep path for evidence) ---


def test_path_data_dep(graph):
    """Regression: path(a,b) must return the data-dep path when one exists.

    This is the evidence path for leakage findings — if it returned None
    when a data-dep path exists, we'd silently drop CONFIRMED findings.
    """
    for eid in ("ev-a", "ev-b", "ev-c"):
        graph.add_event(_ev(eid))
    graph.add_datadep_edge("ev-a", "ev-b")
    graph.add_datadep_edge("ev-b", "ev-c")

    p = graph.path("ev-a", "ev-c")
    assert p is not None
    assert p == ["ev-a", "ev-b", "ev-c"]


def test_path_no_connection(graph):
    """Regression: path() must return None when no data-dep path exists."""
    graph.add_event(_ev("ev-a"))
    graph.add_event(_ev("ev-z"))
    # No edge between them
    assert graph.path("ev-a", "ev-z") is None


def test_path_causal_only_no_data_dep_path(graph):
    """Regression (INV2): a causal-only chain must NOT produce a data-dep path.

    If path() traversed causal edges, the evidence path in a finding would
    falsely claim data-dep flow where none existed.
    """
    for eid in ("ev-a", "ev-b", "ev-c"):
        graph.add_event(_ev(eid))
    graph.add_causal_edge("ev-a", "ev-b")
    graph.add_causal_edge("ev-b", "ev-c")
    # ZERO data-dep edges

    assert graph.path("ev-a", "ev-c") is None


def test_path_mixed_causal_only_path(graph):
    """Regression: in a mixed graph where ONLY a causal path exists (no data-dep
    path), path() must return None.

        ev-a --causal--> ev-b --data_dep--> ev-c
        path(ev-a, ev-c) → None  (the first hop is causal, can't cross it)
    """
    for eid in ("ev-a", "ev-b", "ev-c"):
        graph.add_event(_ev(eid))
    graph.add_causal_edge("ev-a", "ev-b")
    graph.add_datadep_edge("ev-b", "ev-c")

    assert graph.path("ev-a", "ev-c") is None


def test_path_same_node(graph):
    """Regression: path(a, a) should return [a] (trivial path)."""
    graph.add_event(_ev("ev-a"))
    p = graph.path("ev-a", "ev-a")
    assert p == ["ev-a"]


# --- Bounded per-run state ---


def test_graph_per_instance_isolation():
    """Regression: two ProvenanceGraph instances must have fully independent
    state.  Leaking state between runs would cause cross-session taint
    contamination — a catastrophic false-positive generator.
    """
    from qadar.graph import ProvenanceGraph

    g1 = ProvenanceGraph()
    g2 = ProvenanceGraph()

    g1.add_event(_ev("ev-001", run_id="run-001"))
    g2.add_event(_ev("ev-002", run_id="run-002"))

    assert g1.has_event("ev-001")
    assert not g1.has_event("ev-002")
    assert g2.has_event("ev-002")
    assert not g2.has_event("ev-001")


def test_nodes_returns_all_event_ids(graph):
    """Regression: nodes() must return the set of all event_ids currently in the graph."""
    for eid in ("ev-a", "ev-b", "ev-c"):
        graph.add_event(_ev(eid))
    assert graph.nodes() == {"ev-a", "ev-b", "ev-c"}


# ---------------------------------------------------------------------------
# Property tests (hypothesis) — INV2 core property
# ---------------------------------------------------------------------------


def _random_dag_edges(nodes: list[str], rng, p: float = 0.3):
    """Generate random causal and data-dep edge sets over `nodes`.

    Nodes are ordered left-to-right; edges only go forward (DAG).
    Returns (causal_edges, datadep_edges) as list-of-tuples.
    """
    causal = []
    datadep = []
    for i, src in enumerate(nodes):
        for j in range(i + 1, len(nodes)):
            dst = nodes[j]
            if rng.random() < p:
                causal.append((src, dst))
            if rng.random() < p:
                datadep.append((src, dst))
    return causal, datadep


def test_property_reachable_taints_only_data_dep():
    """Property (INV2): reachable_taints(node) must be a subset of nodes
    reachable via data-dep edges — never include nodes reachable by
    causal edges alone.

    We build a random DAG with BOTH causal and data-dep edges, then for
    each node verify that every node in reachable_taints is reachable
    via a data-dep-only path.

    Regression: if reachable_taints traverses causal edges, this property
    fails for any graph where a causal-only leaf exists downstream of a
    data-dep node.
    """
    import random

    from qadar.graph import ProvenanceGraph

    # Deterministic seed so the property test is reproducible
    rng = random.Random(42)

    nodes = [f"ev-{i:03d}" for i in range(20)]

    causal, datadep = _random_dag_edges(nodes, rng, p=0.25)

    g = ProvenanceGraph()
    for n in nodes:
        g.add_event(_ev(n))
    for src, dst in causal:
        g.add_causal_edge(src, dst)
    for src, dst in datadep:
        g.add_datadep_edge(src, dst)

    # For each node, compute data-dep-only reachability by hand
    def _data_dep_closure(start):
        """BFS over data-dep edges only."""
        seen = set()
        stack = [start]
        while stack:
            cur = stack.pop()
            for s, d in datadep:
                if s == cur and d not in seen:
                    seen.add(d)
                    stack.append(d)
        return seen

    for n in nodes:
        expected = _data_dep_closure(n)
        actual = g.reachable_taints(n)
        assert actual == expected, (
            f"reachable_taints({n}) = {actual}; expected {expected}\n"
            f"causal edges: {causal}\n"
            f"datadep edges: {datadep}"
        )


def test_property_path_matches_reachability():
    """Property: if reachable_taints(a) contains b, then path(a,b) must
    return a non-None path.  Conversely, if path(a,b) returns a path,
    then b must be in reachable_taints(a).

    Regression: inconsistency between reachable_taints and path would
    mean the evidence path is broken — you'd have a finding claiming
    reachability but no path to cite.
    """
    import random

    from qadar.graph import ProvenanceGraph

    rng = random.Random(99)
    nodes = [f"ev-{i:03d}" for i in range(15)]
    causal, datadep = _random_dag_edges(nodes, rng, p=0.3)

    g = ProvenanceGraph()
    for n in nodes:
        g.add_event(_ev(n))
    for src, dst in causal:
        g.add_causal_edge(src, dst)
    for src, dst in datadep:
        g.add_datadep_edge(src, dst)

    for a in nodes:
        reachable = g.reachable_taints(a)
        for b in nodes:
            path = g.path(a, b)
            if b in reachable:
                assert path is not None, (
                    f"path({a},{b}) is None but {b} ∈ reachable_taints({a})"
                )
            else:
                # If not reachable, path must be None
                # Exception: a == b (trivial path always exists)
                if a != b:
                    assert path is None, (
                        f"path({a},{b}) = {path} but {b} ∉ reachable_taints({a})"
                    )
