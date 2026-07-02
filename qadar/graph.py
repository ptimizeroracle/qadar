"""Qadar provenance graph — W3C PROV-inspired DAG over ToolCallEvents.

Nodes  = ToolCallEvent (keyed by event_id).
Edges  = two disjoint families on the SAME networkx.MultiDiGraph:
           causal   (wasInformedBy / parent→child)
           data_dep (used / wasDerivedFrom — explicit data-dependency)

MultiDiGraph is required because the same pair of nodes can have BOTH
a causal and a data-dep edge (parallel edges).

The graph is the heart of INV2: leakage evidence REQUIRES a data-dependency
path source→sink; causality alone is NOT leakage.

Design (Ousterhout deep module):
    The caller sees a tiny interface: add_event, add_causal_edge,
    add_datadep_edge, reachable_taints(node), path(a,b), has_event, nodes.
    Edge-type tagging, multi-edge handling, and bounded per-run isolation
    are hidden inside the module.
"""

from __future__ import annotations

import networkx as nx

from qadar.domain import ToolCallEvent

# Edge type constants — not exported; internal detail
_C = "causal"
_D = "data_dep"


class ProvenanceGraph:
    """Bounded per-run provenance graph over ToolCallEvents.

    Two edge families:
      causal   — parent_event_id / wasInformedBy (sequencing, NOT dataflow)
      data_dep — explicit data-dependency (taint propagation path)

    INV2: reachable_taints and path operate EXCLUSIVELY on data-dep edges.
    Pure causality never propagates taint.

    Uses a MultiDiGraph so the same (src, dst) pair can carry both edge types.

    Usage:
        g = ProvenanceGraph()
        g.add_event(ev)
        g.add_causal_edge("ev-001", "ev-002")
        g.add_datadep_edge("ev-001", "ev-003")
        g.reachable_taints("ev-001")   # → {"ev-003"} (data-dep only)
        g.path("ev-001", "ev-003")     # → ["ev-001", "ev-003"]
    """

    def __init__(self) -> None:
        self._g: nx.MultiDiGraph = nx.MultiDiGraph()

    # ------------------------------------------------------------------
    # Node and edge mutation
    # ------------------------------------------------------------------

    def add_event(self, event: ToolCallEvent) -> None:
        """Register a ToolCallEvent in the graph.

        Idempotent: adding the same event_id twice is a no-op.
        """
        if not self._g.has_node(event.event_id):
            self._g.add_node(event.event_id, event=event)

    def add_causal_edge(self, src_id: str, dst_id: str) -> None:
        """Add a causal (wasInformedBy) directed edge src→dst.

        Causal edges model parent→child sequencing.  They are NEVER
        traversed by reachable_taints or path — those are data-dep only.
        """
        self._g.add_edge(src_id, dst_id, edge_type=_C)

    def add_datadep_edge(self, src_id: str, dst_id: str) -> None:
        """Add a data-dependency (wasDerivedFrom) directed edge src→dst.

        These edges are the ONLY edges traversed by reachable_taints and path.
        They model explicit data flow — a later event consuming an earlier
        event's output value.
        """
        self._g.add_edge(src_id, dst_id, edge_type=_D)

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------

    def has_event(self, event_id: str) -> bool:
        """True IFF the event_id is registered in the graph."""
        return self._g.has_node(event_id)

    def nodes(self) -> set[str]:
        """Return the set of all event_ids in the graph."""
        return set(self._g.nodes())

    def has_causal_edge(self, src: str, dst: str) -> bool:
        """True IFF a causal edge src→dst exists.

        In a MultiDiGraph we iterate the parallel edges to check edge_type.
        """
        if not self._g.has_edge(src, dst):
            return False
        for _k, data in self._g[src][dst].items():
            if data.get("edge_type") == _C:
                return True
        return False

    def has_datadep_edge(self, src: str, dst: str) -> bool:
        """True IFF a data-dep edge src→dst exists."""
        if not self._g.has_edge(src, dst):
            return False
        for _k, data in self._g[src][dst].items():
            if data.get("edge_type") == _D:
                return True
        return False

    def reachable_taints(self, node: str) -> set[str]:
        """Return the set of node_ids reachable from `node` via data-dep edges ONLY.

        This is the INV2 enforcement point: pure-causal descendants are
        excluded.  A node can only be tainted if a chain of explicit data
        flow links it back to a taint source.

        Returns empty set if `node` is unknown (fail-closed per INV6).
        """
        if not self._g.has_node(node):
            return set()

        visited: set[str] = set()
        stack = [node]
        while stack:
            cur = stack.pop()
            # MultiDiGraph.out_edges returns (u, v, key, data) when keys=True
            for _u, _v, _key, data in self._g.out_edges(cur, keys=True, data=True):
                if data.get("edge_type") == _D:
                    nxt = _v
                    if nxt not in visited:
                        visited.add(nxt)
                        stack.append(nxt)
        return visited

    def path(self, src: str, dst: str) -> list[str] | None:
        """Return a data-dep-only shortest path from src to dst, or None.

        This is the evidence path for leakage findings — it's the chain
        of events that carried a taint from source to sink.

        Trivial case: src == dst returns [src].
        """
        if src == dst:
            if self._g.has_node(src):
                return [src]
            return None

        if not self._g.has_node(src) or not self._g.has_node(dst):
            return None

        # Build a simple DiGraph with only data-dep edges for pathfinding.
        # MultiDiGraph edges return (u, v, key, data) when data kwarg is used.
        data_edges: list[tuple[str, str]] = []
        for u, v, _k, etype in self._g.edges(keys=True, data="edge_type"):
            if etype == _D:
                data_edges.append((u, v))

        if not data_edges:
            return None

        sub = nx.DiGraph()
        sub.add_nodes_from(self._g.nodes())
        sub.add_edges_from(data_edges)

        try:
            return nx.shortest_path(sub, source=src, target=dst)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return None

    # ------------------------------------------------------------------
    # Introspection (for debugging / tests)
    # ------------------------------------------------------------------

    def __repr__(self) -> str:
        nn = self._g.number_of_nodes()
        ne = self._g.number_of_edges()
        return f"ProvenanceGraph(nodes={nn}, edges={ne})"
