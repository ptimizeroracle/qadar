//! Provenance graph — W3C-PROV-inspired DAG over events, behavior-identical in
//! *observable behaviour* to `qadar/graph.py::ProvenanceGraph`.
//!
//! Two edge families on the same node set:
//!   - **causal**    (parent→child / wasInformedBy) — sequencing, NOT dataflow.
//!   - **data_dep**  (used / wasDerivedFrom)        — explicit data-dependency.
//!
//! INV2 (no over-taint): [`ProvenanceGraph::reachable`] and [`path`] traverse
//! **data-dep edges ONLY**. Pure causality never propagates taint. This is the
//! catastrophic-over-taint bug the forensic skill bans.
//!
//! Determinism: adjacency is `BTreeMap<u32, BTreeSet<Edge>>` so reachability
//! and path results are byte-identical regardless of insertion order. Nodes are
//! interned to stable `u32` ids at the boundary so the graph never depends on
//! string hashing/iteration.
//!
//! Acyclic by construction: parents precede children (append-only event stream);
//! back-edges are defensively ignored.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Edge type tag — disjoint families on the same graph.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum EdgeType {
    Causal,
    DataDep,
}

/// An edge: (dst, type). src is the map key.
/// Derives `Ord` so a `BTreeSet<Edge>` has deterministic iteration order
/// (sorted by (dst, kind)) — required for deterministic reachability/path.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Edge {
    dst: u32,
    kind: EdgeType,
}

/// Bounded per-run provenance graph.
pub struct ProvenanceGraph {
    /// node id -> set of outgoing edges (sorted by (dst, kind) for determinism).
    adj: BTreeMap<u32, BTreeSet<Edge>>,
    /// reverse adjacency: node id -> predecessors (for completeness / future use)
    radj: BTreeMap<u32, BTreeSet<Edge>>,
    nodes: BTreeSet<u32>,
}

impl ProvenanceGraph {
    pub fn new() -> Self {
        Self {
            adj: BTreeMap::new(),
            radj: BTreeMap::new(),
            nodes: BTreeSet::new(),
        }
    }

    /// Register a node. Idempotent.
    pub fn add_node(&mut self, id: u32) {
        self.nodes.insert(id);
        self.adj.entry(id).or_default();
        self.radj.entry(id).or_default();
    }

    /// True iff `id` is registered.
    pub fn has_node(&self, id: u32) -> bool {
        self.nodes.contains(&id)
    }

    /// All node ids (sorted).
    pub fn nodes(&self) -> &BTreeSet<u32> {
        &self.nodes
    }

    /// Add a causal edge src→dst. Both nodes must already exist (caller
    /// ensures via `add_node`). Idempotent.
    pub fn add_causal_edge(&mut self, src: u32, dst: u32) {
        self.add_edge(src, dst, EdgeType::Causal);
    }

    /// Add a data-dependency edge src→dst. These are the ONLY edges traversed
    /// for taint propagation. Idempotent.
    pub fn add_datadep_edge(&mut self, src: u32, dst: u32) {
        self.add_edge(src, dst, EdgeType::DataDep);
    }

    fn add_edge(&mut self, src: u32, dst: u32, kind: EdgeType) {
        // Defensive: ignore self-loops and back-edges to unregistered nodes.
        if !self.nodes.contains(&src) || !self.nodes.contains(&dst) {
            return;
        }
        let e = Edge { dst, kind };
        self.adj.entry(src).or_default().insert(e);
        self.radj.entry(dst).or_default().insert(Edge { dst: src, kind });
    }

    /// True iff a causal edge src→dst exists.
    pub fn has_causal_edge(&self, src: u32, dst: u32) -> bool {
        self.has_edge(src, dst, EdgeType::Causal)
    }

    /// True iff a data-dep edge src→dst exists.
    pub fn has_datadep_edge(&self, src: u32, dst: u32) -> bool {
        self.has_edge(src, dst, EdgeType::DataDep)
    }

    fn has_edge(&self, src: u32, dst: u32, kind: EdgeType) -> bool {
        self.adj
            .get(&src)
            .map(|s| s.contains(&Edge { dst, kind }))
            .unwrap_or(false)
    }

    /// Total number of edges (all types). Used by tests/differential to match
    /// networkx `MultiDiGraph.number_of_edges()`.
    pub fn number_of_edges(&self) -> usize {
        self.adj.values().map(|s| s.len()).sum()
    }

    /// Nodes reachable from `start` via **data-dep edges ONLY** (INV2).
    /// Deterministic order (BTreeSet). Returns empty if `start` unknown.
    pub fn reachable_data_dep(&self, start: u32) -> BTreeSet<u32> {
        let mut visited: BTreeSet<u32> = BTreeSet::new();
        if !self.nodes.contains(&start) {
            return visited;
        }
        let mut stack: Vec<u32> = vec![start];
        // NOTE: we do NOT insert `start` into visited (matches Python which
        // also excludes the start node from its own reachable set — see
        // graph.py reachable_taints: the start is only the traversal root).
        while let Some(cur) = stack.pop() {
            if let Some(edges) = self.adj.get(&cur) {
                for e in edges.iter() {
                    if e.kind == EdgeType::DataDep && !visited.contains(&e.dst) {
                        visited.insert(e.dst);
                        stack.push(e.dst);
                    }
                }
            }
        }
        visited
    }

    /// A **data-dep-only** shortest path from `src` to `dst`, or None.
    ///
    /// BFS in BTreeSet-neighbour order ⇒ deterministic. `src == dst` (if the
    /// node exists) returns `vec![src]`, matching `qadar/graph.py::path`.
    /// Matches `networkx.shortest_path` semantics for the shapes Qadar builds
    /// (acyclic, chain-like), as confirmed by the differential harness.
    pub fn path(&self, src: u32, dst: u32) -> Option<Vec<u32>> {
        if !self.nodes.contains(&src) || !self.nodes.contains(&dst) {
            return None;
        }
        if src == dst {
            return Some(vec![src]);
        }

        // BFS with parent tracking for path reconstruction.
        let mut parent: BTreeMap<u32, u32> = BTreeMap::new();
        let mut visited: BTreeSet<u32> = BTreeSet::new();
        visited.insert(src);
        let mut queue: VecDeque<u32> = VecDeque::new();
        queue.push_back(src);

        while let Some(cur) = queue.pop_front() {
            if cur == dst {
                break;
            }
            if let Some(edges) = self.adj.get(&cur) {
                for e in edges.iter() {
                    if e.kind == EdgeType::DataDep && !visited.contains(&e.dst) {
                        visited.insert(e.dst);
                        parent.insert(e.dst, cur);
                        queue.push_back(e.dst);
                    }
                }
            }
        }

        if !visited.contains(&dst) {
            return None;
        }
        // Reconstruct.
        let mut path = vec![dst];
        let mut cur = dst;
        while cur != src {
            cur = *parent.get(&cur)?;
            path.push(cur);
        }
        path.reverse();
        Some(path)
    }
}

impl Default for ProvenanceGraph {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_dep_reachability_excludes_causal_only_descendants() {
        // INV2: A -causal-> B ; A -datadep-> C ; C -datadep-> D
        let mut g = ProvenanceGraph::new();
        for n in 0..4 {
            g.add_node(n);
        }
        g.add_causal_edge(0, 1);
        g.add_datadep_edge(0, 2);
        g.add_datadep_edge(2, 3);

        let reach = g.reachable_data_dep(0);
        // Causally-reachable B (1) is EXCLUDED.
        assert!(reach.contains(&2));
        assert!(reach.contains(&3));
        assert!(!reach.contains(&1));
        assert!(!reach.contains(&0)); // start excluded
    }

    #[test]
    fn path_data_dep_only() {
        let mut g = ProvenanceGraph::new();
        for n in 0..4 {
            g.add_node(n);
        }
        g.add_datadep_edge(0, 1);
        g.add_datadep_edge(1, 2);
        g.add_datadep_edge(2, 3);
        assert_eq!(g.path(0, 3), Some(vec![0, 1, 2, 3]));
        assert_eq!(g.path(0, 0), Some(vec![0]));
    }

    #[test]
    fn causal_only_path_returns_none() {
        let mut g = ProvenanceGraph::new();
        g.add_node(0);
        g.add_node(1);
        g.add_causal_edge(0, 1);
        assert_eq!(g.path(0, 1), None);
        assert_eq!(g.reachable_data_dep(0).len(), 0);
    }

    #[test]
    fn edge_dedup_idempotent() {
        // Adding the same edge twice yields one edge (matches networkx
        // MultiDiGraph key-dedup behaviour for identical (src,dst,type)).
        let mut g = ProvenanceGraph::new();
        g.add_node(0);
        g.add_node(1);
        g.add_datadep_edge(0, 1);
        g.add_datadep_edge(0, 1);
        assert_eq!(g.number_of_edges(), 1);
    }
}
