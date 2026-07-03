//! Taint propagation — the Pillar-1 core, behavior-identical in observable
//! behaviour to `qadar/engine.py::TaintEngine` (`_register_births`,
//! `_propagate`, `_check_sink`).
//!
//! Read `qadar/engine.py` lines 213-404 before changing anything here.
//!
//! Algorithm per `observe(event)`:
//!   1. Register births (provided by the caller — Rust does NOT detect them).
//!   2. Propagate via DATA-DEPENDENCY ONLY: for each leaf string value in the
//!      event's args, compute its commitment; if it matches a live commitment,
//!      draw a data-dep edge from the LAST event that saw it (chain tracking)
//!      and make the corresponding taint(s) live here.
//!   3. Run the sink decision over the live taints.
//!
//! INV2 (no over-taint): pure causality NEVER propagates — only an explicit
//! value-commitment match does. INV7 spirit: the live-taint working set is
//! bounded by live taints, not trace length.
//!
//! DETERMINISM: same event stream ⇒ byte-identical findings, every run. Uses
//! ordered containers throughout; no HashMap iteration in any output path.

use std::collections::{BTreeMap, BTreeSet};

use crate::commit::make_commitment;
use crate::graph::ProvenanceGraph;
use crate::types::Taint;

/// A node-interned view of one observed event's relevant fields.
/// Built at the FFI boundary from a Python ToolCallEvent dict.
#[derive(Clone, Debug)]
pub struct EventView {
    pub event_id: u32,
    pub parent_event_id: Option<u32>,
    /// Leaf string values extracted from event.args (deterministic extraction
    /// order — matches Python `_extract_strings`, which preserves dict/list
    /// traversal order). Used for commitment matching.
    pub arg_strings: Vec<String>,
}

/// The propagation core: tracks live taints, commitment indices, and chain
/// state. Mirrors the private fields of `TaintEngine`.
pub struct TaintEngine {
    run_id: String,
    run_salt: Vec<u8>,
    graph: ProvenanceGraph,
    /// event_id -> live taints at that node (insertion order preserved via Vec).
    live_taints: BTreeMap<u32, Vec<Taint>>,
    /// commitment hex -> set of origin event_ids that birthed it.
    commitment_births: BTreeMap<String, BTreeSet<u32>>,
    /// commitment hex -> most recent event_id that consumed it (chain tracking).
    commitment_last_seen: BTreeMap<String, u32>,
    finding_seq: u32,
}

impl TaintEngine {
    pub fn new(run_id: impl Into<String>, run_salt: impl Into<Vec<u8>>) -> Self {
        Self {
            run_id: run_id.into(),
            run_salt: run_salt.into(),
            graph: ProvenanceGraph::new(),
            live_taints: BTreeMap::new(),
            commitment_births: BTreeMap::new(),
            commitment_last_seen: BTreeMap::new(),
            finding_seq: 0,
        }
    }

    pub fn graph(&self) -> &ProvenanceGraph {
        &self.graph
    }

    pub fn live_taints(&self) -> &BTreeMap<u32, Vec<Taint>> {
        &self.live_taints
    }

    /// Register newly born taints as live at `event_id`. Mirrors
    /// `_register_births`: appends to the live list, indexes commitments,
    /// seeds the chain so the first consumer draws its edge from the birth.
    pub fn register_births(&mut self, event_id: u32, taints: Vec<Taint>) {
        if taints.is_empty() {
            return;
        }
        let slot = self.live_taints.entry(event_id).or_default();
        for t in taints {
            if let Some(c) = &t.commitment {
                self.commitment_births
                    .entry(c.clone())
                    .or_default()
                    .insert(event_id);
                // Seed the chain: birth event is the first "last seen".
                self.commitment_last_seen
                    .entry(c.clone())
                    .or_insert(event_id);
            }
            slot.push(t);
        }
    }

    /// Check if `event` consumes values matching any live commitment. Mirrors
    /// `_propagate` exactly: for each leaf string, compute its commitment and
    /// look it up in the live index. On match: draw a data-dep edge from the
    /// LAST event that saw it (chain), update the chain, propagate taints.
    ///
    /// Pure causality does NOT trigger propagation — the causal edge was added
    /// separately for sequencing and is never traversed here (INV2).
    pub fn propagate(&mut self, event: &EventView) {
        if event.arg_strings.is_empty() || self.commitment_births.is_empty() {
            return;
        }
        let eid = event.event_id;

        // seen_commitments: dedup so the same commitment matched by multiple
        // arg strings only draws ONE data-dep edge (matches Python
        // `seen_commitments` — guards against parallel MultiDiGraph edges).
        let mut seen_commitments: BTreeSet<String> = BTreeSet::new();
        let mut taints_to_propagate: Vec<Taint> = Vec::new();

        for val in &event.arg_strings {
            if val.is_empty() {
                continue;
            }
            let c = make_commitment(&self.run_salt, val);
            if self.commitment_births.contains_key(&c) && !seen_commitments.contains(&c) {
                seen_commitments.insert(c.clone());
                // Chain: draw edge from the LAST event that saw this commitment.
                if let Some(&last_eid) = self.commitment_last_seen.get(&c) {
                    if last_eid != eid {
                        self.graph.add_datadep_edge(last_eid, eid);
                    }
                }
                // Update the chain — this event is now the last-to-see.
                self.commitment_last_seen.insert(c.clone(), eid);
                // Find the original taint(s) for this commitment.
                if let Some(origins) = self.commitment_births.get(&c) {
                    for origin_id in origins.iter() {
                        if let Some(slot) = self.live_taints.get(origin_id) {
                            for t in slot.iter() {
                                if t.commitment.as_deref() == Some(c.as_str()) {
                                    taints_to_propagate.push(t.clone());
                                }
                            }
                        }
                    }
                }
            }
        }

        if !taints_to_propagate.is_empty() {
            let slot = self.live_taints.entry(eid).or_default();
            // Deduplicate before extending: (commitment, origin_event_id) key.
            let mut existing_keys: BTreeSet<(Option<String>, u32)> = BTreeSet::new();
            for t in slot.iter() {
                existing_keys.insert((t.commitment.clone(), t.origin_event_id));
            }
            for t in taints_to_propagate {
                let key = (t.commitment.clone(), t.origin_event_id);
                if !existing_keys.contains(&key) {
                    slot.push(t);
                    existing_keys.insert(key);
                }
            }
        }
    }

    /// Add the event's node + causal edge (step 1 of observe). Mirrors
    /// `graph.add_event` + `graph.add_causal_edge`.
    pub fn register_event(&mut self, event: &EventView) {
        self.graph.add_node(event.event_id);
        if let Some(parent) = event.parent_event_id {
            if self.graph.has_node(parent) {
                self.graph.add_causal_edge(parent, event.event_id);
            }
        }
    }

    /// Convenience: the full observe pipeline returning the live taints now at
    /// the event (caller runs the sink decision via [`crate::sink`]). Kept here
    /// so the core owns propagation state end-to-end.
    pub fn observe_register_propagate(&mut self, event: &EventView, births: Vec<Taint>) {
        self.register_event(event);
        self.register_births(event.event_id, births);
        self.propagate(event);
    }

    /// Snapshot the live taints at `event_id` (empty if none).
    pub fn taints_at(&self, event_id: u32) -> &[Taint] {
        self.live_taints
            .get(&event_id)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    pub fn run_salt(&self) -> &[u8] {
        &self.run_salt
    }

    pub fn finding_seq(&self) -> u32 {
        self.finding_seq
    }
}

/// Helper: extract leaf string values from a JSON-ish args structure in
/// deterministic order, matching Python `_extract_strings`.
///
/// Python traverses dict values() then list/tuple items recursively, appending
/// only str leaves. We mirror that over `serde_json::Value`: object values in
/// their (insertion) order, arrays in order.
pub fn extract_strings(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Object(map) => {
            for (_k, v) in map.iter() {
                extract_strings(v, out);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter() {
                extract_strings(item, out);
            }
        }
        _ => {} // int/float/bool/null — skip, matching Python
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Label;

    fn label() -> Label {
        Label::new(3, 0, [1u32])
    }

    fn birth(eid: u32, commitment: Option<&str>) -> Taint {
        Taint {
            commitment: commitment.map(|s| s.to_string()),
            label: label(),
            origin_event_id: eid,
            birth_method: "test".to_string(),
        }
    }

    fn ev(eid: u32, parent: Option<u32>, strings: &[&str]) -> EventView {
        EventView {
            event_id: eid,
            parent_event_id: parent,
            arg_strings: strings.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn birth_makes_commitment_live_and_indexed() {
        let mut eng = TaintEngine::new("run", b"salt".to_vec());
        eng.register_event(&ev(0, None, &["/secret/key"]));
        let c = make_commitment(b"salt", "/secret/key");
        eng.register_births(0, vec![birth(0, Some(&c))]);
        assert!(eng.taints_at(0).iter().any(|t| t.commitment.as_deref() == Some(c.as_str())));
    }

    #[test]
    fn propagate_matches_commitment_and_draws_datadep_edge() {
        let mut eng = TaintEngine::new("run", b"salt".to_vec());
        eng.register_event(&ev(0, None, &["/secret/key"]));
        let c = make_commitment(b"salt", "/secret/key");
        eng.register_births(0, vec![birth(0, Some(&c))]);

        // Event 1 references the secret value → data-dep edge 0->1, taint live.
        let e1 = ev(1, Some(0), &["/secret/key"]);
        eng.observe_register_propagate(&e1, vec![]);
        assert!(eng.graph().has_datadep_edge(0, 1));
        assert!(eng.taints_at(1).iter().any(|t| t.origin_event_id == 0));
    }

    #[test]
    fn causal_only_does_not_propagate() {
        // INV2: parent link exists but value NOT in args → no taint.
        let mut eng = TaintEngine::new("run", b"salt".to_vec());
        eng.register_event(&ev(0, None, &["/secret/key"]));
        let c = make_commitment(b"salt", "/secret/key");
        eng.register_births(0, vec![birth(0, Some(&c))]);

        let e1 = ev(1, Some(0), &["totally-unrelated-value"]);
        eng.observe_register_propagate(&e1, vec![]);
        assert!(!eng.graph().has_datadep_edge(0, 1));
        assert!(eng.taints_at(1).iter().all(|t| t.origin_event_id != 0));
    }

    #[test]
    fn chain_tracking_creates_n_hop_path_not_star() {
        // A→B→C→D chain via value reuse, not A→B, A→C, A→D star.
        let mut eng = TaintEngine::new("run", b"salt".to_vec());
        let c = make_commitment(b"salt", "v");
        eng.register_event(&ev(0, None, &["v"]));
        eng.register_births(0, vec![birth(0, Some(&c))]);
        for (i, parent) in [(1u32, 0u32), (2, 1), (3, 2)] {
            eng.observe_register_propagate(&ev(i, Some(parent), &["v"]), vec![]);
        }
        assert!(eng.graph().has_datadep_edge(0, 1));
        assert!(eng.graph().has_datadep_edge(1, 2));
        assert!(eng.graph().has_datadep_edge(2, 3));
        assert!(!eng.graph().has_datadep_edge(0, 2));
        assert!(!eng.graph().has_datadep_edge(0, 3));
        assert_eq!(eng.graph().path(0, 3), Some(vec![0, 1, 2, 3]));
    }
}
