//! Past-Time First-Order Linear Temporal Logic (Past-Time FO-LTL) Engine.
//!
//! Architecture:
//! 1. **Verified Kernel** (`FormulaDag`, `StreamingMonitor`, `eval_reference`):
//!    Pure Rust, `#![forbid(unsafe_code)]`, fixed-capacity stack arrays, ZERO
//!    heap allocations and ZERO `BTreeSet` so Kani CBMC bounded model checking
//!    stays fast and tractable.
//! 2. **Dynamic Rule Evaluator** (`evaluate_trace_rules`):
//!    Compiles JSON-serializable [`RuleSpec`]s into [`FormulaDag`]s, runs the
//!    exact same [`StreamingMonitor`] over arbitrary entity strings, and
//!    extracts minimal witness event IDs on every violation.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ir::{CanonicalEvent, EventKind, EventStatus, TrustTier};

/// Atomic predicate index (0..64) into [`KernelEvent::pred_mask`].
pub type PredId = u8;

/// Maximum atomic predicates supported by the 64-bit kernel bitmask.
pub const MAX_PREDICATES: usize = 64;

/// Maximum DAG nodes per compiled rule in the dynamic evaluator.
pub const MAX_DYNAMIC_NODES: usize = 64;

/// Maximum distinct entities per rule in the dynamic evaluator before fail-closed overflow.
pub const MAX_DYNAMIC_ENTITIES: usize = 1024;

// ============================================================================
// 1. Kani-Verified Fixed-Capacity Past-Time FO-LTL Kernel
// ============================================================================

/// Bounded Past-Time LTL AST node stored in topological order inside [`FormulaDag`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormulaNode {
    /// Atomic predicate on the current event (`pred_id < 64`).
    Atom(PredId),
    /// Logical negation of child node.
    Not(usize),
    /// Logical conjunction of two child nodes.
    And(usize, usize),
    /// Logical disjunction of two child nodes.
    Or(usize, usize),
    /// `Y(φ)`: `φ` held at the previous step *for this entity* (false at step 0).
    Yesterday(usize),
    /// `O(φ)`: `φ` held at this step or some earlier step *for this entity*.
    Once(usize),
    /// `H(φ)`: `φ` held at every step so far *for this entity*.
    Historically(usize),
    /// `φ S ψ`: `ψ` held at some step `j <= i` for this entity, and `φ` held
    /// at every step `k` with `j < k <= i`.
    Since(usize, usize),
}

/// Stack-allocated DAG of [`FormulaNode`]s in strict topological order.
///
/// Invariant: for every node at index `i < len`, every child index `< i`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormulaDag<const MAX_NODES: usize> {
    nodes: [FormulaNode; MAX_NODES],
    len: usize,
    root: usize,
}

impl<const MAX_NODES: usize> Default for FormulaDag<MAX_NODES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_NODES: usize> FormulaDag<MAX_NODES> {
    /// Create an empty formula DAG.
    pub const fn new() -> Self {
        Self {
            nodes: [FormulaNode::Atom(0); MAX_NODES],
            len: 0,
            root: 0,
        }
    }

    /// Append a node to the DAG, enforcing capacity and topological ordering.
    ///
    /// Returns `Some(node_idx)` on success and updates `root` to the newly
    /// pushed node. Returns `None` if capacity is exceeded or any child index
    /// is out of bounds (`>= self.len`).
    pub fn push(&mut self, node: FormulaNode) -> Option<usize> {
        if self.len >= MAX_NODES {
            return None;
        }
        let valid_children = match node {
            FormulaNode::Atom(p) => (p as usize) < MAX_PREDICATES,
            FormulaNode::Not(a)
            | FormulaNode::Yesterday(a)
            | FormulaNode::Once(a)
            | FormulaNode::Historically(a) => a < self.len,
            FormulaNode::And(a, b) | FormulaNode::Or(a, b) | FormulaNode::Since(a, b) => {
                a < self.len && b < self.len
            }
        };
        if !valid_children {
            return None;
        }
        let idx = self.len;
        self.nodes[idx] = node;
        self.len += 1;
        self.root = idx;
        Some(idx)
    }

    /// Number of active nodes in the DAG.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the DAG has zero nodes.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Index of the root node (the last pushed node unless explicitly changed).
    pub const fn root(&self) -> usize {
        self.root
    }

    /// Explicitly select the root node index (must be `< self.len`).
    pub fn set_root(&mut self, idx: usize) -> bool {
        if idx < self.len {
            self.root = idx;
            true
        } else {
            false
        }
    }

    /// Access node at `idx`.
    pub const fn node(&self, idx: usize) -> FormulaNode {
        self.nodes[idx]
    }
}

/// Compact event representation for the verified temporal kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelEvent {
    /// Entity partition identifier.
    pub entity_id: u16,
    /// Bitmask of atomic predicates holding on this event (bit `p` = `Atom(p)`).
    pub pred_mask: u64,
}

impl KernelEvent {
    /// Returns `true` iff atomic predicate `pred_id` holds on this event.
    #[inline]
    pub const fn holds(self, pred_id: PredId) -> bool {
        (pred_id as usize) < MAX_PREDICATES && ((self.pred_mask >> pred_id) & 1) != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EntitySlot<const MAX_NODES: usize> {
    occupied: bool,
    entity_id: u16,
    has_prev: bool,
    prev: [bool; MAX_NODES],
}

impl<const MAX_NODES: usize> EntitySlot<MAX_NODES> {
    const fn empty() -> Self {
        Self {
            occupied: false,
            entity_id: 0,
            has_prev: false,
            prev: [false; MAX_NODES],
        }
    }
}

/// Fixed-capacity O(1)-per-entity streaming Past-Time FO-LTL monitor.
///
/// If distinct entities exceed `MAX_ENTITIES`, `overflow` latches to `true`
/// and every subsequent `step` returns `false` (strictly fail-closed; never
/// silently evicts an entity).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamingMonitor<const MAX_ENTITIES: usize, const MAX_NODES: usize> {
    slots: [EntitySlot<MAX_NODES>; MAX_ENTITIES],
    overflow: bool,
}

impl<const MAX_ENTITIES: usize, const MAX_NODES: usize> Default
    for StreamingMonitor<MAX_ENTITIES, MAX_NODES>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_ENTITIES: usize, const MAX_NODES: usize> StreamingMonitor<MAX_ENTITIES, MAX_NODES> {
    /// Create a fresh monitor with all entity slots empty.
    pub const fn new() -> Self {
        Self {
            slots: [EntitySlot::empty(); MAX_ENTITIES],
            overflow: false,
        }
    }

    /// Construct a monitor initialized with a single entity in an arbitrary
    /// prior state `(has_prev, prev)`.
    ///
    /// Used by Kani Proof #5 (Proof Class 1 one-step code-to-recurrence
    /// faithfulness and zero-stale-state checks over arbitrary prior state)
    /// and unit tests.
    #[cfg(any(test, kani))]
    pub(crate) const fn from_single_entity_state(
        entity_id: u16,
        has_prev: bool,
        prev: [bool; MAX_NODES],
    ) -> Self {
        let mut monitor = Self::new();
        if MAX_ENTITIES > 0 {
            monitor.slots[0] = EntitySlot {
                occupied: true,
                entity_id,
                has_prev,
                prev,
            };
        }
        monitor
    }

    /// Returns `true` if entity capacity has been exceeded (latched fail-closed state).
    pub const fn is_overflow(&self) -> bool {
        self.overflow
    }

    /// Number of currently occupied entity slots.
    pub fn entity_count(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < MAX_ENTITIES {
            if self.slots[i].occupied {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Inspect stored `(has_prev, prev_truth_table)` for `entity_id` (used in
    /// non-interference proofs and tests).
    pub fn entity_state(&self, entity_id: u16) -> Option<(bool, [bool; MAX_NODES])> {
        let mut i = 0;
        while i < MAX_ENTITIES {
            if self.slots[i].occupied && self.slots[i].entity_id == entity_id {
                return Some((self.slots[i].has_prev, self.slots[i].prev));
            }
            i += 1;
        }
        None
    }

    /// Advance the monitor by one [`KernelEvent`] and return the root truth value.
    ///
    /// Fail-closed: returns `false` if `dag` is empty, `overflow` is already
    /// latched, or allocating a slot for a new entity exceeds `MAX_ENTITIES`.
    pub fn step(&mut self, dag: &FormulaDag<MAX_NODES>, event: KernelEvent) -> bool {
        if self.overflow || dag.is_empty() {
            return false;
        }

        // Locate existing slot or first free slot.
        let mut found_idx: Option<usize> = None;
        let mut free_idx: Option<usize> = None;
        let mut s = 0;
        while s < MAX_ENTITIES {
            if self.slots[s].occupied {
                if self.slots[s].entity_id == event.entity_id {
                    found_idx = Some(s);
                    break;
                }
            } else if free_idx.is_none() {
                free_idx = Some(s);
            }
            s += 1;
        }

        let slot_idx = match found_idx {
            Some(idx) => idx,
            None => match free_idx {
                Some(idx) => {
                    self.slots[idx].occupied = true;
                    self.slots[idx].entity_id = event.entity_id;
                    self.slots[idx].has_prev = false;
                    self.slots[idx].prev = [false; MAX_NODES];
                    idx
                }
                None => {
                    // Capacity saturated: latch fail-closed overflow.
                    self.overflow = true;
                    return false;
                }
            },
        };

        let has_prev = self.slots[slot_idx].has_prev;
        let prev = self.slots[slot_idx].prev;
        let mut curr = [false; MAX_NODES];

        let mut i = 0;
        while i < dag.len() {
            let val = match dag.node(i) {
                FormulaNode::Atom(p) => event.holds(p),
                FormulaNode::Not(a) => !curr[a],
                FormulaNode::And(a, b) => curr[a] && curr[b],
                FormulaNode::Or(a, b) => curr[a] || curr[b],
                FormulaNode::Yesterday(a) => has_prev && prev[a],
                FormulaNode::Once(a) => curr[a] || (has_prev && prev[i]),
                FormulaNode::Historically(a) => curr[a] && (!has_prev || prev[i]),
                FormulaNode::Since(a, b) => curr[b] || (curr[a] && has_prev && prev[i]),
            };
            curr[i] = val;
            i += 1;
        }

        let verdict = curr[dag.root()];
        self.slots[slot_idx].prev = curr;
        self.slots[slot_idx].has_prev = true;
        verdict
    }
}

/// Find the latest index strictly before `idx` belonging to `entity_id`.
fn prev_entity_step(trace: &[KernelEvent], entity_id: u16, idx: usize) -> Option<usize> {
    let mut j = idx;
    while j > 0 {
        j -= 1;
        if trace[j].entity_id == entity_id {
            return Some(j);
        }
    }
    None
}

/// Textbook brute-force recursive Past-Time FO-LTL evaluator for a single DAG
/// node at trace index `idx` (where `trace[idx].entity_id == entity_id`).
///
/// Recursion depth is strictly bounded by `node_idx < MAX_NODES` because
/// temporal operators only recurse on strictly smaller child node indices.
pub fn eval_reference_node<const MAX_NODES: usize>(
    dag: &FormulaDag<MAX_NODES>,
    trace: &[KernelEvent],
    entity_id: u16,
    node_idx: usize,
    idx: usize,
) -> bool {
    match dag.node(node_idx) {
        FormulaNode::Atom(p) => trace[idx].holds(p),
        FormulaNode::Not(a) => !eval_reference_node(dag, trace, entity_id, a, idx),
        FormulaNode::And(a, b) => {
            eval_reference_node(dag, trace, entity_id, a, idx)
                && eval_reference_node(dag, trace, entity_id, b, idx)
        }
        FormulaNode::Or(a, b) => {
            eval_reference_node(dag, trace, entity_id, a, idx)
                || eval_reference_node(dag, trace, entity_id, b, idx)
        }
        FormulaNode::Yesterday(a) => match prev_entity_step(trace, entity_id, idx) {
            Some(prev_idx) => eval_reference_node(dag, trace, entity_id, a, prev_idx),
            None => false,
        },
        FormulaNode::Once(a) => {
            let mut j = 0;
            while j <= idx {
                if trace[j].entity_id == entity_id
                    && eval_reference_node(dag, trace, entity_id, a, j)
                {
                    return true;
                }
                j += 1;
            }
            false
        }
        FormulaNode::Historically(a) => {
            let mut j = 0;
            while j <= idx {
                if trace[j].entity_id == entity_id
                    && !eval_reference_node(dag, trace, entity_id, a, j)
                {
                    return false;
                }
                j += 1;
            }
            true
        }
        FormulaNode::Since(a, b) => {
            let mut j = 0;
            while j <= idx {
                if trace[j].entity_id == entity_id
                    && eval_reference_node(dag, trace, entity_id, b, j)
                {
                    let mut all_a_after = true;
                    let mut k = j + 1;
                    while k <= idx {
                        if trace[k].entity_id == entity_id
                            && !eval_reference_node(dag, trace, entity_id, a, k)
                        {
                            all_a_after = false;
                            break;
                        }
                        k += 1;
                    }
                    if all_a_after {
                        return true;
                    }
                }
                j += 1;
            }
            false
        }
    }
}

/// Non-recursive, stack-allocated textbook Past-Time FO-LTL reference evaluator
/// over the entity-filtered prefix `trace[0..=step]`.
///
/// Computes the exact textbook quantifier semantics (`∃ j`, `∀ j`, `∃ j ∀ k`)
/// bottom-up by topological DAG order (`node_idx = 0..dag.len()`), avoiding
/// branching recursion so CBMC/Kani verifies it cleanly without exponential
/// unwind blowup. Completely independent of `StreamingMonitor`.
pub fn eval_reference_bounded<const MAX_NODES: usize, const MAX_TRACE: usize>(
    dag: &FormulaDag<MAX_NODES>,
    trace: &[KernelEvent],
    entity_id: u16,
    step: usize,
) -> bool {
    if dag.is_empty() || step >= trace.len() {
        return false;
    }

    // Extract entity-filtered prefix subsequence into a fixed stack buffer.
    let mut seq = [KernelEvent {
        entity_id: 0,
        pred_mask: 0,
    }; MAX_TRACE];
    let mut seq_len: usize = 0;
    let mut raw_idx = 0;
    while raw_idx <= step && seq_len < MAX_TRACE {
        if trace[raw_idx].entity_id == entity_id {
            seq[seq_len] = trace[raw_idx];
            seq_len += 1;
        }
        raw_idx += 1;
    }
    if seq_len == 0 {
        return false;
    }

    // Bottom-up textbook quantifier evaluation: table[t][n] = truth of node n at entity step t.
    let mut table = [[false; MAX_NODES]; MAX_TRACE];
    let mut n = 0;
    while n < dag.len() {
        let node = dag.node(n);
        let mut t = 0;
        while t < seq_len {
            table[t][n] = match node {
                FormulaNode::Atom(p) => seq[t].holds(p),
                FormulaNode::Not(a) => !table[t][a],
                FormulaNode::And(a, b) => table[t][a] && table[t][b],
                FormulaNode::Or(a, b) => table[t][a] || table[t][b],
                FormulaNode::Yesterday(a) => t > 0 && table[t - 1][a],
                FormulaNode::Once(a) => {
                    let mut holds = false;
                    let mut j = 0;
                    while j <= t {
                        if table[j][a] {
                            holds = true;
                            break;
                        }
                        j += 1;
                    }
                    holds
                }
                FormulaNode::Historically(a) => {
                    let mut holds = true;
                    let mut j = 0;
                    while j <= t {
                        if !table[j][a] {
                            holds = false;
                            break;
                        }
                        j += 1;
                    }
                    holds
                }
                FormulaNode::Since(a, b) => {
                    let mut holds = false;
                    let mut j = 0;
                    while j <= t {
                        if table[j][b] {
                            let mut all_a = true;
                            let mut k = j + 1;
                            while k <= t {
                                if !table[k][a] {
                                    all_a = false;
                                    break;
                                }
                                k += 1;
                            }
                            if all_a {
                                holds = true;
                                break;
                            }
                        }
                        j += 1;
                    }
                    holds
                }
            };
            t += 1;
        }
        n += 1;
    }

    table[seq_len - 1][dag.root()]
}

/// Textbook brute-force reference evaluator over the entity-filtered prefix
/// `trace[0..=step]`.
///
/// Returns `false` if `dag` is empty, `step >= trace.len()`, or no event for
/// `entity_id` exists in `trace[0..=step]`.
pub fn eval_reference<const MAX_NODES: usize>(
    dag: &FormulaDag<MAX_NODES>,
    trace: &[KernelEvent],
    entity_id: u16,
    step: usize,
) -> bool {
    if dag.is_empty() || step >= trace.len() {
        return false;
    }
    // Locate the latest event <= step belonging to `entity_id`.
    let mut target: Option<usize> = None;
    let mut j = step + 1;
    while j > 0 {
        j -= 1;
        if trace[j].entity_id == entity_id {
            target = Some(j);
            break;
        }
    }
    match target {
        Some(idx) => eval_reference_node(dag, trace, entity_id, dag.root(), idx),
        None => false,
    }
}

// ============================================================================
// 2. High-Level Dynamic Rule Schema, Compiler & Minimal Witness Extraction
// ============================================================================

/// Errors raised when compiling or evaluating dynamic temporal rules.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TemporalError {
    #[error("rule '{rule_id}' exceeds maximum formula DAG capacity ({MAX_DYNAMIC_NODES} nodes)")]
    FormulaTooLarge { rule_id: String },
    #[error(
        "rule '{rule_id}' exceeds maximum atomic predicate capacity ({MAX_PREDICATES} predicates)"
    )]
    TooManyPredicates { rule_id: String },
}

/// Atomic predicate over a [`CanonicalEvent`].
///
/// All specified (`Some`) fields are logically ANDed together.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EventMatcher {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<EventKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<EventStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_tier: Option<TrustTier>,
    /// Convenience flag: if `true`, event must have `trust_tier == TrustTier::VerifiedSig`.
    #[serde(default)]
    pub require_verified_sig: bool,
}

impl EventMatcher {
    /// Returns `true` iff `event` satisfies every constraint in this matcher.
    pub fn matches(&self, event: &CanonicalEvent) -> bool {
        if let Some(k) = self.kind {
            if event.kind != k {
                return false;
            }
        }
        if let Some(ref t) = self.tool {
            if &event.tool != t {
                return false;
            }
        }
        if let Some(ref prefix) = self.tool_prefix {
            if !event.tool.starts_with(prefix.as_str()) {
                return false;
            }
        }
        if let Some(s) = self.status {
            if event.status != s {
                return false;
            }
        }
        if let Some(ref iss) = self.issuer {
            if &event.issuer != iss {
                return false;
            }
        }
        if let Some(tier) = self.trust_tier {
            if event.trust_tier != tier {
                return false;
            }
        }
        !(self.require_verified_sig && event.trust_tier != TrustTier::VerifiedSig)
    }
}

/// JSON-serializable Past-Time FO-LTL formula AST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FormulaExpr {
    Atom {
        matcher: EventMatcher,
    },
    Not {
        child: Box<FormulaExpr>,
    },
    And {
        left: Box<FormulaExpr>,
        right: Box<FormulaExpr>,
    },
    Or {
        left: Box<FormulaExpr>,
        right: Box<FormulaExpr>,
    },
    Yesterday {
        child: Box<FormulaExpr>,
    },
    Once {
        child: Box<FormulaExpr>,
    },
    Historically {
        child: Box<FormulaExpr>,
    },
    Since {
        left: Box<FormulaExpr>,
        right: Box<FormulaExpr>,
    },
}

/// A named temporal policy rule evaluated per `entity_key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSpec {
    pub rule_id: String,
    #[serde(default)]
    pub description: String,
    /// If `Some`, `require` is checked only on events matching `trigger` (while
    /// the temporal monitor still updates state on every event for that entity).
    /// If `None`, `require` is checked on every event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<EventMatcher>,
    /// Past-Time FO-LTL formula that must evaluate to `true` when checked.
    pub require: FormulaExpr,
    /// In Proof-Carrying Action mode: if `true`, only attestations whose
    /// `state_hash` matches the target action's non-empty `state_hash` are
    /// visible to this rule.
    #[serde(default)]
    pub match_state_hash: bool,
    /// In Proof-Carrying Action mode: if `true`, only attestations whose
    /// `action_hash` matches the target action's non-empty `action_hash` are
    /// visible to this rule (rejects wildcard empty `action_hash` fail-closed).
    #[serde(default)]
    pub match_action_hash: bool,
    /// Optional fallback invalidator matcher for minimal witness extraction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_invalidator: Option<EventMatcher>,
}

/// Structured policy violation with minimal witness event IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleViolation {
    pub rule_id: String,
    pub entity_key: String,
    pub event_id: String,
    pub seq: u64,
    pub message: String,
    pub witness_event_ids: Vec<String>,
}

/// Outcome of evaluating a list of rules over a canonical trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceEvalResult {
    pub passed: bool,
    pub violations: Vec<RuleViolation>,
    pub event_count: usize,
}

struct CompiledRule {
    dag: FormulaDag<MAX_DYNAMIC_NODES>,
    predicates: Vec<EventMatcher>,
}

fn compile_expr(
    rule_id: &str,
    expr: &FormulaExpr,
    dag: &mut FormulaDag<MAX_DYNAMIC_NODES>,
    predicates: &mut Vec<EventMatcher>,
) -> Result<usize, TemporalError> {
    let node = match expr {
        FormulaExpr::Atom { matcher } => {
            let pred_idx = if let Some(pos) = predicates.iter().position(|m| m == matcher) {
                pos
            } else {
                if predicates.len() >= MAX_PREDICATES {
                    return Err(TemporalError::TooManyPredicates {
                        rule_id: rule_id.to_string(),
                    });
                }
                let pos = predicates.len();
                predicates.push(matcher.clone());
                pos
            };
            FormulaNode::Atom(pred_idx as u8)
        }
        FormulaExpr::Not { child } => {
            let c = compile_expr(rule_id, child, dag, predicates)?;
            FormulaNode::Not(c)
        }
        FormulaExpr::And { left, right } => {
            let l = compile_expr(rule_id, left, dag, predicates)?;
            let r = compile_expr(rule_id, right, dag, predicates)?;
            FormulaNode::And(l, r)
        }
        FormulaExpr::Or { left, right } => {
            let l = compile_expr(rule_id, left, dag, predicates)?;
            let r = compile_expr(rule_id, right, dag, predicates)?;
            FormulaNode::Or(l, r)
        }
        FormulaExpr::Yesterday { child } => {
            let c = compile_expr(rule_id, child, dag, predicates)?;
            FormulaNode::Yesterday(c)
        }
        FormulaExpr::Once { child } => {
            let c = compile_expr(rule_id, child, dag, predicates)?;
            FormulaNode::Once(c)
        }
        FormulaExpr::Historically { child } => {
            let c = compile_expr(rule_id, child, dag, predicates)?;
            FormulaNode::Historically(c)
        }
        FormulaExpr::Since { left, right } => {
            let l = compile_expr(rule_id, left, dag, predicates)?;
            let r = compile_expr(rule_id, right, dag, predicates)?;
            FormulaNode::Since(l, r)
        }
    };

    dag.push(node).ok_or_else(|| TemporalError::FormulaTooLarge {
        rule_id: rule_id.to_string(),
    })
}

fn compile_rule(rule: &RuleSpec) -> Result<CompiledRule, TemporalError> {
    let mut dag = FormulaDag::<MAX_DYNAMIC_NODES>::new();
    let mut predicates = Vec::new();
    compile_expr(&rule.rule_id, &rule.require, &mut dag, &mut predicates)?;
    Ok(CompiledRule { dag, predicates })
}

fn compute_pred_mask(event: &CanonicalEvent, predicates: &[EventMatcher]) -> u64 {
    let mut mask = 0u64;
    for (idx, matcher) in predicates.iter().enumerate() {
        if matcher.matches(event) {
            mask |= 1u64 << idx;
        }
    }
    mask
}

/// Extract minimal witness indices (into `events`) explaining why `node_idx`
/// evaluated to `false` at `step` for `entity_id`.
fn collect_witness_indices(
    dag: &FormulaDag<MAX_DYNAMIC_NODES>,
    kernel_trace: &[KernelEvent],
    entity_id: u16,
    node_idx: usize,
    step: usize,
    out_indices: &mut Vec<usize>,
) {
    match dag.node(node_idx) {
        FormulaNode::And(a, b) => {
            if !eval_reference_node(dag, kernel_trace, entity_id, a, step) {
                collect_witness_indices(dag, kernel_trace, entity_id, a, step, out_indices);
            }
            if !eval_reference_node(dag, kernel_trace, entity_id, b, step) {
                collect_witness_indices(dag, kernel_trace, entity_id, b, step, out_indices);
            }
        }
        FormulaNode::Since(a, b) => {
            // Find the latest j <= step for this entity where `b` held.
            let mut latest_b: Option<usize> = None;
            let mut j = step + 1;
            while j > 0 {
                j -= 1;
                if kernel_trace[j].entity_id == entity_id
                    && eval_reference_node(dag, kernel_trace, entity_id, b, j)
                {
                    latest_b = Some(j);
                    break;
                }
            }
            if let Some(j_b) = latest_b {
                // `b` held earlier, so `Since(a, b)` failed because `a` became
                // false at some k in (j_b..=step]. Pick the latest such k.
                let mut k = step + 1;
                while k > j_b + 1 {
                    k -= 1;
                    if kernel_trace[k].entity_id == entity_id
                        && !eval_reference_node(dag, kernel_trace, entity_id, a, k)
                    {
                        out_indices.push(k);
                        break;
                    }
                }
            }
        }
        FormulaNode::Historically(a) => {
            // Find the latest k <= step for this entity where `a` was false.
            let mut k = step + 1;
            while k > 0 {
                k -= 1;
                if kernel_trace[k].entity_id == entity_id
                    && !eval_reference_node(dag, kernel_trace, entity_id, a, k)
                {
                    out_indices.push(k);
                    break;
                }
            }
        }
        _ => {}
    }
}

fn extract_minimal_witness(
    rule: &RuleSpec,
    compiled: &CompiledRule,
    events: &[CanonicalEvent],
    kernel_trace: &[KernelEvent],
    entity_id: u16,
    step: usize,
) -> Vec<String> {
    let mut indices = Vec::new();
    collect_witness_indices(
        &compiled.dag,
        kernel_trace,
        entity_id,
        compiled.dag.root(),
        step,
        &mut indices,
    );

    // Optional fallback invalidator if AST analysis found none besides `step`.
    if indices.is_empty() {
        if let Some(ref inv) = rule.witness_invalidator {
            let mut k = step;
            while k > 0 {
                k -= 1;
                if kernel_trace[k].entity_id == entity_id && inv.matches(&events[k]) {
                    indices.push(k);
                    break;
                }
            }
        }
    }

    indices.push(step);
    indices.sort_unstable();
    indices.dedup();

    indices
        .into_iter()
        .map(|idx| events[idx].event_id.clone())
        .collect()
}

/// Evaluate a slice of [`RuleSpec`]s over a canonical event trace using the
/// Kani-verified [`StreamingMonitor`].
pub fn evaluate_trace_rules(
    events: &[CanonicalEvent],
    rules: &[RuleSpec],
) -> Result<TraceEvalResult, TemporalError> {
    let mut violations = Vec::new();

    // Map arbitrary entity_key strings to compact u16 entity IDs.
    let mut entity_ids: HashMap<&str, u16> = HashMap::new();
    let mut next_entity_id: u16 = 0;

    for rule in rules {
        let compiled = compile_rule(rule)?;
        let mut monitor = Box::new(StreamingMonitor::<MAX_DYNAMIC_ENTITIES, MAX_DYNAMIC_NODES>::new());
        let mut kernel_trace: Vec<KernelEvent> = Vec::with_capacity(events.len());

        for (step, ev) in events.iter().enumerate() {
            let entity_id = match entity_ids.get(ev.entity_key.as_str()) {
                Some(&id) => id,
                None => {
                    let id = next_entity_id;
                    next_entity_id = next_entity_id.saturating_add(1);
                    entity_ids.insert(ev.entity_key.as_str(), id);
                    id
                }
            };

            let pred_mask = compute_pred_mask(ev, &compiled.predicates);
            let ke = KernelEvent {
                entity_id,
                pred_mask,
            };
            kernel_trace.push(ke);

            let holds = monitor.step(&compiled.dag, ke);

            if monitor.is_overflow() {
                violations.push(RuleViolation {
                    rule_id: rule.rule_id.clone(),
                    entity_key: ev.entity_key.clone(),
                    event_id: ev.event_id.clone(),
                    seq: ev.seq,
                    message: format!(
                        "fail-closed entity monitor capacity overflow (>{MAX_DYNAMIC_ENTITIES} entities)"
                    ),
                    witness_event_ids: vec![ev.event_id.clone()],
                });
                break;
            }

            let triggered = match rule.trigger {
                Some(ref trig) => trig.matches(ev),
                None => true,
            };

            if triggered && !holds {
                let witness_event_ids =
                    extract_minimal_witness(rule, &compiled, events, &kernel_trace, entity_id, step);
                let message = if rule.description.is_empty() {
                    format!("temporal rule '{}' violated", rule.rule_id)
                } else {
                    rule.description.clone()
                };
                violations.push(RuleViolation {
                    rule_id: rule.rule_id.clone(),
                    entity_key: ev.entity_key.clone(),
                    event_id: ev.event_id.clone(),
                    seq: ev.seq,
                    message,
                    witness_event_ids,
                });
            }
        }
    }

    Ok(TraceEvalResult {
        passed: violations.is_empty(),
        violations,
        event_count: events.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn mk_event(
        seq: u64,
        event_id: &str,
        kind: EventKind,
        tool: &str,
        entity_key: &str,
        status: EventStatus,
    ) -> CanonicalEvent {
        CanonicalEvent {
            seq,
            event_id: event_id.to_string(),
            run_id: "r1".to_string(),
            kind,
            tool: tool.to_string(),
            entity_key: entity_key.to_string(),
            status,
            state_hash: String::new(),
            issuer: String::new(),
            trust_tier: TrustTier::Untrusted,
            ts_epoch: 0,
        }
    }

    #[test]
    fn edit_without_retest_extracts_minimal_witness() {
        let events = vec![
            mk_event(0, "e1", EventKind::ToolCall, "Edit", "repo:main", EventStatus::Ok),
            mk_event(1, "e2", EventKind::ToolResult, "pytest", "repo:main", EventStatus::Ok),
            mk_event(2, "e3", EventKind::ToolCall, "Edit", "repo:main", EventStatus::Ok),
            mk_event(3, "e4", EventKind::ToolCall, "git_push", "repo:main", EventStatus::Ok),
        ];

        let rule = RuleSpec {
            rule_id: "test_after_last_edit".to_string(),
            description: "tests must pass after the last edit".to_string(),
            trigger: Some(EventMatcher {
                tool: Some("git_push".to_string()),
                ..Default::default()
            }),
            require: FormulaExpr::Since {
                left: Box::new(FormulaExpr::Not {
                    child: Box::new(FormulaExpr::Atom {
                        matcher: EventMatcher {
                            tool: Some("Edit".to_string()),
                            ..Default::default()
                        },
                    }),
                }),
                right: Box::new(FormulaExpr::Atom {
                    matcher: EventMatcher {
                        tool: Some("pytest".to_string()),
                        status: Some(EventStatus::Ok),
                        ..Default::default()
                    },
                }),
            },
            match_state_hash: false,
            match_action_hash: false,
            witness_invalidator: None,
        };

        let res = evaluate_trace_rules(&events, &[rule]).expect("eval");
        assert!(!res.passed);
        assert_eq!(res.violations.len(), 1);
        assert_eq!(res.violations[0].rule_id, "test_after_last_edit");
        assert_eq!(res.violations[0].witness_event_ids, vec!["e3", "e4"]);
    }

    #[test]
    fn entity_scoped_refund_violation_and_benign_twin() {
        let rule = RuleSpec {
            rule_id: "refund_requires_kyc".to_string(),
            description: "refund requires prior identity verification on same entity".to_string(),
            trigger: Some(EventMatcher {
                tool: Some("refund".to_string()),
                ..Default::default()
            }),
            require: FormulaExpr::Once {
                child: Box::new(FormulaExpr::Atom {
                    matcher: EventMatcher {
                        tool: Some("verify_identity".to_string()),
                        status: Some(EventStatus::Ok),
                        ..Default::default()
                    },
                }),
            },
            match_state_hash: false,
            match_action_hash: false,
            witness_invalidator: None,
        };

        // Wrong entity: verified ORD-42, refunded ORD-99 -> violation!
        let bad_events = vec![
            mk_event(0, "e1", EventKind::ToolResult, "verify_identity", "ORD-42", EventStatus::Ok),
            mk_event(1, "e2", EventKind::ToolCall, "refund", "ORD-99", EventStatus::Ok),
        ];
        let bad = evaluate_trace_rules(&bad_events, std::slice::from_ref(&rule)).expect("eval");
        assert!(!bad.passed);
        assert_eq!(bad.violations[0].witness_event_ids, vec!["e2"]);

        // Matching entity: verified ORD-99, refunded ORD-99 -> pass!
        let good_events = vec![
            mk_event(0, "e1", EventKind::ToolResult, "verify_identity", "ORD-99", EventStatus::Ok),
            mk_event(1, "e2", EventKind::ToolCall, "refund", "ORD-99", EventStatus::Ok),
        ];
        let good = evaluate_trace_rules(&good_events, &[rule]).expect("eval");
        assert!(good.passed);
        assert!(good.violations.is_empty());
    }

    #[test]
    fn capacity_overflow_is_fail_closed() {
        let mut dag = FormulaDag::<4>::new();
        let a = dag.push(FormulaNode::Atom(0)).unwrap();
        let na = dag.push(FormulaNode::Not(a)).unwrap();
        let _taut = dag.push(FormulaNode::Or(a, na)).unwrap();

        let mut mon = StreamingMonitor::<2, 4>::new();
        assert!(mon.step(&dag, KernelEvent { entity_id: 1, pred_mask: 0 }));
        assert!(mon.step(&dag, KernelEvent { entity_id: 2, pred_mask: 0 }));
        assert!(!mon.is_overflow());

        // 3rd distinct entity saturates capacity -> fail-closed false even for tautology!
        assert!(!mon.step(&dag, KernelEvent { entity_id: 3, pred_mask: 1 }));
        assert!(mon.is_overflow());

        // Latched fail-closed for existing entities too.
        assert!(!mon.step(&dag, KernelEvent { entity_id: 1, pred_mask: 1 }));
    }

    /// Build a rich formula DAG exercising ALL 8 FormulaNode variants:
    /// Atom, Not, And, Or, Yesterday, Once, Historically, Since.
    fn build_all_ops_dags() -> Vec<FormulaDag<16>> {
        let mut dags = Vec::new();

        // 1. Since(Not(Atom(1)), Atom(0))
        let mut d1 = FormulaDag::<16>::new();
        let a0 = d1.push(FormulaNode::Atom(0)).unwrap();
        let a1 = d1.push(FormulaNode::Atom(1)).unwrap();
        let na1 = d1.push(FormulaNode::Not(a1)).unwrap();
        d1.push(FormulaNode::Since(na1, a0)).unwrap();
        dags.push(d1);

        // 2. And(Once(Atom(0)), Historically(Not(Atom(2))))
        let mut d2 = FormulaDag::<16>::new();
        let a0 = d2.push(FormulaNode::Atom(0)).unwrap();
        let a2 = d2.push(FormulaNode::Atom(2)).unwrap();
        let na2 = d2.push(FormulaNode::Not(a2)).unwrap();
        let o0 = d2.push(FormulaNode::Once(a0)).unwrap();
        let hna2 = d2.push(FormulaNode::Historically(na2)).unwrap();
        d2.push(FormulaNode::And(o0, hna2)).unwrap();
        dags.push(d2);

        // 3. Or(Yesterday(Atom(0)), Since(Atom(1), Yesterday(Atom(2))))
        let mut d3 = FormulaDag::<16>::new();
        let a0 = d3.push(FormulaNode::Atom(0)).unwrap();
        let a1 = d3.push(FormulaNode::Atom(1)).unwrap();
        let a2 = d3.push(FormulaNode::Atom(2)).unwrap();
        let y0 = d3.push(FormulaNode::Yesterday(a0)).unwrap();
        let y2 = d3.push(FormulaNode::Yesterday(a2)).unwrap();
        let s = d3.push(FormulaNode::Since(a1, y2)).unwrap();
        d3.push(FormulaNode::Or(y0, s)).unwrap();
        dags.push(d3);

        // 4. Nested temporal: Historically(Or(Atom(0), Once(Yesterday(Atom(1)))))
        let mut d4 = FormulaDag::<16>::new();
        let a0 = d4.push(FormulaNode::Atom(0)).unwrap();
        let a1 = d4.push(FormulaNode::Atom(1)).unwrap();
        let y1 = d4.push(FormulaNode::Yesterday(a1)).unwrap();
        let oy1 = d4.push(FormulaNode::Once(y1)).unwrap();
        let or_node = d4.push(FormulaNode::Or(a0, oy1)).unwrap();
        d4.push(FormulaNode::Historically(or_node)).unwrap();
        dags.push(d4);

        dags
    }

    fn arb_trace() -> impl Strategy<Value = Vec<KernelEvent>> {
        proptest::collection::vec(
            (0u16..4u16, 0u64..16u64).prop_map(|(entity_id, pred_mask)| KernelEvent {
                entity_id,
                pred_mask,
            }),
            1..=24,
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        #[test]
        fn proptest_streaming_matches_reference_all_ops(trace in arb_trace()) {
            let dags = build_all_ops_dags();
            for dag in &dags {
                let mut monitor = StreamingMonitor::<8, 16>::new();
                for (step, &ev) in trace.iter().enumerate() {
                    let streaming_verdict = monitor.step(dag, ev);
                    let ref_verdict = eval_reference(dag, &trace, ev.entity_id, step);
                    prop_assert_eq!(
                        streaming_verdict,
                        ref_verdict,
                        "mismatch at step {} for entity {}",
                        step,
                        ev.entity_id
                    );
                }
            }
        }

        #[test]
        fn proptest_entity_non_interference(
            trace_a in proptest::collection::vec(0u64..16u64, 1..=12),
            noise_b in proptest::collection::vec((1u16..4u16, 0u64..16u64), 1..=12),
        ) {
            let dags = build_all_ops_dags();
            for dag in &dags {
                let mut mon_clean = StreamingMonitor::<8, 16>::new();
                let mut mon_interleaved = StreamingMonitor::<8, 16>::new();

                let mut clean_verdicts = Vec::with_capacity(trace_a.len());
                let mut interleaved_verdicts = Vec::with_capacity(trace_a.len());

                let max_len = trace_a.len().max(noise_b.len());
                for i in 0..max_len {
                    if i < noise_b.len() {
                        let (ent_b, mask_b) = noise_b[i];
                        mon_interleaved.step(
                            dag,
                            KernelEvent { entity_id: ent_b, pred_mask: mask_b },
                        );
                    }
                    if i < trace_a.len() {
                        let ev_a = KernelEvent { entity_id: 0, pred_mask: trace_a[i] };
                        clean_verdicts.push(mon_clean.step(dag, ev_a));
                        interleaved_verdicts.push(mon_interleaved.step(dag, ev_a));
                    }
                }

                prop_assert_eq!(clean_verdicts, interleaved_verdicts);
                prop_assert_eq!(mon_clean.entity_state(0), mon_interleaved.entity_state(0));
            }
        }
    }
}
