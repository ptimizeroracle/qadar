//! qadar-core crate root.
//!
//! Pure core (lattice, graph, taint, sink, commitments) + a thin PyO3 surface.
//! ALL logic lives in modules with ZERO PyO3 dependency so Kani verifies the
//! core without crossing the FFI boundary (deep module: pure core, boring
//! adapter — Ousterhout).
#![forbid(unsafe_code)]

pub mod commit;
pub mod graph;
pub mod lattice;
pub mod sink;
pub mod taint;
pub mod types;

#[cfg(test)]
mod lattice_laws;

#[cfg(any(test, kani))]
mod proofs;

// ---------------------------------------------------------------------------
// PyO3 surface — the ONLY Python-facing code. Thin dict/list <-> struct
// translation. No logic here; delegates to the pure core.
// ---------------------------------------------------------------------------

use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::lattice::sorted_union;
use crate::sink::{decide_sink, SinkContext, SinkTaint};

/// `make_commitment(salt: bytes, value: str) -> str`
///
/// Deterministic HMAC-SHA256 commitment, byte-identical to
/// `qadar.engine._make_commitment`. Lowercase hex string.
///
/// GIL is released (`py.detach`) for the HMAC compute — it is pure CPU work
/// with no Python object access, so releasing the GIL lets other Python
/// threads proceed during large-batch commitment scans.
#[pyfunction]
fn make_commitment<'py>(
    py: Python<'py>,
    salt: &Bound<'py, PyBytes>,
    value: &str,
) -> PyResult<String> {
    let salt_bytes: Vec<u8> = salt.as_bytes().to_vec();
    // Release the GIL for the cryptographic compute. The closure captures no
    // Bound<'py, _> (we copied salt to an owned Vec), satisfying the
    // "don't hold Bound across detach" rule.
    let out = py.detach(move || crate::commit::make_commitment(&salt_bytes, value));
    Ok(out)
}

/// A Python-visible Label exposing the lattice algebra.
///
/// Constructed with (conf, integ, compartments: list[int]). Compartments are
/// interned to stable u32 ids via a per-process interner so that equality,
/// join, and dominance are deterministic regardless of insertion order.
// `skip_from_py_object`: PyLabel is only constructed via its #[new] / join /
// from_core paths — it is never parsed from a Python positional arg. Opting out
// of the deprecated auto-FromPyObject silences the PyO3 0.29 warning and makes
// the (future) opt-in boundary explicit. Behavior unchanged.
#[pyclass(frozen, eq, skip_from_py_object)]
#[derive(Clone, PartialEq, Eq)]
struct PyLabel {
    conf: u16,
    integ: u16,
    /// Canonical sorted+deduped compartment ids.
    comps: std::collections::BTreeSet<u32>,
}

#[pymethods]
impl PyLabel {
    /// `PyLabel(conf: int, integ: int, compartments: list[int] = [])`
    #[new]
    #[pyo3(signature = (conf, integ, compartments=None))]
    fn new(conf: u16, integ: u16, compartments: Option<Vec<u32>>) -> Self {
        let comps = match compartments {
            Some(c) => c.into_iter().collect(),
            None => std::collections::BTreeSet::new(),
        };
        Self { conf, integ, comps }
    }

    /// Least upper bound — behavior-identical to `Label.join`.
    fn join(&self, other: &Self) -> Self {
        let a = self.core();
        let b = other.core();
        let j = a.join(&b);
        Self::from_core(&j)
    }

    /// `self ⊑ other` — behavior-identical to `Label.dominated_by`.
    fn dominated_by(&self, other: &Self) -> bool {
        self.core().dominated_by(&other.core())
    }

    /// Backward-compat alias for dominated_by.
    fn dominance(&self, other: &Self) -> bool {
        self.dominated_by(other)
    }

    /// Compartments as a sorted list (deterministic).
    #[getter]
    fn compartments(&self) -> Vec<u32> {
        self.comps.iter().copied().collect()
    }

    #[getter]
    fn confidentiality(&self) -> u16 {
        self.conf
    }

    #[getter]
    fn integrity(&self) -> u16 {
        self.integ
    }

    fn __repr__(&self) -> String {
        // Matches qadar/domain.py Label.__repr__ shape:
        //   Label(conf=C, integ=I, comp={c1,c2})
        let comps = self
            .comps
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "Label(conf={}, integ={}, comp={{{}}})",
            self.conf, self.integ, comps
        )
    }

    fn __hash__(&self) -> u64 {
        // Deterministic hash: (conf, integ, sorted comps).
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut h = DefaultHasher::new();
        self.conf.hash(&mut h);
        self.integ.hash(&mut h);
        for c in &self.comps {
            c.hash(&mut h);
        }
        h.finish()
    }
}

impl PyLabel {
    fn core(&self) -> types::Label {
        types::Label {
            conf: self.conf,
            integ: self.integ,
            compartments: self.comps.clone(),
        }
    }
    fn from_core(l: &types::Label) -> Self {
        Self {
            conf: l.conf,
            integ: l.integ,
            comps: l.compartments.clone(),
        }
    }
}

/// Sorted union helper exposed for testing the lattice at the Python level.
#[pyfunction]
fn sorted_union_py(a: Vec<u32>, b: Vec<u32>) -> Vec<u32> {
    let sa: std::collections::BTreeSet<u32> = a.into_iter().collect();
    let sb: std::collections::BTreeSet<u32> = b.into_iter().collect();
    sorted_union(&sa, &sb)
}

// ===========================================================================
// Lattice FFI — free functions over primitives (NOT the PyLabel class).
//
// The Python `Label` uses `frozenset[str]` compartments while the Rust core
// uses `BTreeSet<u32>`. We intern string compartments to stable u32 ids via
// a per-call sorted-ord map so that subset/union/dominance are computed by the
// PROVEN `Label::join` / `Label::dominated_by`. The Python `Label` remains the
// single canonical type at the Python level — these functions return the raw
// (conf, integ, compartments) primitives that `Label.join`/`dominated_by`
// reconstruct into a `Label`. This keeps the 1078-test suite unchanged.
// ===========================================================================

/// `label_join_py(conf_a, integ_a, comps_a, conf_b, integ_b, comps_b)`
///   -> (conf, integ, compartments_list)
///
/// Joins two labels via the proven `Label::join` and returns the result as
/// `(conf: int, integ: int, compartments: list[str])`. The compartments are
/// returned in the union of the two input compartment sets (deterministic,
/// sorted by Rust). Behavior-identical to `qadar.domain.Label.join`.
#[pyfunction]
fn label_join_py(
    conf_a: u16,
    integ_a: u16,
    comps_a: Vec<String>,
    conf_b: u16,
    integ_b: u16,
    comps_b: Vec<String>,
) -> (u16, u16, Vec<String>) {
    // Intern both compartment sets over a SHARED interner so that union and
    // subset are computed on the same id space. The interner assigns ids in
    // sorted-string order so output is deterministic regardless of input order.
    let (la, interner) = intern_label(conf_a, integ_a, &comps_a, None);
    let (lb, _interner) = intern_label(conf_b, integ_b, &comps_b, Some(interner));
    let joined = la.join(&lb);
    deintern_label(&joined, &_interner)
}

/// `label_dominated_by_py(conf_a, integ_a, comps_a, conf_b, integ_b, comps_b)`
///   -> bool
///
/// Returns True iff label_a ⊑ label_b (a is dominated-by b), computed by the
/// proven `Label::dominated_by`. Behavior-identical to
/// `qadar.domain.Label.dominated_by`.
#[pyfunction]
fn label_dominated_by_py(
    conf_a: u16,
    integ_a: u16,
    comps_a: Vec<String>,
    conf_b: u16,
    integ_b: u16,
    comps_b: Vec<String>,
) -> bool {
    let (la, interner) = intern_label(conf_a, integ_a, &comps_a, None);
    let (lb, _interner) = intern_label(conf_b, integ_b, &comps_b, Some(interner));
    la.dominated_by(&lb)
}

/// Intern a Python label's string compartments to u32 ids, building/reusing an
/// interner. Returns the core `Label` and the (possibly extended) interner.
/// Ids are assigned in sorted-string order for determinism.
fn intern_label(
    conf: u16,
    integ: u16,
    comps: &[String],
    interner: Option<BTreeMap<String, u32>>,
) -> (types::Label, BTreeMap<String, u32>) {
    let mut map = interner.unwrap_or_default();
    // Assign ids to any new compartment strings, in sorted order, so the id
    // assignment is deterministic regardless of input ordering.
    let mut new_keys: Vec<&String> = comps.iter().filter(|c| !map.contains_key(*c)).collect();
    new_keys.sort();
    let next_id = map.values().copied().max().map(|m| m + 1).unwrap_or(0);
    for (i, k) in new_keys.into_iter().enumerate() {
        map.insert(k.clone(), next_id + i as u32);
    }
    let ids: BTreeSet<u32> = comps.iter().filter_map(|c| map.get(c).copied()).collect();
    (
        types::Label {
            conf,
            integ,
            compartments: ids,
        },
        map,
    )
}

/// Reverse the interning: produce (conf, integ, sorted compartment strings).
fn deintern_label(label: &types::Label, interner: &BTreeMap<String, u32>) -> (u16, u16, Vec<String>) {
    // Reverse map: id -> string.
    let mut rev: BTreeMap<u32, String> = interner
        .iter()
        .map(|(s, id)| (*id, s.clone()))
        .collect();
    let comps: Vec<String> = label
        .compartments
        .iter()
        .filter_map(|id| rev.remove(id))
        .collect();
    (label.conf, label.integ, comps)
}

use std::collections::{BTreeMap, BTreeSet};

// ===========================================================================
// Sink-decision FFI — runs the PROVEN `decide_sink` loop (the INV1 no-early-exit
// crux), assigns deterministic finding_ids, and sorts by (tier, finding_id).
//
// The Python caller computes `authorized` per-taint (via OPA / DeclassPolicy —
// policy MUST stay on the Python side; the core is policy-free) and passes the
// per-taint flags + structural refs to this function. Rust returns one
// `(taint_index, tier, finding_id, severity)` tuple per taint that warrants a
// finding (authorized taints are skipped by `continue`, matching the proven
// loop — they never break out). Python then builds the evidence dict (which
// needs Python-only objects: `repr(label)` and `provenance_path` as a list of
// event-id strings).
//
// The finding_id format `{run_id}-{seq:04}` and severity (8/5) match
// `qadar/engine.py::_make_finding` exactly.
// ===========================================================================

/// `decide_sink_py(taints, sink_event_index, run_id, finding_seq)`
///   -> (decisions, new_finding_seq)
///
/// Runs the PROVEN sink-decision loop (`sink::decide_sink`) over the prepared
/// taint tuples, returning the per-taint decisions in deterministic order
/// (sorted by tier then finding_id — CONFIRMED before POSSIBLE) plus the
/// updated finding_seq.
///
/// `taints` is a list of `(origin_event_index, commitment_str_or_None,
/// authorized_bool, birth_method_str)` tuples. `finding_seq` is the engine's
/// running counter; the returned `new_finding_seq` is the advanced value the
/// Python caller stores back.
///
/// INV1: iterates ALL taints and never breaks past an authorized one. INV5:
/// tier chosen by commitment presence. This is the crux loop the Kani proofs
/// (proof_inv1_*, proof_inv5_*) protect — now exercised by the live path.
///
/// Each decision is `(taint_index, tier_str, finding_id, severity)`.
#[pyfunction]
fn decide_sink_py(
    taints: Vec<(u32, Option<String>, bool, String)>,
    sink_event_index: u32,
    run_id: &str,
    finding_seq: u32,
) -> (Vec<(usize, String, String, u16)>, u32) {
    // Translate the Python tuples into core `SinkTaint`s. The provenance path
    // and sink destination/class are not needed for the tier DECISION (only for
    // evidence, which Python builds), so we pass minimal values. Birth method
    // is carried through but unused by the decision.
    let core_taints: Vec<SinkTaint> = taints
        .iter()
        .map(|(origin, commitment, authorized, birth)| SinkTaint {
            origin_event_id: *origin,
            commitment: commitment.clone(),
            authorized: *authorized,
            birth_method: birth.clone(),
            provenance_path: vec![],
        })
        .collect();

    let ctx = SinkContext {
        sink_event_id: sink_event_index,
        destination: String::new(),
        dest_class: String::new(),
    };

    // Run the PROVEN decision loop. `decide_sink` consumes `finding_seq` via
    // &mut (advancing it for each finding emitted) and returns the findings
    // sorted by (tier.value, finding_id).
    let mut seq = finding_seq;
    let core_findings = decide_sink(&core_taints, &ctx, run_id, &mut seq);

    // Map the core Findings back to per-taint indices. We match a core finding
    // to its taint by (origin_event_id, commitment-presence). This is
    // unambiguous: `decide_sink` visits taints in input order and emits at most
    // one finding per matching (unauthorized) taint; authorized taints emit none.
    // We track matched indices to avoid double-mapping duplicate-origin taints.
    let mut matched: BTreeSet<usize> = BTreeSet::new();
    let mut out: Vec<(usize, String, String, u16)> = Vec::new();
    for f in &core_findings {
        let want_commit = f.evidence.iter().any(|(k, _)| k == "taint_commitment");
        let idx = core_taints.iter().enumerate().position(|(i, t)| {
            !matched.contains(&i)
                && t.origin_event_id == f.source_ref
                && t.commitment.is_some() == want_commit
        });
        if let Some(index) = idx {
            matched.insert(index);
            out.push((
                index,
                f.tier.as_str().to_string(),
                f.finding_id.clone(),
                f.severity,
            ));
        }
    }
    (out, seq)
}

/// Module entrypoint. maturin produces `import qadar_core`.
#[pymodule]
fn qadar_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(make_commitment, m)?)?;
    m.add_function(wrap_pyfunction!(sorted_union_py, m)?)?;
    m.add_function(wrap_pyfunction!(label_join_py, m)?)?;
    m.add_function(wrap_pyfunction!(label_dominated_by_py, m)?)?;
    m.add_function(wrap_pyfunction!(decide_sink_py, m)?)?;
    m.add_class::<PyLabel>()?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
