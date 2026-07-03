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

/// Module entrypoint. maturin produces `import qadar_core`.
#[pymodule]
fn qadar_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(make_commitment, m)?)?;
    m.add_function(wrap_pyfunction!(sorted_union_py, m)?)?;
    m.add_class::<PyLabel>()?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
