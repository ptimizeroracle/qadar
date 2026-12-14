//! qadar-core crate root.
//!
//! Pure Rust temporal verification kernel (Past-Time FO-LTL over canonical
//! agent trajectory events) + a thin PyO3 adapter.
//!
//! All domain logic must live in pure Rust modules with ZERO PyO3 dependency so
//! Kani and proptest verify the engine directly without crossing FFI.
#![forbid(unsafe_code)]

#[cfg(any(test, kani))]
mod proofs;

use pyo3::prelude::*;

/// Module entrypoint. Maturin builds an importable native module `qadar_core`.
#[pymodule]
fn qadar_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn crate_compiles_with_forbid_unsafe() {
        assert_eq!(env!("CARGO_PKG_NAME"), "qadar-core");
    }
}
