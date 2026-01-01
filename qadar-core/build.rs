// Tell rustc that `cfg(kani)` and `cfg(vacuity_probe)` are expected
// conditionals so `cargo build` and `cargo clippy` do not emit
// `unexpected_cfgs` warnings.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(kani)");
    println!("cargo::rustc-check-cfg=cfg(vacuity_probe)");
}
