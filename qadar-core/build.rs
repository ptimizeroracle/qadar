// Tell rustc that `cfg(kani)` is an expected conditional so `cargo build`
// (without Kani) doesn't warn about the proof module's `#![cfg(kani)]`.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(kani)");
}
