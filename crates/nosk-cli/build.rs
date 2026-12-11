//! Emits the `--version` line with the compiled-in feature set.
//!
//! Features are compile-time facts, so the version string can report them
//! accurately without runtime probing. This keeps `nosk --version` aligned with
//! the README feature table and the release packaging.

use std::env;

fn main() {
    const FEATURES: [(&str, &str); 7] = [
        ("CARGO_FEATURE_RAW", "raw"),
        ("CARGO_FEATURE_ASYNC", "async"),
        ("CARGO_FEATURE_ENRICH", "enrich"),
        ("CARGO_FEATURE_AI", "ai"),
        ("CARGO_FEATURE_WASM", "wasm"),
        ("CARGO_FEATURE_AFXDP", "afxdp"),
        ("CARGO_FEATURE_PASSIVE", "passive"),
    ];
    let enabled: Vec<&str> = FEATURES
        .iter()
        .filter(|(variable, _)| env::var_os(variable).is_some())
        .map(|(_, name)| *name)
        .collect();
    let feature_line = if enabled.is_empty() {
        "none".to_string()
    } else {
        enabled.join(",")
    };
    let version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());
    println!("cargo:rustc-env=NOSK_VERSION_LINE={version} (features: {feature_line})");
    println!("cargo:rerun-if-changed=build.rs");
}
