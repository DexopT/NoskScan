//! Integration tests for the shipped signed OS signature pack.
//!
//! These exercise the real generated artifact (`packs/os.nosk`) through the
//! same signed [`PackLoader`] the engine and CLI use. No raw sockets, no
//! network, and no root are required.

use std::collections::HashSet;
use std::path::Path;

use nosk_packs::PackLoader;
use nosk_probes::{match_os, OBSERVATION_KEYS};

fn pack_directory() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs")
}

fn load_pack() -> nosk_packs::OsPack {
    let loader = PackLoader::new(pack_directory(), false).expect("signed pack loader");
    loader.load_os().expect("signed OS pack loads")
}

fn observations(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
        .collect()
}

#[test]
fn committed_os_pack_is_signed_complete_and_large_enough() {
    let pack = load_pack();
    assert!(
        pack.signatures.len() >= 50,
        "expected at least 50 signatures, found {}",
        pack.signatures.len()
    );

    let mut names = HashSet::new();
    for signature in &pack.signatures {
        assert!(!signature.name.is_empty(), "signature name is empty");
        assert!(
            names.insert(signature.name.clone()),
            "duplicate signature name: {}",
            signature.name
        );
        assert!(
            !signature.tests.is_empty(),
            "signature {} has no tests",
            signature.name
        );
        assert!(
            !signature.cpe.is_empty(),
            "signature {} has no CPE identifiers",
            signature.name
        );
        assert!(
            (60..=98).contains(&signature.accuracy),
            "signature {} has out-of-range accuracy {}",
            signature.name,
            signature.accuracy
        );
        for (test, pattern) in &signature.tests {
            assert!(
                OBSERVATION_KEYS.contains(&test.as_str()),
                "signature {} references unknown observation {}",
                signature.name,
                test
            );
            assert!(
                !pattern.is_empty(),
                "signature {} has an empty pattern for {}",
                signature.name,
                test
            );
            regex::Regex::new(pattern).unwrap_or_else(|error| {
                panic!(
                    "signature {} has an invalid regex {:?}: {error}",
                    signature.name, pattern
                )
            });
        }
    }
}

#[test]
fn committed_pack_covers_every_required_platform_family() {
    let pack = load_pack();
    let names: Vec<String> = pack
        .signatures
        .iter()
        .map(|signature| signature.name.to_lowercase())
        .collect();
    let count = |needle: &str| names.iter().filter(|name| name.contains(needle)).count();

    assert!(count("linux") >= 10, "not enough Linux signatures");
    assert!(count("windows") >= 8, "not enough Windows signatures");
    assert!(count("freebsd") >= 1, "missing FreeBSD");
    assert!(count("openbsd") >= 1, "missing OpenBSD");
    assert!(count("netbsd") >= 1, "missing NetBSD");
    assert!(count("macos") >= 1, "missing macOS");
    assert!(
        count("solaris") + count("illumos") >= 1,
        "missing Solaris/illumos"
    );
    assert!(count("android") >= 1, "missing Android");
    assert!(count("cisco") >= 1, "missing embedded/network devices");
}

#[test]
fn loaded_pack_ranks_the_most_specific_signature_first() {
    let pack = load_pack();

    let linux = observations(&[
        ("RESP", "TCP"),
        ("TTL", "64"),
        ("WINDOW", "64240"),
        ("DF", "1"),
        ("MSS", "1460"),
        ("OPT", "MSTNW"),
        ("TS", "1"),
        ("FLAGS", "SA"),
    ]);
    let matched = match_os(&pack, &linux).expect("Linux observations should match");
    assert!(
        matched.name.starts_with("Linux 6."),
        "expected a specific Linux 6.x match, got {}",
        matched.name
    );
    assert!(matched.accuracy >= 94);
    assert!(!matched.cpe.is_empty());

    let windows = observations(&[
        ("RESP", "TCP"),
        ("TTL", "128"),
        ("WINDOW", "8192"),
        ("DF", "1"),
        ("MSS", "1460"),
        ("OPT", "MNWNNS"),
        ("TS", "0"),
        ("FLAGS", "SA"),
    ]);
    let matched = match_os(&pack, &windows).expect("Windows observations should match");
    assert!(
        matched.name.contains("Windows"),
        "expected a Windows match, got {}",
        matched.name
    );
    assert!(matched.accuracy >= 90);
}

#[test]
fn loaded_pack_returns_none_for_unmatched_observations() {
    let pack = load_pack();
    let unmatched = observations(&[("RESP", "TCP"), ("TTL", "42"), ("WINDOW", "1234")]);
    assert!(match_os(&pack, &unmatched).is_none());
}
