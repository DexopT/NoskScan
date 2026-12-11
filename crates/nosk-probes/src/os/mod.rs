//! OS fingerprint probing, observation extraction, and signature matching.
//!
//! The OS fingerprinting half of a scan is split into three cooperating
//! modules:
//!
//! * [`probe_suite`] defines the canonical Nmap-style probe suite (exactly
//!   [`probe_suite::PROBE_COUNT`] probes covering TSEQ, T1-T7, U1, and IE).
//! * [`extract`] turns raw IPv4 responses into the `(test, value)` observation
//!   pairs a signature is written against.
//! * [`fingerprint`] sends the suite through a transport, collects responses
//!   until a deadline, and matches them against a signed [`nosk_packs::OsPack`].
//!
//! [`match_os`] itself is pure and pack-driven: probe payloads and regexes are
//! never compiled into the analyzer.

use nosk_core::OsMatch;
use nosk_packs::OsPack;
use regex::Regex;
use tracing::warn;

pub mod extract;
pub mod fingerprint;
pub mod probe_suite;

/// Match extracted fingerprint observations against a signature corpus.
///
/// `observations` contains `(test, value)` pairs extracted from the OS probe
/// suite. A signature matches when every one of its tests matches the
/// corresponding observation. The highest-accuracy match wins; ties keep the
/// earlier signature in pack order.
pub fn match_os(pack: &OsPack, observations: &[(String, String)]) -> Option<OsMatch> {
    let mut best: Option<OsMatch> = None;
    for signature in &pack.signatures {
        if signature.tests.is_empty() {
            continue;
        }
        let all_match = signature.tests.iter().all(|(name, pattern)| {
            let Some((_, value)) = observations
                .iter()
                .find(|(observed_name, _)| observed_name == name)
            else {
                return false;
            };
            match Regex::new(pattern) {
                Ok(regex) => regex.is_match(value),
                Err(err) => {
                    warn!(pattern = %pattern, error = %err, "invalid OS signature regex");
                    false
                }
            }
        });
        if !all_match {
            continue;
        }
        let candidate = OsMatch {
            name: signature.name.clone(),
            accuracy: signature.accuracy,
            cpe: signature.cpe.clone(),
            classes: Vec::new(),
        };
        let replace = best
            .as_ref()
            .map(|current| candidate.accuracy > current.accuracy)
            .unwrap_or(true);
        if replace {
            best = Some(candidate);
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use nosk_packs::OsSignature;

    fn pack() -> OsPack {
        OsPack {
            signatures: vec![
                OsSignature {
                    name: "Linux 5.x".into(),
                    accuracy: 92,
                    tests: vec![
                        ("TTL".into(), "^6[0-4]$".into()),
                        ("WINDOW".into(), "^6[0-9]{4}$".into()),
                    ],
                    cpe: vec!["cpe:/o:linux:linux_kernel:5".into()],
                },
                OsSignature {
                    name: "Generic Unix".into(),
                    accuracy: 60,
                    tests: vec![("TTL".into(), "^6[0-4]$".into())],
                    cpe: Vec::new(),
                },
            ],
        }
    }

    #[test]
    fn selects_highest_accuracy_match() {
        let observations = vec![
            ("TTL".to_string(), "64".to_string()),
            ("WINDOW".to_string(), "64240".to_string()),
        ];
        let matched = match_os(&pack(), &observations).expect("match");
        assert_eq!(matched.name, "Linux 5.x");
        assert_eq!(matched.accuracy, 92);
    }

    #[test]
    fn falls_back_to_partial_signature() {
        let observations = vec![("TTL".to_string(), "63".to_string())];
        let matched = match_os(&pack(), &observations).expect("match");
        assert_eq!(matched.name, "Generic Unix");
    }

    #[test]
    fn no_match_returns_none() {
        let observations = vec![("TTL".to_string(), "128".to_string())];
        assert!(match_os(&pack(), &observations).is_none());
    }

    #[test]
    fn empty_observations_return_none() {
        assert!(match_os(&pack(), &[]).is_none());
    }

    #[test]
    fn malformed_regex_is_ignored() {
        let broken = OsPack {
            signatures: vec![OsSignature {
                name: "Broken".into(),
                accuracy: 99,
                tests: vec![("TTL".into(), "([".into())],
                cpe: vec!["cpe:/o:broken".into()],
            }],
        };
        let observations = vec![("TTL".to_string(), "64".to_string())];
        assert!(match_os(&broken, &observations).is_none());
    }
}
