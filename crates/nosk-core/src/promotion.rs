//! Stateless-to-stateful promotion policy.
//!
//! The differentiating behaviour of noskscan: a cheap stateless sweep finds
//! responsive hosts, and only those hosts are re-probed with the stateful
//! version/OS/script pipeline.

use std::net::IpAddr;
use std::time::Duration;

use crate::correlation::{ResponseEvidence, Verdict};

/// Rule that decides whether a stateless response escalates a host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromotionRule {
    /// Promote on any response, including closed-port resets.
    OnAnyResponse,
    /// Promote only when a port is open.
    OnOpenOnly,
    /// Promote hosts that responded within the given RTT.
    OnFastResponders(Duration),
    /// Never promote; stateless only.
    Never,
}

/// A promotion decision emitted by a stateless worker.
#[derive(Clone, Debug)]
pub struct PromotionEvent {
    /// Host to promote.
    pub target: IpAddr,
    /// Evidence that triggered promotion.
    pub evidence: ResponseEvidence,
}

/// Apply a promotion rule to a verdict.
#[derive(Clone, Copy, Debug)]
pub struct PromotionPolicy {
    rule: PromotionRule,
}

impl PromotionPolicy {
    /// Create a policy from a rule.
    pub const fn new(rule: PromotionRule) -> Self {
        Self { rule }
    }

    /// Return the configured rule.
    pub const fn rule(&self) -> PromotionRule {
        self.rule
    }

    /// Return `true` when a verdict should escalate the host.
    pub fn should_promote(&self, verdict: &Verdict) -> bool {
        match self.rule {
            PromotionRule::OnAnyResponse => !matches!(verdict, Verdict::Filtered { .. }),
            PromotionRule::OnOpenOnly => matches!(verdict, Verdict::Open { .. }),
            PromotionRule::OnFastResponders(threshold) => {
                !matches!(verdict, Verdict::Filtered { .. }) && verdict.evidence().rtt <= threshold
            }
            PromotionRule::Never => false,
        }
    }

    /// Build a promotion event when the rule fires.
    pub fn event_for(&self, target: IpAddr, verdict: &Verdict) -> Option<PromotionEvent> {
        if self.should_promote(verdict) {
            Some(PromotionEvent {
                target,
                evidence: verdict.evidence().clone(),
            })
        } else {
            None
        }
    }
}

/// The ports a promoted host should be re-probed on.
///
/// Only open ports carry service information; the caller normally passes the
/// open ports from the stateless phase.
pub fn promoted_ports(verdicts: &[(u16, Verdict)]) -> Vec<u16> {
    let mut ports: Vec<u16> = verdicts
        .iter()
        .filter(|(_, verdict)| matches!(verdict, Verdict::Open { .. }))
        .map(|(port, _)| *port)
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::correlation::Verdict;
    use crate::packet::ParsedPacket;
    use nosk_common::Protocol;

    fn evidence(rtt: Duration) -> ResponseEvidence {
        ResponseEvidence::new(&ParsedPacket::default(), "test", rtt)
    }

    #[test]
    fn any_response_promotes_closed_but_not_filtered() {
        let policy = PromotionPolicy::new(PromotionRule::OnAnyResponse);
        assert!(policy.should_promote(&Verdict::Closed {
            evidence: evidence(Duration::from_millis(1))
        }));
        assert!(!policy.should_promote(&Verdict::Filtered {
            evidence: evidence(Duration::from_millis(1))
        }));
    }

    #[test]
    fn open_only_ignores_closed() {
        let policy = PromotionPolicy::new(PromotionRule::OnOpenOnly);
        assert!(!policy.should_promote(&Verdict::Closed {
            evidence: evidence(Duration::ZERO)
        }));
        assert!(policy.should_promote(&Verdict::Open {
            evidence: evidence(Duration::ZERO)
        }));
    }

    #[test]
    fn fast_responders_respect_threshold() {
        let policy =
            PromotionPolicy::new(PromotionRule::OnFastResponders(Duration::from_millis(10)));
        assert!(policy.should_promote(&Verdict::Open {
            evidence: evidence(Duration::from_millis(5))
        }));
        assert!(!policy.should_promote(&Verdict::Open {
            evidence: evidence(Duration::from_millis(50))
        }));
    }

    #[test]
    fn promoted_ports_are_open_only_and_deduped() {
        let list = vec![
            (
                80,
                Verdict::Open {
                    evidence: evidence(Duration::ZERO),
                },
            ),
            (
                443,
                Verdict::Closed {
                    evidence: evidence(Duration::ZERO),
                },
            ),
            (
                80,
                Verdict::Open {
                    evidence: evidence(Duration::ZERO),
                },
            ),
        ];
        assert_eq!(promoted_ports(&list), vec![80]);
        let _ = Protocol::Tcp;
    }
}
