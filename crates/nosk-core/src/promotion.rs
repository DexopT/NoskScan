//! Stateless-to-stateful promotion policy.
//!
//! The differentiating behaviour of noskscan: a cheap stateless sweep finds
//! responsive hosts, and only those hosts are re-probed with the stateful
//! version/OS/script pipeline.

use std::net::IpAddr;
use std::time::Duration;

use nosk_common::config::PromotionMode;
use nosk_common::PortState;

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

impl From<PromotionMode> for PromotionRule {
    fn from(mode: PromotionMode) -> Self {
        match mode {
            PromotionMode::OnAnyResponse => Self::OnAnyResponse,
            PromotionMode::OnOpenOnly => Self::OnOpenOnly,
            PromotionMode::Never => Self::Never,
        }
    }
}

/// A promotion decision emitted by a stateless worker.
#[derive(Clone, Debug)]
pub struct PromotionEvent {
    /// Host to promote.
    pub target: IpAddr,
    /// Evidence from the best verdict that fired the policy.
    pub evidence: ResponseEvidence,
    /// Ports worth deep probing, sorted and deduplicated.
    ///
    /// Closed-only promotions leave this empty: the host is escalated for OS
    /// detection even though no port carries service information.
    pub promoted_ports: Vec<u16>,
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
        self.should_promote_port(verdict.state(), verdict.evidence().rtt)
    }

    /// Return `true` when a classified port state should escalate the host.
    ///
    /// This is the state/RTT form of [`Self::should_promote`], used by the
    /// engine after sweep verdicts have been merged into port results.
    pub fn should_promote_port(&self, state: PortState, rtt: Duration) -> bool {
        match self.rule {
            PromotionRule::OnAnyResponse => state != PortState::Filtered,
            PromotionRule::OnOpenOnly => state == PortState::Open,
            PromotionRule::OnFastResponders(threshold) => {
                state != PortState::Filtered && rtt <= threshold
            }
            PromotionRule::Never => false,
        }
    }

    /// Build a promotion event when the rule fires.
    ///
    /// `promoted_ports` is sorted and deduplicated before it is stored.
    pub fn event_for(
        &self,
        target: IpAddr,
        verdict: &Verdict,
        mut promoted_ports: Vec<u16>,
    ) -> Option<PromotionEvent> {
        if self.should_promote(verdict) {
            promoted_ports.sort_unstable();
            promoted_ports.dedup();
            Some(PromotionEvent {
                target,
                evidence: verdict.evidence().clone(),
                promoted_ports,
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
    fn modes_map_to_rules() {
        assert_eq!(
            PromotionRule::from(PromotionMode::OnAnyResponse),
            PromotionRule::OnAnyResponse
        );
        assert_eq!(
            PromotionRule::from(PromotionMode::OnOpenOnly),
            PromotionRule::OnOpenOnly
        );
        assert_eq!(
            PromotionRule::from(PromotionMode::Never),
            PromotionRule::Never
        );
    }

    #[test]
    fn state_form_matches_verdict_form() {
        let policy = PromotionPolicy::new(PromotionRule::OnAnyResponse);
        assert!(policy.should_promote_port(PortState::Closed, Duration::ZERO));
        assert!(!policy.should_promote_port(PortState::Filtered, Duration::ZERO));
        let open_only = PromotionPolicy::new(PromotionRule::OnOpenOnly);
        assert!(open_only.should_promote_port(PortState::Open, Duration::ZERO));
        assert!(!open_only.should_promote_port(PortState::Closed, Duration::ZERO));
    }

    #[test]
    fn event_for_records_sorted_deduped_ports() {
        let policy = PromotionPolicy::new(PromotionRule::OnAnyResponse);
        let target: IpAddr = "192.0.2.5".parse().expect("address");
        let event = policy
            .event_for(
                target,
                &Verdict::Closed {
                    evidence: evidence(Duration::from_millis(3)),
                },
                vec![443, 80, 443],
            )
            .expect("promotion");
        assert_eq!(event.target, target);
        assert_eq!(event.promoted_ports, vec![80, 443]);
        assert!(policy
            .event_for(
                target,
                &Verdict::Filtered {
                    evidence: evidence(Duration::ZERO),
                },
                vec![80],
            )
            .is_none());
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
