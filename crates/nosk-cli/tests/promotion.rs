//! Promotion-pipeline integration tests against loopback listeners.

use std::net::IpAddr;
use std::time::Duration;

use nosk_common::{
    DiscoveryConfig, DiscoveryMode, PromotionMode, ScanConfig, ScanTechnique, TimingProfile,
    TimingTemplate, TransportChoice,
};
use tokio::net::TcpListener;

fn scan_config(port: u16, promotion: PromotionMode) -> ScanConfig {
    ScanConfig {
        targets: vec!["127.0.0.1".parse().expect("target")],
        ports: format!("{port}").parse().expect("ports"),
        techniques: vec![ScanTechnique::Connect],
        discovery: DiscoveryConfig {
            mode: DiscoveryMode::None,
            tcp_ports: Vec::new(),
        },
        timing: TimingProfile::for_template(TimingTemplate::T4),
        transport: TransportChoice::Async,
        promotion,
        ..ScanConfig::default()
    }
}

async fn spawn_listener() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        loop {
            if let Ok((stream, _)) = listener.accept().await {
                std::mem::forget(stream);
            }
        }
    });
    port
}

fn promoted(outcome: &nosk_core::ScanOutcome) -> Vec<(IpAddr, Vec<u16>)> {
    outcome
        .promotions
        .iter()
        .map(|event| (event.target, event.promoted_ports.clone()))
        .collect()
}

#[tokio::test]
async fn on_open_only_promotes_only_the_host_with_an_open_port() {
    let port = spawn_listener().await;
    let outcome = nosk_cli::scan_with(scan_config(port, PromotionMode::OnOpenOnly))
        .await
        .expect("scan");
    let events = promoted(&outcome);
    assert_eq!(events.len(), 1, "unexpected events: {events:?}");
    assert_eq!(events[0].0, "127.0.0.1".parse::<IpAddr>().expect("ip"));
    assert_eq!(events[0].1, vec![port]);
}

#[tokio::test]
async fn on_any_response_promotes_the_open_host() {
    let port = spawn_listener().await;
    let outcome = nosk_cli::scan_with(scan_config(port, PromotionMode::OnAnyResponse))
        .await
        .expect("scan");
    let events = promoted(&outcome);
    assert_eq!(
        events,
        vec![("127.0.0.1".parse::<IpAddr>().expect("ip"), vec![port])]
    );
}

#[tokio::test]
async fn never_mode_emits_no_promotions() {
    let port = spawn_listener().await;
    let outcome = nosk_cli::scan_with(scan_config(port, PromotionMode::Never))
        .await
        .expect("scan");
    assert!(outcome.promotions.is_empty());
    assert_eq!(outcome.hosts.len(), 1, "sweep results stay complete");
}

#[tokio::test]
async fn promotions_are_deterministic_for_a_fixed_seed() {
    let port = spawn_listener().await;
    let mut first = scan_config(port, PromotionMode::OnAnyResponse);
    first.seed = Some(7);
    let mut second = first.clone();
    second.seed = Some(7);
    let first = nosk_cli::scan_with(first).await.expect("scan");
    let second = nosk_cli::scan_with(second).await.expect("scan");
    assert_eq!(promoted(&first), promoted(&second));
    let _ = Duration::from_millis(1);
}
