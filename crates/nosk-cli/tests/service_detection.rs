//! Integration tests for pack-driven service and version detection.
//!
//! Everything runs against loopback listeners created by the test itself; no
//! root privileges and no external network access are required.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use nosk_common::{HostState, PortState, Protocol};
use nosk_core::{HostResult, ParsedPacket, PortResult, Provenance, ResponseEvidence};
use nosk_packs::{PackLoader, PortRange, ServiceMatch, ServicePack, ServiceProbe};
use nosk_probes::{detect_services, detect_services_where};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

/// Load the committed, signed service pack shipped under `packs/`.
fn committed_pack() -> ServicePack {
    PackLoader::new(packs_dir(), true)
        .expect("pack loader")
        .load_service()
        .expect("load committed service pack")
}

fn packs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packs")
}

/// Build an artificial port result for direct detection tests.
fn port_result(port: u16, proto: Protocol, state: PortState) -> PortResult {
    let parsed = ParsedPacket::from_fields(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        proto,
        Some(40_000),
        Some(port),
        None,
        None,
        None,
    );
    PortResult {
        port,
        proto,
        state,
        service: None,
        rtt: None,
        evidence: ResponseEvidence::new(&parsed, "test", Duration::ZERO),
        provenance: Provenance::Active {
            backend: "test".into(),
            technique: "connect".into(),
            shard: 0,
        },
    }
}

/// Build a loopback host with the given port results.
fn loopback_host(ports: &[(u16, Protocol, PortState)]) -> HostResult {
    let mut host = HostResult::new(IpAddr::V4(Ipv4Addr::LOCALHOST), HostState::Up);
    for (port, proto, state) in ports {
        host.upsert_port(port_result(*port, *proto, *state));
    }
    host
}

fn service_for(host: &HostResult, port: u16) -> Option<&nosk_core::Service> {
    host.ports
        .iter()
        .find(|result| result.port == port)
        .and_then(|result| result.service.as_ref())
}

/// Read and discard client data until the peer closes.
///
/// Closing a socket that still has unread inbound data makes Windows send an
/// RST, which can discard already-buffered response bytes on the client. Test
/// responders therefore drain their input instead of dropping the stream.
async fn drain_until_closed(stream: &mut tokio::net::TcpStream) {
    let mut buffer = [0u8; 1024];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(_)) => {}
        }
    }
}

/// Serve a fixed banner to every connection, forever.
fn spawn_banner_server(banner: &'static [u8]) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    listener
        .set_nonblocking(true)
        .expect("set nonblocking listener");
    let port = listener.local_addr().expect("local addr").port();
    tokio::spawn(async move {
        let listener = TcpListener::from_std(listener).expect("adopt listener");
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = stream.write_all(banner).await;
                drain_until_closed(&mut stream).await;
            });
        }
    });
    port
}

/// Accept connections and hold them open without ever writing.
fn spawn_silent_server() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    listener
        .set_nonblocking(true)
        .expect("set nonblocking listener");
    let port = listener.local_addr().expect("local addr").port();
    tokio::spawn(async move {
        let listener = TcpListener::from_std(listener).expect("adopt listener");
        let mut held = Vec::new();
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            held.push(stream);
        }
    });
    port
}

/// Serve an HTTP response after a fixed delay, forever.
fn spawn_delayed_http_server(delay: Duration) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    listener
        .set_nonblocking(true)
        .expect("set nonblocking listener");
    let port = listener.local_addr().expect("local addr").port();
    tokio::spawn(async move {
        let listener = TcpListener::from_std(listener).expect("adopt listener");
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let response =
                    b"HTTP/1.1 200 OK\r\nServer: test-http/2.0\r\nContent-Length: 0\r\n\r\n";
                let _ = stream.write_all(response).await;
                drain_until_closed(&mut stream).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn tcp_http_service_is_detected_with_product_and_version() {
    let port = spawn_banner_server(
        b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 0\r\n\r\n",
    );
    let mut hosts = vec![loopback_host(&[(port, Protocol::Tcp, PortState::Open)])];

    let identified = detect_services(&mut hosts, &committed_pack(), Duration::from_secs(2)).await;

    assert_eq!(identified, 1);
    let service = service_for(&hosts[0], port).expect("http service");
    assert_eq!(service.name, "http");
    assert_eq!(service.product.as_deref(), Some("nginx"));
    assert_eq!(service.version.as_deref(), Some("1.24.0"));
    assert!(
        service.confidence >= 90,
        "confidence was {}",
        service.confidence
    );
    assert!(service
        .banner
        .as_deref()
        .unwrap_or_default()
        .contains("HTTP/1.1"));
}

#[tokio::test]
async fn tcp_ssh_banner_is_detected_with_product_and_version() {
    let port = spawn_banner_server(b"SSH-2.0-OpenSSH_9.6\r\n");
    let mut hosts = vec![loopback_host(&[(port, Protocol::Tcp, PortState::Open)])];

    let identified = detect_services(&mut hosts, &committed_pack(), Duration::from_secs(2)).await;

    assert_eq!(identified, 1);
    let service = service_for(&hosts[0], port).expect("ssh service");
    assert_eq!(service.name, "ssh");
    assert_eq!(service.product.as_deref(), Some("OpenSSH"));
    assert_eq!(service.version.as_deref(), Some("9.6"));
    assert!(service.confidence >= 90);
}

#[tokio::test]
async fn silent_tcp_listener_is_not_misidentified() {
    let port = spawn_silent_server();
    let mut hosts = vec![loopback_host(&[(port, Protocol::Tcp, PortState::Open)])];

    let started = Instant::now();
    let identified =
        detect_services(&mut hosts, &committed_pack(), Duration::from_millis(300)).await;

    assert_eq!(identified, 0);
    assert!(service_for(&hosts[0], port).is_none());
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "silent-port detection took {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn udp_service_is_detected_from_a_pack_probe() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let port = socket.local_addr().expect("local addr").port();
    tokio::spawn(async move {
        let mut buffer = [0u8; 128];
        loop {
            let Ok((read, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            if &buffer[..read] == b"PING" {
                let _ = socket.send_to(b"PONG mock/1.2.3", peer).await;
            }
        }
    });

    let mut pack = ServicePack {
        common_ports: Vec::new(),
        probes: vec![ServiceProbe {
            name: "mock-udp".into(),
            protocol: Protocol::Udp,
            ports: vec![PortRange::new(port, port)],
            payload: b"PING".to_vec(),
            post_delay: Duration::ZERO,
        }],
        matches: vec![ServiceMatch {
            probe_name: "mock-udp".into(),
            pattern: r"^PONG mock/([0-9.]+)".into(),
            service: "mock-udp".into(),
            product: Some("MockUDP".into()),
            version_tpl: Some("$1".into()),
            cpe: Vec::new(),
            soft: false,
        }],
    };
    let mut hosts = vec![loopback_host(&[(port, Protocol::Udp, PortState::Open)])];

    let identified = detect_services(&mut hosts, &pack, Duration::from_secs(2)).await;

    assert_eq!(identified, 1);
    let service = service_for(&hosts[0], port).expect("udp service");
    assert_eq!(service.name, "mock-udp");
    assert_eq!(service.product.as_deref(), Some("MockUDP"));
    assert_eq!(service.version.as_deref(), Some("1.2.3"));
    assert!(service.confidence >= 90);

    // The same pack without a probe for the port must leave it unidentified.
    pack.probes.clear();
    let mut hosts = vec![loopback_host(&[(port, Protocol::Udp, PortState::Open)])];
    assert_eq!(
        detect_services(&mut hosts, &pack, Duration::from_millis(200)).await,
        0
    );
    assert!(service_for(&hosts[0], port).is_none());
}

#[tokio::test]
async fn many_open_ports_are_detected_in_parallel() {
    let delay = Duration::from_millis(400);
    let ports: Vec<u16> = (0..16).map(|_| spawn_delayed_http_server(delay)).collect();
    let results: Vec<(u16, Protocol, PortState)> = ports
        .iter()
        .map(|port| (*port, Protocol::Tcp, PortState::Open))
        .collect();
    let mut hosts = vec![loopback_host(&results)];

    let started = Instant::now();
    let identified = detect_services(&mut hosts, &committed_pack(), Duration::from_secs(2)).await;
    let elapsed = started.elapsed();

    assert_eq!(identified, ports.len());
    for port in &ports {
        let service = service_for(&hosts[0], *port).expect("service on every port");
        assert_eq!(service.name, "http");
    }
    // Serial probing would take at least 16 * 400ms = 6.4s; the bounded
    // concurrency path finishes in roughly one delayed round trip.
    assert!(
        elapsed < Duration::from_secs(5),
        "parallel detection took {elapsed:?}"
    );
}

#[tokio::test]
async fn closed_port_is_left_untouched() {
    let port = 9_999;
    let mut hosts = vec![loopback_host(&[(port, Protocol::Tcp, PortState::Closed)])];

    let started = Instant::now();
    let identified = detect_services(&mut hosts, &committed_pack(), Duration::from_secs(1)).await;

    assert_eq!(identified, 0);
    assert!(service_for(&hosts[0], port).is_none());
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn committed_pack_covers_expected_services() {
    let pack = committed_pack();
    assert!(
        (40..=60).contains(&pack.probes.len()),
        "expected 40-60 probes, found {}",
        pack.probes.len()
    );
    assert!(
        pack.matches.len() >= 60,
        "expected at least 60 matchers, found {}",
        pack.matches.len()
    );
    assert_eq!(pack.common_ports.len(), 1000);
    assert_eq!(pack.common_ports.first().copied(), Some(80));
    assert!(pack.common_ports.contains(&443));
    assert!(pack.common_ports.contains(&6379));

    let names = |port: u16, proto: Protocol| -> Vec<String> {
        pack.probes_for(port, proto)
            .iter()
            .map(|probe| probe.name.clone())
            .collect()
    };

    for (port, expected) in [
        (80u16, "http"),
        (3000, "http"),
        (8080, "http"),
        (22, "ssh"),
        (2222, "ssh"),
        (21, "ftp"),
        (25, "smtp"),
        (587, "smtp"),
        (110, "pop3"),
        (143, "imap"),
        (23, "telnet"),
        (3306, "mysql"),
        (5432, "postgres"),
        (6379, "redis"),
        (11211, "memcached"),
        (27017, "mongodb"),
        (27018, "mongodb"),
        (3389, "rdp"),
        (5900, "vnc"),
        (6667, "irc"),
        (1433, "mssql"),
        (9200, "elasticsearch"),
        (5601, "kibana"),
        (2375, "docker"),
        (6443, "k8s-tls"),
        (2181, "zookeeper"),
        (9042, "cassandra"),
        (5984, "couchdb"),
        (15672, "rabbitmq"),
        (389, "ldap"),
        (873, "rsync"),
        (119, "nntp"),
        (113, "ident"),
        (6000, "x11"),
        (6009, "x11"),
        (111, "rpcbind"),
        (5060, "sip-tcp"),
    ] {
        let found = names(port, Protocol::Tcp);
        assert!(
            found.iter().any(|name| name == expected),
            "port {port}: expected probe {expected}, found {found:?}"
        );
    }

    for (port, expected) in [
        (443u16, "tls-web"),
        (8443, "tls-web"),
        (9443, "tls-web"),
        (993, "imaps"),
        (995, "pop3s"),
        (465, "smtps"),
        (636, "ldaps"),
        (853, "dot"),
        (5061, "sips"),
        (5986, "winrm-tls"),
        (2376, "docker-tls"),
    ] {
        let found = names(port, Protocol::Tcp);
        assert!(
            found.iter().any(|name| name == expected),
            "port {port}: expected TLS probe {expected}, found {found:?}"
        );
    }

    for (port, expected) in [
        (53u16, "dns"),
        (123, "ntp"),
        (161, "snmp"),
        (5353, "mdns"),
        (1900, "ssdp"),
        (5060, "sip"),
    ] {
        let found = names(port, Protocol::Udp);
        assert!(
            found.iter().any(|name| name == expected),
            "UDP port {port}: expected probe {expected}, found {found:?}"
        );
    }

    // The generic fallbacks exist and are only resolved by name.
    let null = pack.probes_by_name("null");
    assert_eq!(null.len(), 1);
    assert!(null[0].ports.is_empty());
    let tls = pack.probes_by_name("tls");
    assert_eq!(tls.len(), 1);
    assert!(tls[0].ports.is_empty());
    assert!(!pack.probes_by_name("http").is_empty());
}

#[tokio::test]
async fn detection_can_be_restricted_to_promoted_hosts() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static CONNECTIONS: AtomicUsize = AtomicUsize::new(0);

    // A minimal HTTP responder on loopback.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        let listener = TcpListener::from_std(listener).expect("adopt");
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            CONNECTIONS.fetch_add(1, Ordering::Relaxed);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nServer: promoted/1.0\r\n\r\n")
                .await;
            drain_until_closed(&mut stream).await;
        }
    });

    let pack = committed_pack();
    let mut excluded = vec![loopback_host(&[(port, Protocol::Tcp, PortState::Open)])];
    let identified =
        detect_services_where(&mut excluded, &pack, Duration::from_millis(500), |_| false).await;
    assert_eq!(identified, 0);
    assert!(service_for(&excluded[0], port).is_none());

    let mut included = vec![loopback_host(&[(port, Protocol::Tcp, PortState::Open)])];
    let identified =
        detect_services_where(&mut included, &pack, Duration::from_millis(500), |_| true).await;
    assert_eq!(identified, 1);
    assert_eq!(
        service_for(&included[0], port).map(|service| service.name.as_str()),
        Some("http")
    );
}
