//! Active IPv4 OS fingerprinting over the raw packet transport.
//!
//! The flow is: build the canonical probe suite, send every probe with a
//! unique source port, collect responses until the deadline, turn them into
//! observations with [`crate::os::extract`], and rank them against the signed
//! [`OsPack`] with [`crate::os::match_os`].
//!
//! Only IPv4 targets are supported. The raw transport builds IPv4 headers and
//! IPv6 targets are rejected with a clear configuration error.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use nosk_common::{Error, Interface, Protocol, Result};
use nosk_core::{parse, OsMatch, ParsedPacket};
use nosk_packs::OsPack;
use nosk_transport::{RawTransport, Transport};
use tracing::warn;

use super::extract;
use super::match_os;
use super::probe_suite::{self, ProbeSpec};

/// First source port allocated to a probe.
///
/// Probe `i` in [`probe_suite::suite`] sends from `PROBE_SRC_PORT_BASE + i`, so
/// a response's destination port identifies the probe that triggered it.
pub const PROBE_SRC_PORT_BASE: u16 = 32_000;

/// Size of the receive buffer used while collecting responses.
const RECV_BUFFER_BYTES: usize = 256 * 1024;

/// Fingerprint `target` through a freshly opened raw IPv4 transport.
///
/// This is the blocking half of [`fingerprint_host`]. It returns
/// [`Error::Privilege`] when the process may not open raw sockets, and
/// [`Error::TransportUnavailable`] when the interface has no IPv4 address.
pub fn fingerprint_with_transport(
    interface: &Interface,
    target: Ipv4Addr,
    pack: &OsPack,
    timeout: Duration,
) -> Result<Option<OsMatch>> {
    let transport = RawTransport::open(interface)?;
    fingerprint_over_transport(&transport, target, pack, timeout)
}

/// Fingerprint `target` through an already opened transport.
///
/// This is the transport-agnostic core of the module: it sends the probe suite,
/// waits up to `timeout` for responses, extracts observations, and calls the
/// pack matcher. Send or receive failures are logged and degrade to
/// [`Ok(None)`] rather than aborting the scan; `None` also means the host
/// answered nothing at all.
pub fn fingerprint_over_transport(
    transport: &dyn Transport,
    target: Ipv4Addr,
    pack: &OsPack,
    timeout: Duration,
) -> Result<Option<OsMatch>> {
    let probes = probe_suite::suite();
    let outbound = probe_suite::build_suite(target, PROBE_SRC_PORT_BASE);

    match transport.send_batch(&outbound) {
        Ok(sent) if sent < outbound.len() => warn!(
            target = %target,
            sent,
            expected = outbound.len(),
            "OS probe batch was only partially accepted"
        ),
        Ok(_) => {}
        Err(error) => {
            warn!(
                target = %target,
                error = %error,
                "OS probe batch was rejected; no fingerprint available"
            );
            return Ok(None);
        }
    }

    let responses = collect_responses(transport, target, timeout)?;
    if responses.is_empty() {
        return Ok(None);
    }

    let paired = pair_responses(probes, &responses);
    let primary: Vec<ParsedPacket> = if paired.is_empty() {
        responses.clone()
    } else {
        paired.iter().map(|(_, packet)| (*packet).clone()).collect()
    };

    let mut observations = extract::extract_observations(&primary);
    for (probe, packet) in &paired {
        observations.extend(extract::extract_probe_observations(probe.name, packet));
    }

    Ok(match_os(pack, &observations))
}

/// Fingerprint an IPv4 or IPv6 target, rejecting IPv6 with a clear error.
///
/// This is a convenience wrapper for callers that hold an [`IpAddr`]; use
/// [`fingerprint_with_transport`] when the address family is already known.
pub fn fingerprint_target(
    interface: &Interface,
    target: IpAddr,
    pack: &OsPack,
    timeout: Duration,
) -> Result<Option<OsMatch>> {
    match target {
        IpAddr::V4(target) => fingerprint_with_transport(interface, target, pack, timeout),
        IpAddr::V6(_) => Err(Error::Config(
            "OS fingerprinting supports IPv4 targets only; IPv6 is not implemented".into(),
        )),
    }
}

/// Fingerprint an IPv4 target asynchronously.
///
/// The probe loop is blocking because raw sockets are blocking, so it runs on
/// the blocking pool.
pub async fn fingerprint_host(
    interface: &Interface,
    target: Ipv4Addr,
    pack: &OsPack,
    timeout: Duration,
) -> Result<Option<OsMatch>> {
    let interface = interface.clone();
    let pack = pack.clone();
    tokio::task::spawn_blocking(move || {
        fingerprint_with_transport(&interface, target, &pack, timeout)
    })
    .await
    .map_err(|error| Error::Other(format!("OS fingerprint task failed: {error}")))?
}

fn collect_responses(
    transport: &dyn Transport,
    target: Ipv4Addr,
    timeout: Duration,
) -> Result<Vec<ParsedPacket>> {
    let deadline = Instant::now() + timeout;
    let mut buffer = vec![0u8; RECV_BUFFER_BYTES];
    let mut responses: Vec<ParsedPacket> = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let frames = match transport.recv_batch(&mut buffer, remaining) {
            Ok(frames) => frames,
            Err(error) => {
                warn!(
                    target = %target,
                    error = %error,
                    "OS response receive failed; using the responses collected so far"
                );
                break;
            }
        };
        if frames.is_empty() {
            break;
        }
        for frame in frames {
            let Some(packet) = parse(frame) else {
                continue;
            };
            if packet.src == Some(IpAddr::V4(target)) {
                responses.push(packet);
            }
        }
        if responses.len() >= probe_suite::PROBE_COUNT {
            break;
        }
    }
    Ok(responses)
}

fn pair_responses<'a>(
    probes: &'a [ProbeSpec],
    packets: &'a [ParsedPacket],
) -> Vec<(&'a ProbeSpec, &'a ParsedPacket)> {
    let mut used = vec![false; packets.len()];
    let mut paired = Vec::with_capacity(probes.len());
    for (index, probe) in probes.iter().enumerate() {
        let src_port = PROBE_SRC_PORT_BASE.wrapping_add(index as u16);
        let mut found = None;
        for (packet_index, packet) in packets.iter().enumerate() {
            if !used[packet_index] && response_matches_probe(packet, probe, src_port) {
                found = Some((packet_index, packet));
                break;
            }
        }
        if let Some((packet_index, packet)) = found {
            used[packet_index] = true;
            paired.push((probe, packet));
        }
    }
    paired
}

fn response_matches_probe(packet: &ParsedPacket, probe: &ProbeSpec, src_port: u16) -> bool {
    if packet.protocol == Some(Protocol::Icmp) {
        if let Some((_source, embedded_src_port, _dst_port)) = packet.embedded_tuple() {
            return embedded_src_port == src_port;
        }
        // ICMP echo replies carry no embedded packet; match them by payload
        // length, which differs between IE1 (120 bytes) and IE2 (150 bytes).
        return probe.protocol == Protocol::Icmp && packet.payload.len() == probe.payload.len();
    }
    packet.dst_port == Some(src_port)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use nosk_packs::OsSignature;
    use nosk_transport::{OutboundPacket, TransportCaps};

    use super::*;

    struct MockTransport {
        frames: Mutex<Vec<Vec<u8>>>,
        sent: AtomicUsize,
    }

    impl MockTransport {
        fn new(frames: Vec<Vec<u8>>) -> Self {
            Self {
                frames: Mutex::new(frames),
                sent: AtomicUsize::new(0),
            }
        }

        fn sent(&self) -> usize {
            self.sent.load(Ordering::Relaxed)
        }
    }

    impl Transport for MockTransport {
        fn caps(&self) -> TransportCaps {
            TransportCaps::default()
        }

        fn send_batch(&self, packets: &[OutboundPacket]) -> Result<usize> {
            self.sent.fetch_add(packets.len(), Ordering::Relaxed);
            Ok(packets.len())
        }

        fn recv_batch<'a>(
            &'a self,
            buffer: &'a mut [u8],
            _timeout: Duration,
        ) -> Result<Vec<&'a [u8]>> {
            let frames = {
                let mut guard = self.frames.lock().expect("mock transport lock");
                std::mem::take(&mut *guard)
            };
            let mut remaining: &mut [u8] = buffer;
            let mut output = Vec::with_capacity(frames.len());
            for frame in &frames {
                if frame.len() > remaining.len() {
                    break;
                }
                let (slot, rest) = remaining.split_at_mut(frame.len());
                slot.copy_from_slice(frame);
                output.push(&*slot);
                remaining = rest;
            }
            Ok(output)
        }

        fn name(&self) -> &'static str {
            "mock"
        }
    }

    fn tcp_response(dst_port: u16) -> Vec<u8> {
        let options: [u8; 20] = [
            2, 4, 0x05, 0xb4, // MSS 1460
            4, 2, // SACK permitted
            8, 10, // timestamp
            0, 0, 0x04, 0xd2, // value 1234
            0, 0, 0, 0, // echo 0
            1, // NOP
            3, 3, 10, // window scale 10
        ];
        let total = 20 + 20 + options.len();
        let mut frame = vec![0u8; total];
        frame[0] = 0x45;
        frame[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        frame[4..6].copy_from_slice(&1_000u16.to_be_bytes());
        frame[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        frame[8] = 64;
        frame[9] = 6;
        frame[12..16].copy_from_slice(&[192, 0, 2, 1]);
        frame[16..20].copy_from_slice(&[127, 0, 0, 1]);
        let tcp = &mut frame[20..];
        tcp[0..2].copy_from_slice(&80u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&1_000u32.to_be_bytes());
        tcp[12] = (((20 + options.len()) / 4) as u8) << 4;
        tcp[13] = 0b0001_0010; // SYN + ACK
        tcp[14..16].copy_from_slice(&64_240u16.to_be_bytes());
        tcp[20..].copy_from_slice(&options);
        frame
    }

    fn mock_pack() -> OsPack {
        OsPack {
            signatures: vec![OsSignature {
                name: "Mock Linux".into(),
                accuracy: 90,
                tests: vec![
                    ("TTL".into(), "^64$".into()),
                    ("WINDOW".into(), "^64240$".into()),
                    ("DF".into(), "^1$".into()),
                    ("MSS".into(), "^1460$".into()),
                    ("OPT".into(), "^MSTNW$".into()),
                    ("FLAGS".into(), "^SA$".into()),
                ],
                cpe: vec!["cpe:/o:linux:linux_kernel".into()],
            }],
        }
    }

    fn t1_source_port() -> u16 {
        let index = probe_suite::suite()
            .iter()
            .position(|probe| probe.name == "T1")
            .expect("T1 probe");
        PROBE_SRC_PORT_BASE + index as u16
    }

    #[test]
    fn fingerprint_over_transport_extracts_and_matches() {
        let transport = MockTransport::new(vec![tcp_response(t1_source_port())]);
        let matched = fingerprint_over_transport(
            &transport,
            Ipv4Addr::new(192, 0, 2, 1),
            &mock_pack(),
            Duration::from_millis(100),
        )
        .expect("fingerprint")
        .expect("match");
        assert_eq!(matched.name, "Mock Linux");
        assert_eq!(matched.accuracy, 90);
        assert_eq!(transport.sent(), probe_suite::PROBE_COUNT);
    }

    #[test]
    fn fingerprint_over_transport_returns_none_without_responses() {
        let transport = MockTransport::new(Vec::new());
        let matched = fingerprint_over_transport(
            &transport,
            Ipv4Addr::new(192, 0, 2, 1),
            &mock_pack(),
            Duration::from_millis(20),
        )
        .expect("fingerprint");
        assert!(matched.is_none());
    }

    #[test]
    fn ipv6_targets_are_rejected_with_a_config_error() {
        let interface = dummy_interface();
        let error = fingerprint_target(
            &interface,
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            &OsPack::default(),
            Duration::from_millis(10),
        )
        .expect_err("IPv6 must be rejected");
        assert!(matches!(error, Error::Config(message) if message.contains("IPv4")));
    }

    #[tokio::test]
    async fn fingerprint_host_without_privileges_returns_privilege_error() {
        let Some(interface) = interface_with_ipv4() else {
            return;
        };
        let result = fingerprint_host(
            &interface,
            Ipv4Addr::new(192, 0, 2, 1),
            &mock_pack(),
            Duration::from_millis(50),
        )
        .await;
        if nosk_transport::is_privileged() {
            assert!(
                result.is_ok(),
                "privileged fingerprint attempt should degrade to Ok/None: {result:?}"
            );
        } else {
            assert!(
                matches!(&result, Err(Error::Privilege(..))),
                "expected a privilege error on an unprivileged host, got {result:?}"
            );
        }
    }

    fn interface_with_ipv4() -> Option<Interface> {
        nosk_transport::interfaces()
            .ok()?
            .into_iter()
            .find(|interface| interface.first_ipv4().is_some())
    }

    fn dummy_interface() -> Interface {
        Interface {
            name: "lo0".into(),
            index: 1,
            mac: None,
            ipv4: Vec::new(),
            ipv6: Vec::new(),
            mtu: 1_500,
            supports_xdp: false,
        }
    }
}
