//! Signed pack container format and payload types.

use std::time::Duration;

use nosk_common::config::duration_serde;
use nosk_common::Protocol;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Magic prefix for a noskscan pack.
pub const MAGIC: &[u8; 8] = b"NOSKPK01";
/// Pack format version string.
pub const FORMAT: &str = "nosk-pack-v1";

/// The TOML header at the start of every pack.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PackHeader {
    /// Format identifier.
    pub format: String,
    /// Pack kind, such as `service` or `os`.
    pub kind: String,
    /// Pack content version.
    pub version: String,
    /// Ed25519 signature over the body, hex encoded with an `ed25519:` prefix.
    pub signature: String,
    /// SHA-256 of the body, hex encoded.
    pub body_sha256: String,
}

/// An inclusive port range used by a service probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortRange {
    /// First port.
    pub start: u16,
    /// Last port.
    pub end: u16,
}

impl PortRange {
    /// Create a range.
    pub const fn new(start: u16, end: u16) -> Self {
        Self { start, end }
    }

    /// Return `true` when the range contains `port`.
    pub const fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

impl Serialize for PortRange {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        (self.start, self.end).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let (start, end) = <(u16, u16)>::deserialize(deserializer)?;
        Ok(Self { start, end })
    }
}

/// Serde helpers for byte payloads expressed as hex strings.
pub mod hex_bytes {
    use super::*;

    /// Serialize bytes as lowercase hex.
    pub fn serialize<S: Serializer>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(value))
    }

    /// Deserialize bytes from a hex string.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        hex::decode(&text).map_err(serde::de::Error::custom)
    }
}

/// One service probe from a service pack.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceProbe {
    /// Unique probe name.
    pub name: String,
    /// Protocol the probe targets.
    pub protocol: Protocol,
    /// Ports the probe applies to.
    pub ports: Vec<PortRange>,
    /// Bytes sent to the service.
    #[serde(with = "hex_bytes")]
    pub payload: Vec<u8>,
    /// Delay before reading the response.
    #[serde(with = "duration_serde")]
    pub post_delay: Duration,
}

impl ServiceProbe {
    /// Return `true` when the probe targets this port and protocol.
    pub fn matches(&self, port: u16, proto: Protocol) -> bool {
        self.protocol == proto && self.ports.iter().any(|range| range.contains(port))
    }
}

/// One ordered response matcher from a service pack.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceMatch {
    /// Probe that produces the response.
    pub probe_name: String,
    /// Regular expression matched against the response.
    pub pattern: String,
    /// Canonical service name.
    pub service: String,
    /// Product name.
    pub product: Option<String>,
    /// Version template with `$1`-style capture references.
    pub version_tpl: Option<String>,
    /// CPE identifiers.
    pub cpe: Vec<String>,
    /// Whether the match is soft (informational only).
    pub soft: bool,
}

/// A service-probe pack.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ServicePack {
    /// Ordered probes.
    pub probes: Vec<ServiceProbe>,
    /// Ordered matchers.
    pub matches: Vec<ServiceMatch>,
    /// Frequency-ordered port list used by `top:N` specifications.
    #[serde(default)]
    pub common_ports: Vec<u16>,
}

impl ServicePack {
    /// Return every probe applicable to a port and protocol, in pack order.
    pub fn probes_for(&self, port: u16, proto: Protocol) -> Vec<&ServiceProbe> {
        self.probes
            .iter()
            .filter(|probe| probe.matches(port, proto))
            .collect()
    }

    /// Return every probe with the given name, in pack order.
    pub fn probes_by_name<'a>(&'a self, name: &'a str) -> Vec<&'a ServiceProbe> {
        self.probes
            .iter()
            .filter(|probe| probe.name == name)
            .collect()
    }

    /// Return every matcher for a probe, in pack order.
    pub fn matches_for<'a>(
        &'a self,
        probe_name: &'a str,
    ) -> impl Iterator<Item = &'a ServiceMatch> + 'a {
        self.matches
            .iter()
            .filter(move |matcher| matcher.probe_name == probe_name)
    }

    /// Derive the most frequently referenced ports for `top:N` expansion.
    ///
    /// The pack's explicit frequency table is authoritative; probe coverage is
    /// appended so a port with a probe is never omitted from a `top:N` scan.
    pub fn top_ports(&self, limit: usize) -> Vec<u16> {
        use std::collections::{HashMap, HashSet};
        let mut output = Vec::with_capacity(limit.max(self.common_ports.len()));
        let mut seen = HashSet::new();
        for port in &self.common_ports {
            if *port != 0 && seen.insert(*port) {
                output.push(*port);
            }
        }
        let mut counts: HashMap<u16, usize> = HashMap::new();
        for probe in &self.probes {
            for range in &probe.ports {
                for port in range.start..=range.end {
                    *counts.entry(port).or_insert(0) += 1;
                }
            }
        }
        let mut ports: Vec<(u16, usize)> = counts.into_iter().collect();
        ports.sort_by(|left, right| right.1.cmp(&left.1).then(left.0.cmp(&right.0)));
        for (port, _) in ports {
            if seen.insert(port) {
                output.push(port);
            }
        }
        output.truncate(limit);
        output
    }
}

/// One OS signature.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OsSignature {
    /// OS name.
    pub name: String,
    /// Accuracy in `0..=100`.
    pub accuracy: u8,
    /// Test name and regex pairs.
    pub tests: Vec<(String, String)>,
    /// CPE identifiers.
    pub cpe: Vec<String>,
}

/// An OS signature pack.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OsPack {
    /// Signature corpus.
    pub signatures: Vec<OsSignature>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_pack_round_trips_bincode() {
        let pack = ServicePack {
            common_ports: Vec::new(),
            probes: vec![ServiceProbe {
                name: "http".into(),
                protocol: Protocol::Tcp,
                ports: vec![PortRange::new(80, 80), PortRange::new(8000, 9000)],
                payload: b"GET / HTTP/1.0\r\n\r\n".to_vec(),
                post_delay: Duration::from_millis(25),
            }],
            matches: vec![ServiceMatch {
                probe_name: "http".into(),
                pattern: "^HTTP/1\\.[01]".into(),
                service: "http".into(),
                product: None,
                version_tpl: None,
                cpe: vec!["cpe:/a::http_server".into()],
                soft: false,
            }],
        };
        let bytes = bincode::serialize(&pack).expect("serialize");
        let decoded: ServicePack = bincode::deserialize(&bytes).expect("deserialize");
        assert_eq!(decoded.probes.len(), 1);
        assert!(decoded.probes[0].matches(8080, Protocol::Tcp));
        assert!(!decoded.probes[0].matches(443, Protocol::Tcp));
    }

    #[test]
    fn port_range_serializes_as_tuple() {
        let json = serde_json::to_string(&PortRange::new(1, 3)).expect("serialize");
        assert_eq!(json, "[1,3]");
        let decoded: PortRange = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, PortRange::new(1, 3));
    }

    #[test]
    fn top_ports_are_frequency_ranked() {
        let mut pack = ServicePack::default();
        for (name, port) in [("a", 80), ("b", 80), ("c", 443)] {
            pack.probes.push(ServiceProbe {
                name: name.into(),
                protocol: Protocol::Tcp,
                ports: vec![PortRange::new(port, port)],
                payload: Vec::new(),
                post_delay: Duration::ZERO,
            });
        }
        assert_eq!(pack.top_ports(1), vec![80]);
    }

    #[test]
    fn probes_by_name_selects_without_port_matching() {
        let mut pack = ServicePack::default();
        pack.probes.push(ServiceProbe {
            name: "http".into(),
            protocol: Protocol::Tcp,
            ports: vec![PortRange::new(80, 80)],
            payload: b"GET / HTTP/1.0\r\n\r\n".to_vec(),
            post_delay: Duration::ZERO,
        });
        assert!(pack.probes_for(9_999, Protocol::Tcp).is_empty());
        assert_eq!(pack.probes_by_name("http").len(), 1);
        assert!(pack.probes_by_name("missing").is_empty());
    }
}
