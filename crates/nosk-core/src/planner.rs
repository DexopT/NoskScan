//! Target and port expansion.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use nosk_common::{Error, PortEntry, PortSpec, Protocol, Result, TargetSpec};

/// A resolved set of scan targets.
#[derive(Clone, Debug, Default)]
pub struct TargetSet {
    /// Original specifications.
    pub specs: Vec<TargetSpec>,
    /// Maximum number of materialised addresses.
    pub max_targets: usize,
}

impl TargetSet {
    /// Create an empty target set with a default materialisation limit.
    pub fn new() -> Self {
        Self {
            specs: Vec::new(),
            max_targets: 1_048_576,
        }
    }

    /// Create a target set from specifications.
    pub fn from_specs(specs: Vec<TargetSpec>) -> Self {
        Self {
            specs,
            ..Self::new()
        }
    }

    /// Resolve every specification into concrete addresses.
    pub async fn expand(&self) -> Result<Vec<IpAddr>> {
        let mut output = Vec::new();
        let mut seen = HashSet::new();
        for spec in &self.specs {
            match spec {
                TargetSpec::Cidr(net) => {
                    expand_net(*net, self.max_targets, &mut output)?;
                }
                TargetSpec::Range { start, end } => {
                    expand_range(*start, *end, self.max_targets, &mut output)?;
                }
                TargetSpec::Hostname(host) => {
                    let resolved = tokio::net::lookup_host((host.as_str(), 0))
                        .await
                        .map_err(|err| Error::Config(format!("failed to resolve {host}: {err}")))?;
                    for socket in resolved {
                        output.push(socket.ip());
                    }
                }
                TargetSpec::Ipv6Pattern(pattern) => {
                    return Err(Error::Config(format!(
                        "IPv6 pattern target '{pattern}' requires the TGA planner; use --tga"
                    )))
                }
            }
            if output.len() > self.max_targets {
                return Err(Error::Config(format!(
                    "target set exceeds {} addresses; narrow the target or use the stateless engine",
                    self.max_targets
                )));
            }
        }
        let mut unique = Vec::with_capacity(output.len());
        for address in output {
            if seen.insert(address) {
                unique.push(address);
            }
        }
        Ok(unique)
    }
}

fn expand_net(net: IpNet, max: usize, output: &mut Vec<IpAddr>) -> Result<()> {
    let count = match net {
        IpNet::V4(v4) => (u32::from(v4.broadcast()) - u32::from(v4.network())) as u128 + 1,
        IpNet::V6(v6) => (u128::from(v6.broadcast()) - u128::from(v6.network())) + 1,
    };
    if count > max as u128 {
        return Err(Error::Config(format!(
            "target block {net} contains {count} addresses, above the {max} limit"
        )));
    }
    match net {
        IpNet::V4(v4) => {
            let start = u32::from(v4.network());
            let end = u32::from(v4.broadcast());
            for value in start..=end {
                output.push(IpAddr::V4(Ipv4Addr::from(value)));
            }
        }
        IpNet::V6(v6) => {
            let mut value = u128::from(v6.network());
            let end = u128::from(v6.broadcast());
            while value <= end {
                output.push(IpAddr::V6(Ipv6Addr::from(value)));
                if value == u128::MAX {
                    break;
                }
                value += 1;
            }
        }
    }
    Ok(())
}

fn expand_range(start: IpAddr, end: IpAddr, max: usize, output: &mut Vec<IpAddr>) -> Result<()> {
    match (start, end) {
        (IpAddr::V4(start), IpAddr::V4(end)) => {
            if start > end {
                return Err(Error::Config(format!("inverted range: {start}-{end}")));
            }
            for value in u32::from(start)..=u32::from(end) {
                output.push(IpAddr::V4(Ipv4Addr::from(value)));
                if output.len() > max {
                    return Err(Error::Config("target range exceeds the limit".into()));
                }
            }
        }
        (IpAddr::V6(start), IpAddr::V6(end)) => {
            if start > end {
                return Err(Error::Config(format!("inverted range: {start}-{end}")));
            }
            let mut value = u128::from(start);
            let end = u128::from(end);
            while value <= end {
                output.push(IpAddr::V6(Ipv6Addr::from(value)));
                if output.len() > max {
                    return Err(Error::Config("target range exceeds the limit".into()));
                }
                if value == u128::MAX {
                    break;
                }
                value += 1;
            }
        }
        _ => {
            return Err(Error::Config(
                "range endpoints must use the same address family".into(),
            ))
        }
    }
    Ok(())
}

/// Expand a port specification into concrete `(protocol, port)` pairs.
///
/// `top_ports` supplies the ordered port list for `top:N` entries; it is
/// normally derived from the frequency table in the service pack.
pub fn expand_ports(spec: &PortSpec, top_ports: &[u16]) -> Vec<(Protocol, u16)> {
    let mut output = Vec::new();
    let mut seen = HashSet::new();
    for entry in &spec.entries {
        match entry {
            PortEntry::Single { proto, port } => {
                push_port(
                    &mut output,
                    &mut seen,
                    proto.unwrap_or(Protocol::Tcp),
                    *port,
                );
            }
            PortEntry::Range { proto, start, end } => {
                let protocol = proto.unwrap_or(Protocol::Tcp);
                for port in *start..=*end {
                    push_port(&mut output, &mut seen, protocol, port);
                }
            }
            PortEntry::Top { proto, limit } => {
                let protocol = proto.unwrap_or(Protocol::Tcp);
                for port in top_ports.iter().take(*limit) {
                    push_port(&mut output, &mut seen, protocol, *port);
                }
            }
        }
    }
    output
}

fn push_port(
    output: &mut Vec<(Protocol, u16)>,
    seen: &mut HashSet<(Protocol, u16)>,
    proto: Protocol,
    port: u16,
) {
    if seen.insert((proto, port)) {
        output.push((proto, port));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn expands_small_block() {
        let set = TargetSet::from_specs(vec!["192.0.2.0/30".parse().expect("spec")]);
        let targets = set.expand().await.expect("expand");
        assert_eq!(targets.len(), 4);
        assert_eq!(targets[0].to_string(), "192.0.2.0");
        assert_eq!(targets[3].to_string(), "192.0.2.3");
    }

    #[tokio::test]
    async fn expands_range_and_dedupes() {
        let set = TargetSet::from_specs(vec![
            "192.0.2.1-192.0.2.3".parse().expect("spec"),
            "192.0.2.3".parse().expect("spec"),
        ]);
        let targets = set.expand().await.expect("expand");
        assert_eq!(targets.len(), 3);
    }

    #[tokio::test]
    async fn hostname_resolves_loopback() {
        let set = TargetSet::from_specs(vec!["localhost".parse().expect("spec")]);
        let targets = set.expand().await.expect("expand");
        assert!(!targets.is_empty());
        assert!(targets.iter().any(IpAddr::is_loopback));
    }

    #[tokio::test]
    async fn large_block_is_rejected() {
        let mut set = TargetSet::from_specs(vec!["10.0.0.0/8".parse().expect("spec")]);
        set.max_targets = 1000;
        assert!(set.expand().await.is_err());
    }

    #[test]
    fn expands_ports_with_top() {
        let spec: PortSpec = "22,t:80-82,top:2".parse().expect("ports");
        let ports = expand_ports(&spec, &[443, 8080, 53]);
        assert_eq!(
            ports,
            vec![
                (Protocol::Tcp, 22),
                (Protocol::Tcp, 80),
                (Protocol::Tcp, 81),
                (Protocol::Tcp, 82),
                (Protocol::Tcp, 443),
                (Protocol::Tcp, 8080),
            ]
        );
    }

    #[test]
    fn dedupes_ports_across_protocols() {
        let spec: PortSpec = "53,u:53".parse().expect("ports");
        let ports = expand_ports(&spec, &[]);
        assert_eq!(ports.len(), 2);
    }
}
