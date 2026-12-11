//! Local network-interface discovery.

#[cfg(unix)]
use std::collections::BTreeMap;
#[cfg(unix)]
use std::net::{Ipv4Addr, Ipv6Addr};

#[cfg(unix)]
use ipnet::{Ipv4Net, Ipv6Net};
#[cfg(unix)]
use nosk_common::MacAddr;
use nosk_common::{Error, Interface, Result};

#[cfg(unix)]
#[derive(Default)]
struct Builder {
    index: u32,
    mac: Option<MacAddr>,
    ipv4: Vec<Ipv4Net>,
    ipv6: Vec<Ipv6Net>,
}

/// Return every network interface on the host.
pub fn interfaces() -> Result<Vec<Interface>> {
    #[cfg(unix)]
    {
        unix::interfaces()
    }
    #[cfg(not(unix))]
    {
        // Windows builds are async-only; the async engine does not bind sockets
        // to an interface, so a synthetic placeholder keeps the pipeline
        // working while raw/L2/ICMP report unavailable through capabilities.
        Ok(vec![Interface {
            name: "default0".to_string(),
            index: 0,
            mac: None,
            ipv4: Vec::new(),
            ipv6: Vec::new(),
            mtu: 1500,
            supports_xdp: false,
        }])
    }
}

/// Select an interface by name, or fall back to the first usable interface.
///
/// Loopback is preferred only when nothing else has a usable address.
pub fn select_interface(interfaces: &[Interface], requested: Option<&str>) -> Result<Interface> {
    if let Some(name) = requested {
        return interfaces
            .iter()
            .find(|iface| iface.name == name)
            .cloned()
            .ok_or_else(|| Error::Config(format!("interface not found: {name}")));
    }
    interfaces
        .iter()
        .find(|iface| !iface.name.starts_with("lo") && !iface.ipv4.is_empty())
        .or_else(|| {
            interfaces
                .iter()
                .find(|iface| !iface.ipv4.is_empty() || !iface.ipv6.is_empty())
        })
        .or_else(|| interfaces.first())
        .cloned()
        .ok_or_else(|| Error::TransportUnavailable("no network interfaces found".into()))
}

/// Return `true` when the process can open raw sockets.
///
/// On Linux a non-root process may hold `CAP_NET_RAW` through a file
/// capability, a container runtime, or a systemd unit. Checking only
/// `geteuid()` would reject all of those deployments, so the effective
/// capability set is consulted as well. Every other platform keeps the
/// effective-UID check.
pub fn is_privileged() -> bool {
    #[cfg(unix)]
    {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: geteuid has no preconditions and cannot fail.
            let euid_is_root = unsafe { libc::geteuid() == 0 };
            euid_is_root || has_net_raw_capability()
        }
        #[cfg(not(target_os = "linux"))]
        {
            // SAFETY: geteuid has no preconditions and cannot fail.
            unsafe { libc::geteuid() == 0 }
        }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Linux capability bit for `CAP_NET_RAW`.
#[cfg(target_os = "linux")]
const CAP_NET_RAW: u32 = 13;

/// Return `true` when the effective capability set contains `CAP_NET_RAW`.
///
/// The value is read from `/proc/self/status` because it requires no libcap
/// dependency and works inside containers. A missing or unparseable file is
/// treated as "no capability", leaving the raw backends gated as before.
#[cfg(target_os = "linux")]
fn has_net_raw_capability() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
        .map(|capabilities| capabilities & (1u64 << CAP_NET_RAW) != 0)
        .unwrap_or(false)
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::ffi::CStr;
    use std::ptr;

    /// Enumerate interfaces through `getifaddrs`.
    pub fn interfaces() -> Result<Vec<Interface>> {
        let mut head: *mut libc::ifaddrs = ptr::null_mut();
        // SAFETY: getifaddrs writes a valid linked list into `head` on success.
        let rc = unsafe { libc::getifaddrs(&mut head) };
        if rc != 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        let mut builders: BTreeMap<String, Builder> = BTreeMap::new();
        let mut cursor = head;
        while !cursor.is_null() {
            // SAFETY: `cursor` is a node of the list returned by getifaddrs.
            let entry = unsafe { &*cursor };
            // SAFETY: ifa_name is a valid NUL-terminated string for the list lifetime.
            let name = unsafe { CStr::from_ptr(entry.ifa_name) }
                .to_string_lossy()
                .into_owned();
            let builder = builders.entry(name.clone()).or_default();
            if builder.index == 0 {
                builder.index = index_of(&name);
            }
            if !entry.ifa_addr.is_null() {
                // SAFETY: ifa_addr points to a valid sockaddr for the address family.
                let family = unsafe { i32::from((*entry.ifa_addr).sa_family) };
                match family {
                    libc::AF_INET => add_v4(builder, entry),
                    libc::AF_INET6 => add_v6(builder, entry),
                    _ => add_l2(builder, entry),
                }
            }
            cursor = entry.ifa_next;
        }
        // SAFETY: the list was allocated by getifaddrs and is no longer borrowed.
        unsafe { libc::freeifaddrs(head) };

        let mut result = Vec::with_capacity(builders.len());
        for (name, builder) in builders {
            result.push(Interface {
                name,
                index: builder.index,
                mac: builder.mac,
                ipv4: builder.ipv4,
                ipv6: builder.ipv6,
                mtu: 1500,
                supports_xdp: cfg!(target_os = "linux"),
            });
        }
        Ok(result)
    }

    fn index_of(name: &str) -> u32 {
        let Ok(cname) = std::ffi::CString::new(name) else {
            return 0;
        };
        // SAFETY: cname is a valid NUL-terminated interface name.
        unsafe { libc::if_nametoindex(cname.as_ptr()) }
    }

    fn add_v4(builder: &mut Builder, entry: &libc::ifaddrs) {
        // SAFETY: the family was checked as AF_INET, so the cast is valid.
        let sin = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in) };
        let addr = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
        let prefix = if entry.ifa_netmask.is_null() {
            32
        } else {
            // SAFETY: netmask uses the same family as the address.
            let mask = unsafe { &*(entry.ifa_netmask as *const libc::sockaddr_in) };
            u32::from(Ipv4Addr::from(mask.sin_addr.s_addr.to_ne_bytes())).count_ones() as u8
        };
        if let Ok(net) = Ipv4Net::new(addr, prefix) {
            if !builder.ipv4.iter().any(|existing| existing.addr() == addr) {
                builder.ipv4.push(net);
            }
        }
    }

    fn add_v6(builder: &mut Builder, entry: &libc::ifaddrs) {
        // SAFETY: the family was checked as AF_INET6, so the cast is valid.
        let sin6 = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in6) };
        let addr = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        let prefix = if entry.ifa_netmask.is_null() {
            128
        } else {
            // SAFETY: netmask uses the same family as the address.
            let mask = unsafe { &*(entry.ifa_netmask as *const libc::sockaddr_in6) };
            u8::try_from(
                mask.sin6_addr
                    .s6_addr
                    .iter()
                    .map(|byte| byte.count_ones())
                    .sum::<u32>(),
            )
            .unwrap_or(128)
        };
        if let Ok(net) = Ipv6Net::new(addr, prefix) {
            if !builder.ipv6.iter().any(|existing| existing.addr() == addr) {
                builder.ipv6.push(net);
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn add_l2(builder: &mut Builder, entry: &libc::ifaddrs) {
        // SAFETY: the family was checked as AF_LINK, so the cast is valid.
        let sdl = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_dl) };
        if sdl.sdl_alen == 6 {
            let offset = sdl.sdl_nlen as usize;
            let data = sdl.sdl_data.as_ptr() as *const u8;
            let mut mac = [0u8; 6];
            for (i, slot) in mac.iter_mut().enumerate() {
                // SAFETY: the kernel guarantees `sdl_alen` bytes of link-layer
                // address following the interface name inside `sdl_data`.
                *slot = unsafe { *data.add(offset + i) };
            }
            builder.mac = Some(MacAddr(mac));
        }
    }

    #[cfg(target_os = "linux")]
    fn add_l2(builder: &mut Builder, entry: &libc::ifaddrs) {
        // SAFETY: the family was checked as AF_PACKET, so the cast is valid.
        let sll = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_ll) };
        if sll.sll_halen == 6 {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&sll.sll_addr[..6]);
            builder.mac = Some(MacAddr(mac));
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    fn add_l2(_builder: &mut Builder, _entry: &libc::ifaddrs) {}
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn enumerates_at_least_loopback() {
        let list = interfaces().expect("interfaces");
        assert!(!list.is_empty());
        assert!(list.iter().any(|iface| iface.name.starts_with("lo")));
    }

    #[test]
    fn selects_by_name() {
        let list = interfaces().expect("interfaces");
        let chosen = select_interface(&list, Some(&list[0].name)).expect("select");
        assert_eq!(chosen.name, list[0].name);
        assert!(select_interface(&list, Some("definitely-not-real0")).is_err());
    }
}
