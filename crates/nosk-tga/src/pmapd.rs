//! PMAPD-style aliased-prefix pre-filter.

use std::collections::HashMap;
use std::net::Ipv6Addr;

use rand::seq::SliceRandom;

/// Remove candidate `/64` prefixes that appear to be aliased.
///
/// The filter probes up to three addresses in each `/64`. If every probe
/// responds, the prefix is treated as aliased and dropped. The supplied
/// predicate performs one probe and returns `true` when the address responds.
pub fn pre_filter<F>(candidates: &mut Vec<Ipv6Addr>, probe_fn: F)
where
    F: Fn(&Ipv6Addr) -> bool,
{
    let mut groups: HashMap<u64, Vec<Ipv6Addr>> = HashMap::new();
    for address in candidates.iter() {
        let octets = address.octets();
        let key = u64::from_be_bytes([
            octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6], octets[7],
        ]);
        groups.entry(key).or_default().push(*address);
    }
    let mut aliased = Vec::new();
    let mut rng = rand::thread_rng();
    for (key, addresses) in groups {
        if addresses.len() < 3 {
            continue;
        }
        let mut sample: Vec<Ipv6Addr> = addresses.clone();
        sample.shuffle(&mut rng);
        let responsive = sample.iter().take(3).all(&probe_fn);
        if responsive {
            aliased.push(key);
        }
    }
    if aliased.is_empty() {
        return;
    }
    candidates.retain(|address| {
        let octets = address.octets();
        let key = u64::from_be_bytes([
            octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6], octets[7],
        ]);
        !aliased.contains(&key)
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_fully_responsive_prefix() {
        let mut candidates: Vec<Ipv6Addr> = (1..=5)
            .map(|index| format!("2001:db8:0:1::{index}").parse().expect("addr"))
            .collect();
        candidates.push("2001:db8:0:2::1".parse().expect("addr"));
        pre_filter(&mut candidates, |address| {
            address.to_string().contains(":0:1:")
        });
        assert!(candidates
            .iter()
            .all(|address| !address.to_string().contains(":0:1:")));
        assert!(candidates
            .iter()
            .any(|address| address.to_string().contains(":0:2:")));
    }

    #[test]
    fn keeps_prefix_without_enough_candidates() {
        let mut candidates = vec!["2001:db8::1".parse().expect("addr")];
        pre_filter(&mut candidates, |_| true);
        assert_eq!(candidates.len(), 1);
    }
}
