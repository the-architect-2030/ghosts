//! Offline selection over a bounded caller-authenticated candidate pool.
//! Family metadata is not trusted or consumed. No address or hash logging.
use crate::{
    dht::Prefix,
    profiles::{Error, Profiles},
};
use ghosts_i2p_core::{time::Monotonic, wire::RouterHash};
use ghosts_i2p_crypto::{
    modern::rng::random_array,
    symmetric::siphash::{siphash24, siphash24_128},
};
use std::{collections::BTreeSet, fmt, net::IpAddr};

#[derive(Clone, Copy)]
pub struct Candidate {
    pub peer: RouterHash,
    pub observed: IpAddr,
}

/// Optional tunnel-selection policy derived from Destination.h options.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PathPolicy {
    pub explicit_peers: Vec<RouterHash>,
    pub trusted_routers: Vec<RouterHash>,
    pub ordering_key: Option<[u8; 16]>,
}
impl fmt::Debug for PathPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PathPolicy")
            .field("explicit_peers", &self.explicit_peers.len())
            .field("trusted_routers", &self.trusted_routers.len())
            .field("ordering_key", &self.ordering_key.is_some())
            .finish()
    }
}

pub fn select(
    profiles: &mut Profiles,
    local: RouterHash,
    candidates: &[Candidate],
    excluded: &[RouterHash],
    count: usize,
    now: Monotonic,
) -> Result<Vec<RouterHash>, Error> {
    let key = random_array::<16>().map_err(|_| Error::Entropy)?;
    choose_with_policy(
        profiles,
        local,
        candidates,
        excluded,
        count,
        now,
        &key,
        &PathPolicy::default(),
    )
}

/// Tunnel consumers need exactly the requested number of distinct hops.
/// Reject ambiguous peer-to-address bindings before randomized selection.
pub fn select_path(
    profiles: &mut Profiles,
    local: RouterHash,
    candidates: &[Candidate],
    excluded: &[RouterHash],
    hops: usize,
    now: Monotonic,
) -> Result<Vec<RouterHash>, Error> {
    select_path_with_policy(
        profiles,
        local,
        candidates,
        excluded,
        hops,
        now,
        &PathPolicy::default(),
    )
}

/// Select a path with optional explicit peers, trusted first-hop routers and
/// SipHash peer ordering-key constraints. Explicit peers may shorten the route
/// when fewer peers are listed than requested; malformed or unavailable peers
/// fail closed. Trusted routers constrain the first hop; ordering groups follow
/// i2pd's first-hop/last-hop rules (group 0 first for multi-hop, last-hop bit
/// set for the endpoint, last-hop IPv4 routers excluded from the middle).
pub fn select_path_with_policy(
    profiles: &mut Profiles,
    local: RouterHash,
    candidates: &[Candidate],
    excluded: &[RouterHash],
    hops: usize,
    now: Monotonic,
    policy: &PathPolicy,
) -> Result<Vec<RouterHash>, Error> {
    if !(1..=8).contains(&hops)
        || candidates.len() > 1024
        || policy.explicit_peers.len() > 64
        || policy.trusted_routers.len() > 64
    {
        return Err(Error::SelectionLimit);
    }
    let mut identities = BTreeSet::new();
    for candidate in candidates {
        let ip = candidate.observed.to_canonical();
        if !identities.insert(candidate.peer)
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_loopback()
        {
            return Err(Error::InvalidObservation);
        }
    }
    if !policy.explicit_peers.is_empty() {
        profiles.advance(now)?;
        let count = hops.min(policy.explicit_peers.len());
        let mut seen: BTreeSet<_> = excluded.iter().copied().collect();
        seen.insert(local);
        seen.insert(RouterHash::from_bytes([0; 32]));
        let mut route = Vec::with_capacity(count);
        for peer in policy.explicit_peers.iter().take(count) {
            if !seen.insert(*peer) {
                return Err(Error::InsufficientPeers);
            }
            let candidate = candidates
                .iter()
                .find(|candidate| candidate.peer == *peer)
                .ok_or(Error::InsufficientPeers)?;
            if !profiles.status(candidate.peer, now)?.selectable() {
                return Err(Error::InsufficientPeers);
            }
            route.push(*peer);
        }
        return Ok(route);
    }
    let key = random_array::<16>().map_err(|_| Error::Entropy)?;
    let route = choose_with_policy(
        profiles, local, candidates, excluded, hops, now, &key, policy,
    )?;
    if route.len() != hops {
        return Err(Error::InsufficientPeers);
    }
    Ok(route)
}

fn ordering_allowed(
    candidate: &Candidate,
    position: usize,
    count: usize,
    policy: &PathPolicy,
) -> bool {
    let Some(key) = policy.ordering_key.as_ref() else {
        return true;
    };
    let group = siphash24_128(key, candidate.peer.as_bytes())[0] & 0x03;
    let first = position == 0;
    let last = position + 1 == count;
    if first && count > 1 && group != 0 {
        return false;
    }
    if last && (group & 0x02) == 0 {
        return false;
    }
    if !first && !last && (group & 0x02) != 0 && candidate.observed.is_ipv4() {
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn choose_with_policy(
    profiles: &mut Profiles,
    local: RouterHash,
    candidates: &[Candidate],
    excluded: &[RouterHash],
    count: usize,
    now: Monotonic,
    key: &[u8; 16],
    policy: &PathPolicy,
) -> Result<Vec<RouterHash>, Error> {
    if candidates.len() > 1024 || excluded.len() > 512 || count > 64 {
        return Err(Error::SelectionLimit);
    }
    profiles.advance(now)?;
    let mut seen: BTreeSet<_> = excluded.iter().copied().collect();
    seen.insert(local);
    seen.insert(RouterHash::from_bytes([0; 32]));
    let mut ranked = Vec::new();
    for candidate in candidates {
        if seen.insert(candidate.peer) && profiles.status(candidate.peer, now)?.selectable() {
            ranked.push((
                siphash24(key, candidate.peer.as_bytes()),
                candidate.peer,
                Prefix::from(candidate.observed),
                *candidate,
            ));
        }
    }
    ranked.sort_unstable_by_key(|a| (a.0, a.1, a.2));
    let mut route = Vec::with_capacity(count);
    let mut networks = BTreeSet::new();
    for position in 0..count {
        let picked = ranked.iter().find_map(|(_, peer, network, candidate)| {
            if route.contains(peer) || networks.contains(network) {
                return None;
            }
            if position == 0
                && !policy.trusted_routers.is_empty()
                && !policy.trusted_routers.contains(peer)
            {
                return None;
            }
            if !ordering_allowed(candidate, position, count, policy) {
                return None;
            }
            Some((*peer, *network))
        });
        let Some((peer, network)) = picked else {
            break;
        };
        route.push(peer);
        networks.insert(network);
    }
    Ok(route)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn peer(v: u8) -> RouterHash {
        RouterHash::from_bytes([v; 32])
    }
    #[test]
    fn fixed_ranking_is_independent_of_input_order() {
        let mut profiles = Profiles::new(1).unwrap();
        let now = Monotonic::from_micros(1);
        let mut pool: Vec<_> = (1..=32)
            .map(|i| Candidate {
                peer: peer(i),
                observed: IpAddr::from([192, 0, i, 1]),
            })
            .collect();
        let first = choose_with_policy(
            &mut profiles,
            peer(1),
            &pool,
            &[peer(2)],
            8,
            now,
            &[7; 16],
            &PathPolicy::default(),
        )
        .unwrap();
        pool.reverse();
        assert_eq!(
            first,
            choose_with_policy(
                &mut profiles,
                peer(1),
                &pool,
                &[peer(2)],
                8,
                now,
                &[7; 16],
                &PathPolicy::default(),
            )
            .unwrap()
        );
        assert_ne!(
            first,
            choose_with_policy(
                &mut profiles,
                peer(1),
                &pool,
                &[peer(2)],
                8,
                now,
                &[9; 16],
                &PathPolicy::default(),
            )
            .unwrap()
        );
        assert_eq!(first.len(), 8);
    }

    #[test]
    fn explicit_trusted_and_ordering_policies_are_bounded_and_applied() {
        let mut profiles = Profiles::new(1).unwrap();
        let now = Monotonic::from_micros(1);
        let pool: Vec<_> = (1..=32)
            .map(|i| Candidate {
                peer: peer(i),
                observed: IpAddr::from([192, 0, i, 1]),
            })
            .collect();
        let explicit = PathPolicy {
            explicit_peers: vec![peer(9), peer(4)],
            ..PathPolicy::default()
        };
        assert_eq!(
            select_path_with_policy(&mut profiles, peer(1), &pool, &[], 3, now, &explicit).unwrap(),
            vec![peer(9), peer(4)]
        );
        let missing = PathPolicy {
            explicit_peers: vec![peer(200)],
            ..PathPolicy::default()
        };
        assert_eq!(
            select_path_with_policy(&mut profiles, peer(1), &pool, &[], 1, now, &missing),
            Err(Error::InsufficientPeers)
        );
        let trusted = PathPolicy {
            trusted_routers: vec![peer(18)],
            ..PathPolicy::default()
        };
        let route =
            select_path_with_policy(&mut profiles, peer(1), &pool, &[], 3, now, &trusted).unwrap();
        assert_eq!(route[0], peer(18));
        assert_eq!(route.len(), 3);
        let absent_trusted = PathPolicy {
            trusted_routers: vec![peer(200)],
            ..PathPolicy::default()
        };
        assert_eq!(
            select_path_with_policy(&mut profiles, peer(1), &pool, &[], 1, now, &absent_trusted),
            Err(Error::InsufficientPeers)
        );

        let ordering_key = [0x5a; 16];
        let mut by_group = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
        for candidate in &pool {
            let group = siphash24_128(&ordering_key, candidate.peer.as_bytes())[0] & 0x03;
            by_group[usize::from(group)].push(*candidate);
        }
        assert!(by_group.iter().all(|group| !group.is_empty()));
        let ordered = PathPolicy {
            ordering_key: Some(ordering_key),
            ..PathPolicy::default()
        };
        let route =
            select_path_with_policy(&mut profiles, peer(1), &pool, &[], 3, now, &ordered).unwrap();
        let group = |p: RouterHash| siphash24_128(&ordering_key, p.as_bytes())[0] & 0x03;
        assert_eq!(group(route[0]), 0);
        assert_ne!(group(route[2]) & 0x02, 0);
        let middle_only = by_group[1].clone();
        assert_eq!(
            select_path_with_policy(&mut profiles, peer(1), &middle_only, &[], 1, now, &ordered),
            Err(Error::InsufficientPeers)
        );
        assert_eq!(
            choose_with_policy(
                &mut profiles,
                peer(1),
                &pool,
                &[],
                64,
                now,
                &[7; 16],
                &PathPolicy::default()
            )
            .unwrap()
            .len(),
            31
        );
    }
}
