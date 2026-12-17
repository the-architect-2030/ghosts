//! Offline selection over a bounded caller-authenticated candidate pool.
//! Family metadata is not trusted or consumed. No address or hash logging.
use crate::{
    dht::Prefix,
    profiles::{Error, Profiles},
};
use ghosts_core::{time::Monotonic, wire::RouterHash};
use ghosts_crypto::{modern::rng::random_array, symmetric::siphash::siphash24};
use std::{collections::BTreeSet, net::IpAddr};

#[derive(Clone, Copy)]
pub struct Candidate {
    pub peer: RouterHash,
    pub observed: IpAddr,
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
    choose(profiles, local, candidates, excluded, count, now, &key)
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
    if !(1..=8).contains(&hops) || candidates.len() > 1024 {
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
    let route = select(profiles, local, candidates, excluded, hops, now)?;
    if route.len() != hops {
        return Err(Error::InsufficientPeers);
    }
    Ok(route)
}

fn choose(
    profiles: &mut Profiles,
    local: RouterHash,
    candidates: &[Candidate],
    excluded: &[RouterHash],
    count: usize,
    now: Monotonic,
    key: &[u8; 16],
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
            ));
        }
    }
    ranked.sort_unstable();
    let mut networks = BTreeSet::new();
    Ok(ranked
        .into_iter()
        .filter_map(|(_, p, net)| networks.insert(net).then_some(p))
        .take(count)
        .collect())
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
        let first = choose(&mut profiles, peer(1), &pool, &[peer(2)], 8, now, &[7; 16]).unwrap();
        pool.reverse();
        assert_eq!(
            first,
            choose(&mut profiles, peer(1), &pool, &[peer(2)], 8, now, &[7; 16]).unwrap()
        );
        assert_ne!(
            first,
            choose(&mut profiles, peer(1), &pool, &[peer(2)], 8, now, &[9; 16]).unwrap()
        );
        assert_eq!(first.len(), 8);
    }
}
