use ghosts_i2p_core::{
    time::Timestamp,
    wire::{RouterHash, TunnelId},
};
use ghosts_i2p_crypto::modern::x25519::X25519Private;
use ghosts_i2p_destination::manager::*;
use ghosts_i2p_protocol::{
    identity::{KeyRole, PrivateKeys},
    lease_set::{Lease, LeaseSet, Publication, STANDARD, Verified},
};

fn ts(s: u64) -> Timestamp {
    Timestamp::from_millis(s * 1000)
}
fn lease(gateway: u8, id: u32, end: u64) -> Lease {
    lease_(
        RouterHash::from_bytes([gateway; 32]),
        TunnelId::new(id),
        ts(end),
    )
}
fn lease_(gateway: RouterHash, tunnel: TunnelId, expires: Timestamp) -> Lease {
    Lease {
        gateway,
        tunnel,
        expires,
    }
}
fn destination() -> (PrivateKeys, X25519Private) {
    (
        PrivateKeys::generate(KeyRole::Destination).unwrap(),
        X25519Private::from_bytes(&[7; 32]),
    )
}

#[test]
fn local_destination_publish_withdraw_idle_and_remote_cache() {
    let (keys, enc) = destination();
    let mut local = LocalDestination::new(
        keys,
        enc,
        ts(10),
        Publication::Public,
        vec![lease(1, 1, 100)],
    )
    .unwrap();
    let hash = local.destination();
    assert_ne!(hash.as_bytes(), &[0; 32]);
    let first = local.record().to_vec();
    let ls = LeaseSet::parse(STANDARD, &first).unwrap();
    assert!(matches!(
        ls.verify(ts(10), std::time::Duration::ZERO),
        Ok(Verified::Active(_))
    ));
    assert_eq!(
        local.publish(ts(10), Publication::Public, vec![lease(1, 1, 100)]),
        Ok(false)
    );
    assert_eq!(
        local.publish(ts(11), Publication::Public, vec![lease(2, 2, 150)]),
        Ok(true)
    );
    assert_eq!(
        local.publish(ts(9), Publication::Public, vec![lease(3, 3, 150)]),
        Err(Error::Clock)
    );
    let newer = local.record().to_vec();
    let mut remote = RemoteDestinations::new(2).unwrap();
    assert_eq!(remote.insert(&first, ts(10)), Ok(hash));
    assert_eq!(remote.insert(&first, ts(10)), Ok(hash));
    assert_eq!(remote.insert(&newer, ts(11)), Ok(hash));
    assert_eq!(remote.insert(&first, ts(11)), Err(Error::Stale));
    assert_eq!(remote.get(&hash, ts(11)), Some(newer.as_slice()));
    assert_eq!(remote.get(&hash, ts(160)), None);
    assert_eq!(remote.clean(ts(160)), 1);
    local.withdraw(ts(20)).unwrap();
    let withdrawn = LeaseSet::parse(STANDARD, local.record()).unwrap();
    assert!(matches!(
        withdrawn.verify(ts(20), std::time::Duration::ZERO),
        Ok(Verified::Withdrawal)
    ));
    local.idle(ts(20));
    assert_eq!(
        local.resume(ts(21)),
        Ok(ResumeStatus::Resumed {
            incoming_lost: false
        })
    );
    local.idle(ts(100));
    assert_eq!(
        local.resume(ts(1000)),
        Ok(ResumeStatus::Resumed {
            incoming_lost: true
        })
    );
    assert!(local.needs_publication());
}
