use ghosts_i2p_core::limits::*;
use ghosts_i2p_core::time::Monotonic;
use std::sync::{Arc, Barrier};

#[test]
fn hierarchical_reservations_are_atomic_and_refund_every_ancestor() {
    let root = Budget::root(Quota::new(100, 3, 3, 3, 3, 3), 8).unwrap();
    let peer = root.child(Quota::new(60, 2, 2, 2, 2, 2)).unwrap();
    let session = peer.child(Quota::new(40, 1, 1, 1, 1, 1)).unwrap();
    assert!(session.is_within(&root));
    assert!(!root.is_within(&session));
    let permit = session.reserve(Quota::new(40, 1, 1, 1, 1, 1)).unwrap();
    let before = root.usage().unwrap();
    assert!(matches!(
        session.reserve(Quota::one(Resource::Memory, 1)),
        Err(BudgetError::Exhausted(Resource::Memory))
    ));
    assert_eq!(root.usage().unwrap(), before);
    assert!(peer.reserve(Quota::new(21, 0, 0, 0, 0, 0)).is_err());
    drop(permit);
    for scope in [&root, &peer, &session] {
        assert_eq!(scope.usage().unwrap(), Quota::ZERO);
    }
}

#[test]
fn scopes_and_depth_are_bounded_including_nodes_retained_by_permits() {
    let root = Budget::root(Quota::new(100, 0, 0, 0, 0, 0), 2).unwrap();
    let child = root.child(Quota::new(100, 0, 0, 0, 0, 0)).unwrap();
    let permit = child.reserve(Quota::one(Resource::Memory, 1)).unwrap();
    drop(child);
    assert_eq!(root.scope_count(), 2);
    assert!(root.child(Quota::ZERO).is_err());
    drop(permit);
    assert_eq!(root.scope_count(), 1);
    assert!(root.child(Quota::ZERO).is_ok());
    let mut node = Budget::root(Quota::ZERO, 64).unwrap();
    for _ in 1..8 {
        node = node.child(Quota::ZERO).unwrap();
    }
    assert!(matches!(
        node.child(Quota::ZERO),
        Err(BudgetError::DepthLimit)
    ));
    assert!(Budget::root(Quota::ZERO, 0).is_err());
    assert!(Budget::root(Quota::ZERO, 1025).is_err());
}

#[test]
fn maximum_values_and_all_dimensions_never_wrap() {
    let root = Budget::root(Quota::new(u64::MAX, 0, 0, 0, 0, 0), 1).unwrap();
    let permit = root
        .reserve(Quota::one(Resource::Memory, u64::MAX))
        .unwrap();
    assert!(root.reserve(Quota::one(Resource::Memory, 1)).is_err());
    for resource in [
        Resource::QueueSlots,
        Resource::Tasks,
        Resource::Timers,
        Resource::Work,
        Resource::Threads,
    ] {
        assert!(
            matches!(root.reserve(Quota::one(resource, 1)), Err(BudgetError::Exhausted(found)) if found == resource)
        );
    }
    drop(permit);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn concurrent_scopes_and_unwinding_do_not_leak_or_overbook() {
    let root = Budget::root(Quota::new(8, 0, 0, 0, 0, 0), 16).unwrap();
    let barrier = Arc::new(Barrier::new(9));
    std::thread::scope(|threads| {
        for _ in 0..8 {
            let root = root.clone();
            let barrier = barrier.clone();
            threads.spawn(move || {
                let peer = root.child(Quota::new(1, 0, 0, 0, 0, 0)).unwrap();
                let _permit = peer.reserve(Quota::one(Resource::Memory, 1)).unwrap();
                barrier.wait();
                barrier.wait();
            });
        }
        barrier.wait();
        assert_eq!(root.usage().unwrap().get(Resource::Memory), 8);
        assert!(root.reserve(Quota::one(Resource::Memory, 1)).is_err());
        barrier.wait();
    });
    assert_eq!(root.scope_count(), 1);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
    let _ = std::panic::catch_unwind(|| {
        let _permit = root.reserve(Quota::one(Resource::Memory, 1)).unwrap();
        panic!("synthetic unwind");
    });
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn token_bucket_refill_fraction_capacity_and_regression_are_deterministic() {
    let mut bucket = TokenBucket::new(2, 3, Monotonic::from_micros(0)).unwrap();
    bucket.take(2, Monotonic::from_micros(0)).unwrap();
    assert!(bucket.take(1, Monotonic::from_micros(333_333)).is_err());
    bucket.take(1, Monotonic::from_micros(333_334)).unwrap();
    assert_eq!(bucket.available(), 0);
    assert_eq!(
        bucket.take(0, Monotonic::from_micros(1)),
        Err(BudgetError::ClockRegression)
    );
    assert!(bucket.take(3, Monotonic::from_micros(u64::MAX)).is_err());
    bucket.take(2, Monotonic::from_micros(u64::MAX)).unwrap();
    assert!(bucket.take(1, Monotonic::from_micros(u64::MAX)).is_err());
    let mut large = TokenBucket::new(u64::MAX, u64::MAX, Monotonic::from_micros(0)).unwrap();
    large.take(u64::MAX, Monotonic::from_micros(0)).unwrap();
    large
        .take(u64::MAX, Monotonic::from_micros(u64::MAX))
        .unwrap();
    assert!(TokenBucket::new(0, 1, Monotonic::from_micros(0)).is_err());
}
