use ghosts_i2p_core::time::*;
use std::time::Duration;
const SECOND: Duration = Duration::from_secs(1);

#[test]
fn timestamp_units_signed_offsets_and_overflows_are_checked() {
    let stamp = Timestamp::from_seconds(3600).unwrap();
    assert_eq!(
        (
            stamp.millis(),
            stamp.seconds(),
            stamp.minutes(),
            stamp.hours()
        ),
        (3_600_000, 3600, Ok(60), Ok(1))
    );
    assert_eq!(stamp.adjusted(-1000).unwrap().seconds(), 3599);
    assert_eq!(
        Timestamp::from_millis(0).adjusted(-1),
        Err(TimeError::BeforeEpoch)
    );
    assert_eq!(
        Timestamp::from_millis(u64::MAX).adjusted(1),
        Err(TimeError::Overflow)
    );
    assert_eq!(Timestamp::from_seconds(u64::MAX), Err(TimeError::Overflow));
    assert!(Timestamp::from_millis(u64::MAX).minutes().is_err());
}

#[test]
fn utc_dates_cover_epoch_leap_days_centuries_and_upper_boundary() {
    for (seconds, date, next) in [
        (0, "19700101", "19700102"),
        (951_782_400, "20000229", "20000301"),
        (1_704_067_200, "20240101", "20240102"),
        (4_107_456_000, "21000228", "21000301"),
    ] {
        let stamp = Timestamp::from_seconds(seconds).unwrap();
        assert_eq!(stamp.date().unwrap(), date);
        assert_eq!(stamp.next_day().unwrap(), next);
    }
    let last = Timestamp::from_seconds(253_402_300_799).unwrap();
    assert_eq!(last.date().unwrap(), "99991231");
    assert!(last.next_day().is_err());
    assert!(Timestamp::from_millis(u64::MAX).date().is_err());
}

#[test]
fn wall_clock_jumps_do_not_change_deadlines_or_virtual_monotonic_time() {
    let mut clock = VirtualClock::new(Timestamp::from_millis(10_000), Monotonic::from_micros(0));
    let deadline = Deadline::after(clock.monotonic().unwrap(), SECOND).unwrap();
    clock.set_wall(Timestamp::from_millis(0));
    assert!(!deadline.expired(clock.monotonic().unwrap()));
    clock.advance(SECOND).unwrap();
    assert!(deadline.expired(clock.monotonic().unwrap()));
    assert_eq!(
        deadline.remaining(clock.monotonic().unwrap()),
        Duration::ZERO
    );
    let now = clock.monotonic().unwrap();
    assert!(clock.advance(Duration::from_nanos(1)).is_err());
    assert_eq!(clock.monotonic().unwrap(), now);
    assert!(Deadline::after(Monotonic::from_micros(u64::MAX), SECOND).is_err());
    let tiny = Deadline::after(Monotonic::from_micros(0), Duration::from_nanos(1)).unwrap();
    assert!(!tiny.expired(Monotonic::from_micros(0)));
    assert!(tiny.expired(Monotonic::from_micros(1)));
}

#[test]
fn lifetime_checks_never_extend_expiry_using_skew() {
    let now = Timestamp::from_millis(10_000);
    let check = |published, expires| {
        validate_lifetime(
            Timestamp::from_millis(published),
            Timestamp::from_millis(expires),
            now,
            SECOND,
            Duration::from_secs(60),
        )
    };
    assert_eq!(check(9000, 11000), Ok(()));
    assert_eq!(check(11000, 12000), Ok(()));
    assert_eq!(check(11001, 12000), Err(TimeError::Future));
    assert_eq!(check(9000, 10000), Err(TimeError::Expired));
    assert_eq!(check(11000, 10000), Err(TimeError::InvalidRange));
    assert_eq!(check(9000, 9000), Err(TimeError::InvalidRange));
    assert_eq!(check(9000, 100_000), Err(TimeError::InvalidRange));
}

fn policy() -> AdjustmentPolicy {
    AdjustmentPolicy {
        max_offset_ms: 1000,
        max_rtt: SECOND,
        freshness: Duration::from_secs(60),
        quorum: 3,
        capacity: 4,
        max_spread_ms: 50,
    }
}

#[test]
fn only_distinct_bounded_fresh_sources_establish_time_consensus() {
    let mut engine = TimeAdjuster::new(policy()).unwrap();
    let now = Monotonic::from_micros(0);
    let wall = Timestamp::from_millis(10_000);
    for offset in [100, 110, 120] {
        assert!(!engine.submit(1, offset, SECOND, now).unwrap());
    }
    assert_eq!(engine.adjusted(wall, now), Ok(wall));
    assert!(!engine.submit(2, 100, SECOND, now).unwrap());
    assert!(engine.submit(3, 110, SECOND, now).unwrap());
    assert_eq!(engine.adjusted(wall, now).unwrap().millis(), 10_110);
    assert_eq!(
        engine.adjusted(wall, Monotonic::from_micros(60_000_000)),
        Ok(wall)
    );
    assert!(engine.submit(4, i64::MIN, SECOND, now).is_err());
    assert!(engine.submit(4, 0, SECOND * 2, now).is_err());
}

#[test]
fn consensus_rejects_regressions_capacity_abuse_and_wide_disagreement() {
    let mut engine = TimeAdjuster::new(policy()).unwrap();
    let now = Monotonic::from_micros(10);
    for (id, offset) in [(1, -100), (2, 0), (3, 100), (4, 200)] {
        assert!(!engine.submit(id, offset, SECOND, now).unwrap());
    }
    assert!(engine.submit(5, 0, SECOND, now).is_err());
    assert!(
        engine
            .submit(1, 0, SECOND, Monotonic::from_micros(9))
            .is_err()
    );
    assert!(
        engine
            .adjusted(Timestamp::from_millis(0), Monotonic::from_micros(9))
            .is_err()
    );
    let mut bad = policy();
    bad.capacity = usize::MAX;
    assert!(TimeAdjuster::new(bad).is_err());
    bad = policy();
    bad.quorum = 1;
    assert!(TimeAdjuster::new(bad).is_err());
}

#[test]
fn one_source_cannot_extend_the_freshness_of_other_sources_votes() {
    let mut engine = TimeAdjuster::new(policy()).unwrap();
    for id in 1..=3 {
        engine
            .submit(id, 100, SECOND, Monotonic::from_micros(0))
            .unwrap();
    }
    assert!(
        engine
            .submit(1, 100, SECOND, Monotonic::from_micros(59_000_000))
            .unwrap()
    );
    let wall = Timestamp::from_millis(10_000);
    assert_eq!(
        engine
            .adjusted(wall, Monotonic::from_micros(59_000_000))
            .unwrap()
            .millis(),
        10_100
    );
    assert_eq!(
        engine.adjusted(wall, Monotonic::from_micros(60_000_000)),
        Ok(wall)
    );
    assert!(
        !engine
            .submit(1, 100, SECOND, Monotonic::from_micros(60_000_000))
            .unwrap()
    );
}

#[test]
fn sync_scheduler_uses_retry_success_and_cancellation_without_busy_work() {
    let now = Monotonic::from_micros(0);
    let mut schedule = SyncSchedule::new(SECOND * 60, SECOND).unwrap();
    assert!(schedule.due(now));
    schedule.completed(now, false).unwrap();
    assert!(!schedule.due(now));
    assert!(schedule.due(Monotonic::from_micros(1_000_000)));
    schedule.completed(now, true).unwrap();
    assert!(!schedule.due(Monotonic::from_micros(1_000_000)));
    schedule.stop();
    schedule.completed(now, true).unwrap();
    assert!(!schedule.due(Monotonic::from_micros(u64::MAX)));
    assert!(SyncSchedule::new(Duration::ZERO, SECOND).is_err());
}

fn response(request: &ntp::Request, seconds: [u8; 4]) -> [u8; 48] {
    let mut packet = [0; 48];
    packet[0] = 0x24;
    packet[1] = 1;
    packet[24..32].copy_from_slice(&request.bytes()[40..48]);
    packet[32..36].copy_from_slice(&seconds);
    packet[40..44].copy_from_slice(&seconds);
    packet
}

#[test]
fn ntp_literal_seconds_and_era_rollover_produce_correct_observations() {
    for (seconds, expected_request, server) in [
        (1000, [0x83, 0xaa, 0x82, 0x68], [0x83, 0xaa, 0x82, 0x69]),
        (2_085_978_500, [0, 0, 0, 4], [0, 0, 0, 5]),
    ] {
        let request = ntp::Request::new(Timestamp::from_seconds(seconds).unwrap());
        assert_eq!(&request.bytes()[40..44], expected_request);
        let packet = response(&request, server);
        let received = Timestamp::from_seconds(seconds + 2).unwrap();
        let sample = request
            .observe(&packet, received, SECOND * 2, SECOND * 3)
            .unwrap();
        assert_eq!(sample.offset_ms, 0);
        assert_eq!(sample.round_trip, SECOND * 2);
    }
}

#[test]
fn ntp_truncation_spoofed_origins_unsynchronized_servers_and_jumps_fail_closed() {
    let request = ntp::Request::new(Timestamp::from_seconds(1000).unwrap());
    let packet = response(&request, [0x83, 0xaa, 0x82, 0x69]);
    let received = Timestamp::from_seconds(1002).unwrap();
    for length in 0..48 {
        assert!(
            request
                .observe(&packet[..length], received, SECOND * 2, SECOND * 3)
                .is_err()
        );
    }
    for (index, value) in [(0, 0xe4), (0, 0x23), (1, 0), (1, 16), (24, 0), (8, 0xff)] {
        let mut invalid = packet;
        invalid[index] = value;
        assert!(
            request
                .observe(&invalid, received, SECOND * 2, SECOND * 3)
                .is_err()
        );
    }
    assert!(
        request
            .observe(&packet, received, SECOND * 4, SECOND * 3)
            .is_err()
    );
    assert!(
        request
            .observe(
                &packet,
                Timestamp::from_seconds(1100).unwrap(),
                SECOND * 2,
                SECOND * 3
            )
            .is_err()
    );
}
