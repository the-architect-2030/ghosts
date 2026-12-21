use ghosts_i2p_core::config::LogLevel;
use ghosts_i2p_core::telemetry::*;
use ghosts_i2p_core::time::Monotonic;
use std::sync::Arc;

#[test]
fn counters_are_fixed_atomic_and_checked_not_silently_wrapped() {
    let counters = Arc::new(Counters::default());
    std::thread::scope(|threads| {
        for _ in 0..8 {
            let counters = counters.clone();
            threads.spawn(move || {
                for _ in 0..1000 {
                    counters.add(Metric::BytesReceived, 1).unwrap();
                }
            });
        }
    });
    assert_eq!(counters.snapshot().get(Metric::BytesReceived), 8000);
    counters.add(Metric::AuthFailures, u64::MAX).unwrap();
    assert_eq!(counters.add(Metric::AuthFailures, 1), Err(CounterOverflow));
    assert_eq!(counters.snapshot().get(Metric::AuthFailures), u64::MAX);
    assert_eq!(METRIC_COUNT, 13);
}

#[test]
fn redaction_never_calls_sensitive_debug_or_display() {
    struct Secret;
    impl std::fmt::Debug for Secret {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("must never format secret")
        }
    }
    impl std::fmt::Display for Secret {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("must never format secret")
        }
    }
    assert_eq!(
        format!("{} {:?}", Sensitive::new(&Secret), Sensitive::new(&Secret)),
        "[REDACTED] [REDACTED]"
    );
    assert!(
        !format!("{:?}", Sensitive::new("UNIQUE-SECRET-MARKER")).contains("UNIQUE-SECRET-MARKER")
    );
}

#[test]
fn filtering_queue_bounds_rate_limits_and_reload_are_explicit() {
    let now = Monotonic::from_micros(0);
    let mut logger = Logger::new(LogLevel::Warn, 1, 1, 1, now).unwrap();
    assert_eq!(
        logger.record(now, Severity::Info, Event::Starting),
        Ok(false)
    );
    assert_eq!(
        logger.record(now, Severity::Warn, Event::BudgetExhausted),
        Ok(true)
    );
    assert_eq!(
        logger.record(now, Severity::Error, Event::TaskFailed),
        Err(LogError::Full)
    );
    let record = logger.pop().unwrap();
    let mut line = Vec::new();
    record.write_to(&mut line).unwrap();
    assert_eq!(line, b"Warn BudgetExhausted\n");
    assert_eq!(
        logger.record(now, Severity::Warn, Event::QueueFull),
        Err(LogError::RateLimited)
    );
    assert_eq!(
        logger.record(
            Monotonic::from_micros(1_000_000),
            Severity::Warn,
            Event::QueueFull
        ),
        Ok(true)
    );
    logger.pop();
    assert_eq!(
        logger.record(now, Severity::Warn, Event::QueueFull),
        Err(LogError::ClockRegression)
    );
    logger.set_level(LogLevel::None);
    assert_eq!(
        logger.record(now, Severity::Critical, Event::TaskFailed),
        Ok(false)
    );
    assert!(logger.is_empty());
    assert_eq!(logger.counters.snapshot().get(Metric::LogDropped), 3);
    assert!(Logger::new(LogLevel::Debug, 4097, 1, 1, now).is_err());
}

#[test]
fn every_level_and_fixed_event_are_rendered_without_external_data() {
    let now = Monotonic::from_micros(0);
    for (level, admitted) in [
        (LogLevel::Debug, 5),
        (LogLevel::Info, 4),
        (LogLevel::Warn, 3),
        (LogLevel::Error, 2),
        (LogLevel::Critical, 1),
        (LogLevel::None, 0),
    ] {
        let mut logger = Logger::new(level, 8, 8, 8, now).unwrap();
        for severity in [
            Severity::Debug,
            Severity::Info,
            Severity::Warn,
            Severity::Error,
            Severity::Critical,
        ] {
            logger
                .record(now, severity, Event::AuthenticationFailed)
                .unwrap();
        }
        assert_eq!(logger.len(), admitted);
    }
    let record = LogRecord {
        at: now,
        severity: Severity::Error,
        event: Event::StorageFailed,
    };
    struct Failing;
    impl std::io::Write for Failing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::WriteZero.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    assert!(record.write_to(&mut Failing).is_err());
}
