//! Pure clock-skew drift comparison — the stateless half of
//! `ClockSkewDetector` (the TypeScript SDK's clock-skew module).
//!
//!
//! The TS `ClockSkewDetector` keeps a little mutable state on top of this
//! comparison: a running `skewMs` field, and a one-shot `warned` flag so its
//! `onWarning` callback fires at most once per detector instance. That
//! scheduling/state-holding responsibility belongs to whatever *runs* over
//! time (a host SDK's client — the `authvon` crate — or a future language
//! wrapper), not to this network- and time-agnostic core: `authvon-core`
//! never touches the system clock or keeps mutable session state, so it only
//! exposes the pure epoch-millis comparison a stateful detector is built on.

/// Threshold, in milliseconds, above which clock skew is considered
/// significant — mirrors `SKEW_WARNING_THRESHOLD_MS` in
/// the TypeScript SDK's clock-skew module (5 minutes).
pub const SKEW_WARNING_THRESHOLD_MS: i64 = 5 * 60 * 1000;

/// Computes the clock-skew drift between a server-reported epoch and the
/// caller's local epoch, both in milliseconds.
///
/// Returns `local_epoch_ms - server_epoch_ms`: positive means the local
/// clock is *ahead* of the server, negative means it's *behind* — mirrors
/// `ClockSkewDetector.record`'s `drift = localNow - serverDate.getTime()`.
/// Both epochs are caller-supplied (e.g. `Date.now()`-equivalent local time
/// and a parsed server `Date` response header) since this crate never reads
/// the system clock itself.
pub fn skew_ms(server_epoch_ms: i64, local_epoch_ms: i64) -> i64 {
    local_epoch_ms - server_epoch_ms
}

/// `true` iff the absolute skew exceeds the 5-minute significance
/// threshold — mirrors `Math.abs(drift) > SKEW_WARNING_THRESHOLD_MS` in
/// the TypeScript SDK's clock-skew module.
pub fn is_significant(skew_ms: i64) -> bool {
    skew_ms.abs() > SKEW_WARNING_THRESHOLD_MS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skew_ms_is_local_minus_server() {
        // Local ahead of server by 1000ms -> positive drift.
        assert_eq!(skew_ms(1_000_000, 1_001_000), 1_000);
        // Local behind server by 1000ms -> negative drift.
        assert_eq!(skew_ms(1_001_000, 1_000_000), -1_000);
        // No drift.
        assert_eq!(skew_ms(1_000_000, 1_000_000), 0);
    }

    #[test]
    fn is_significant_false_within_the_five_minute_threshold() {
        assert!(!is_significant(0));
        assert!(!is_significant(SKEW_WARNING_THRESHOLD_MS)); // exactly at threshold: TS uses `>`, not `>=`
        assert!(!is_significant(-SKEW_WARNING_THRESHOLD_MS));
        assert!(!is_significant(4 * 60 * 1000));
        assert!(!is_significant(-4 * 60 * 1000));
    }

    #[test]
    fn is_significant_true_past_the_five_minute_threshold_either_direction() {
        assert!(is_significant(SKEW_WARNING_THRESHOLD_MS + 1));
        assert!(is_significant(-(SKEW_WARNING_THRESHOLD_MS + 1)));
        assert!(is_significant(10 * 60 * 1000));
        assert!(is_significant(-10 * 60 * 1000));
    }
}
