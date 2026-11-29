use authvon_core::{check_clock_rollback, AuthvonError, CLOCK_ROLLBACK_TOLERANCE_SECS};
use serde::Deserialize;

const VECTORS_JSON: &str = include_str!("../../fixtures/clock_rollback_vectors.json");
#[derive(Deserialize)]
struct Vector { name: String, high_water: Option<i64>, now: i64, expected: String }

#[test]
fn every_vector_row_matches_the_rule_table() {
    let rows: Vec<Vector> = serde_json::from_str(VECTORS_JSON).unwrap();
    assert!(rows.len() >= 7);
    for v in rows {
        let got = check_clock_rollback(v.high_water, v.now);
        match (v.expected.as_str(), got) {
            ("ok", Ok(())) => {}
            (code, Err(AuthvonError::License { code: c, .. })) if code == c => {}
            (exp, got) => panic!("{}: expected {exp}, got {got:?}", v.name),
        }
    }
}

#[test]
fn failure_is_a_license_error_with_the_rollback_code() {
    assert_eq!(CLOCK_ROLLBACK_TOLERANCE_SECS, 300);
    match check_clock_rollback(Some(10_000), 1_000) {
        Err(AuthvonError::License { code, message, details }) => {
            assert_eq!(code, "CLOCK_ROLLED_BACK");
            assert_eq!(
                message,
                "this device's clock is earlier than a time it already saw; set the clock correctly or go online once"
            );
            assert!(details.is_none());
        }
        other => panic!("expected CLOCK_ROLLED_BACK, got {other:?}"),
    }
}

#[test]
fn extreme_values_saturate_instead_of_overflowing() {
    assert!(check_clock_rollback(Some(i64::MAX), i64::MIN).is_err());
    assert!(check_clock_rollback(Some(i64::MIN), i64::MAX).is_ok());
}
