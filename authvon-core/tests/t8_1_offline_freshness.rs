use authvon_core::{check_offline_freshness, AuthvonError};
use serde::Deserialize;

const VECTORS_JSON: &str = include_str!("../../fixtures/offline_freshness_vectors.json");
#[derive(Deserialize)]
struct Vector { name: String, rev_max_age: Option<i64>, first_conn_by: Option<i64>, fetched_at: Option<i64>, now: i64, expected: String }

/// [enforces:revocationCheckMaxStalenessSeconds]
/// [enforces:firstConnectionGraceSeconds]
#[test]
fn every_vector_row_matches_the_rule_table() {
    let rows: Vec<Vector> = serde_json::from_str(VECTORS_JSON).unwrap();
    assert!(rows.len() >= 12);
    for v in rows {
        let got = check_offline_freshness(v.rev_max_age, v.first_conn_by, v.fetched_at, v.now);
        match (v.expected.as_str(), got) {
            ("ok", Ok(())) => {}
            (code, Err(AuthvonError::License { code: c, .. })) if code == c => {}
            (exp, got) => panic!("{}: expected {exp}, got {got:?}", v.name),
        }
    }
}

#[test]
fn garbled_fetch_stamp_saturates_instead_of_overflowing() {
    let got = check_offline_freshness(Some(100), None, Some(i64::MIN), 1_800_000_000);
    match got {
        Err(AuthvonError::License { code, .. }) => assert_eq!(code, "REVOCATION_LIST_STALE"),
        other => panic!("expected REVOCATION_LIST_STALE, got {other:?}"),
    }
}
