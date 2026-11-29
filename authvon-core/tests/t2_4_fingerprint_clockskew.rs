//! Golden-vector + property tests for canonical fingerprint
//! and clock-skew.
//!
//! `fingerprint_vector.json` is a cross-language golden vector produced by
//! actually *running* the real TypeScript
//! `computeFingerprint()` (the TypeScript SDK's fingerprint module) via
//! `fixtures/generate_fingerprint_vector.ts` — not
//! hand-derived — so a match here is byte-exact proof that
//! `authvon_core::fingerprint::compute_fingerprint` reproduces the server's
//! `fpr` claim (the Authvon server's fingerprint module
//! `computeLicenseFingerprint`, confirmed identical to the SDK-TS
//! implementation by inspection) exactly.

use authvon_core::clock_skew::{is_significant, skew_ms, SKEW_WARNING_THRESHOLD_MS};
use authvon_core::fingerprint::{compute_fingerprint, FingerprintInput};

const FINGERPRINT_VECTOR_JSON: &str = include_str!("../../fixtures/fingerprint_vector.json");

#[derive(serde::Deserialize)]
struct FingerprintVectorFixture {
    input: FingerprintInput,
    expected_sha256: String,
}

fn fixture() -> FingerprintVectorFixture {
    serde_json::from_str(FINGERPRINT_VECTOR_JSON).expect("fingerprint_vector.json must parse")
}

#[test]
fn compute_fingerprint_matches_the_real_ts_golden_vector_byte_exact() {
    let fx = fixture();
    assert_eq!(
        compute_fingerprint(&fx.input),
        fx.expected_sha256,
        "authvon-core's compute_fingerprint must reproduce computeFingerprint() \
         (the TypeScript SDK's fingerprint module) byte-for-byte"
    );
}

#[test]
fn compute_fingerprint_is_deterministic_for_the_same_input() {
    let fx = fixture();
    let first = compute_fingerprint(&fx.input);
    let second = compute_fingerprint(&fx.input);
    assert_eq!(first, second);
    assert_eq!(first, fx.expected_sha256);
}

#[test]
fn compute_fingerprint_is_independent_of_initial_features_input_order() {
    // computeFingerprint sorts `initial_features` internally
    // (`[...content.initialFeatures].sort()`), so feeding the same set of
    // features in a different order must yield the identical fingerprint —
    // this is the property that proves the canonicalization step (not just
    // the golden vector's one fixed ordering) actually normalizes order.
    let fx = fixture();

    let mut reversed = fx.input.clone();
    reversed.initial_features.reverse();
    assert_ne!(
        reversed.initial_features, fx.input.initial_features,
        "sanity: reversing must actually change the Vec's order"
    );
    assert_eq!(compute_fingerprint(&reversed), fx.expected_sha256);

    let mut sorted_already = fx.input.clone();
    sorted_already.initial_features.sort_unstable();
    assert_eq!(compute_fingerprint(&sorted_already), fx.expected_sha256);
}

#[test]
fn compute_fingerprint_changes_when_any_field_changes() {
    let fx = fixture();

    let mut different_id = fx.input.clone();
    different_id.id.push('x');
    assert_ne!(compute_fingerprint(&different_id), fx.expected_sha256);

    let mut different_product = fx.input.clone();
    different_product.product_id.push('x');
    assert_ne!(compute_fingerprint(&different_product), fx.expected_sha256);

    let mut different_expiry = fx.input.clone();
    different_expiry.initial_expires_at = None;
    assert_ne!(compute_fingerprint(&different_expiry), fx.expected_sha256);

    let mut different_max_activations = fx.input.clone();
    different_max_activations.initial_max_activations += 1;
    assert_ne!(
        compute_fingerprint(&different_max_activations),
        fx.expected_sha256
    );

    let mut different_features = fx.input.clone();
    different_features
        .initial_features
        .push("extra-feature".to_string());
    assert_ne!(compute_fingerprint(&different_features), fx.expected_sha256);
}

#[test]
fn compute_fingerprint_output_is_64_char_lowercase_hex() {
    let fx = fixture();
    let hash = compute_fingerprint(&fx.input);
    assert_eq!(hash.len(), 64, "SHA-256 hex digest must be 64 chars");
    assert!(
        hash.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "must be lowercase hex, got {hash}"
    );
}

// --- clock-skew --------------------------------------------------------

#[test]
fn skew_ms_sign_and_magnitude_are_correct() {
    // Local clock 90 seconds ahead of the server -> positive drift.
    assert_eq!(skew_ms(1_700_000_000_000, 1_700_000_090_000), 90_000);
    // Local clock 90 seconds behind the server -> negative drift.
    assert_eq!(skew_ms(1_700_000_090_000, 1_700_000_000_000), -90_000);
    // Perfectly in sync -> zero drift.
    assert_eq!(skew_ms(1_700_000_000_000, 1_700_000_000_000), 0);
}

#[test]
fn is_significant_true_past_five_minutes_false_within_it() {
    let five_min = SKEW_WARNING_THRESHOLD_MS;
    assert_eq!(five_min, 300_000);

    // Within the threshold (both directions) -> not significant.
    assert!(!is_significant(0));
    assert!(!is_significant(five_min - 1));
    assert!(!is_significant(-(five_min - 1)));
    // Exactly at the threshold -> TS uses a strict `>`, so still NOT
    // significant at exactly 300_000ms.
    assert!(!is_significant(five_min));
    assert!(!is_significant(-five_min));

    // Past the threshold (both directions) -> significant.
    assert!(is_significant(five_min + 1));
    assert!(is_significant(-(five_min + 1)));
    assert!(is_significant(10 * 60 * 1000));
    assert!(is_significant(-10 * 60 * 1000));
}

#[test]
fn skew_ms_and_is_significant_compose_end_to_end() {
    // A server 6 minutes behind the caller's local clock should be flagged.
    let server_epoch_ms: i64 = 1_700_000_000_000;
    let local_epoch_ms: i64 = server_epoch_ms + 6 * 60 * 1000;
    let drift = skew_ms(server_epoch_ms, local_epoch_ms);
    assert_eq!(drift, 6 * 60 * 1000);
    assert!(is_significant(drift));

    // A server only 1 minute off should not be flagged.
    let local_epoch_ms_close: i64 = server_epoch_ms + 60 * 1000;
    let drift_close = skew_ms(server_epoch_ms, local_epoch_ms_close);
    assert!(!is_significant(drift_close));
}
