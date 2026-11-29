//! Golden-vector tests for revocation-list parse +
//! signature verification.
//!
//! Loads the real server-signed `revocation_list.json` fixture via
//! `include_str!` and proves `authvon_core::revocation::parse_and_verify`
//! is byte- and crypto-compatible with
//! the Authvon server's revocation-list module
//! (`getSignedRevocationList`): the real list verifies, `is_revoked` finds
//! known ids and rejects unknown ones, the `reason: null` entry survives
//! the round trip, and tampering `published_at` / an entry / the signature
//! itself is rejected. The signature verifying at all is itself proof the
//! `{published_at, revoked}` re-serialization is byte-exact — see
//! `authvon-core/src/revocation.rs`'s unit tests for a hand-built
//! byte-exactness assertion independent of crypto.

use authvon_core::error::AuthvonError;
use authvon_core::jwks;
use authvon_core::revocation::parse_and_verify;

const JWKS_JSON: &str = include_str!("../../fixtures/jwks.json");
const REVOCATION_LIST_JSON: &str = include_str!("../../fixtures/revocation_list.json");

#[test]
fn real_fixture_parses_and_verifies() {
    let key = jwks::from_jwks_json(JWKS_JSON).expect("jwks fixture must parse");
    let list = parse_and_verify(REVOCATION_LIST_JSON, &key).expect("fixture list must verify");

    assert_eq!(list.published_at, "2026-02-01T00:00:00.000Z");
    assert_eq!(list.revoked.len(), 3);
}

#[test]
fn is_revoked_true_for_a_revoked_id_false_for_an_unknown_id() {
    let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
    let list = parse_and_verify(REVOCATION_LIST_JSON, &key).unwrap();

    assert!(list.is_revoked("e1111111-1111-4111-8111-111111111111"));
    assert!(list.is_revoked("e3333333-3333-4333-8333-333333333333"));
    assert!(!list.is_revoked("d1111111-1111-4111-8111-111111111111"));
    assert!(!list.is_revoked(""));
}

#[test]
fn reason_null_entry_is_present_and_round_trips_as_none() {
    let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
    let list = parse_and_verify(REVOCATION_LIST_JSON, &key).unwrap();

    let null_reason_entry = list
        .revoked
        .iter()
        .find(|e| e.id == "e2222222-2222-4222-8222-222222222222")
        .expect("the reason:null fixture entry must be present in the parsed list");
    assert_eq!(null_reason_entry.reason, None);
}

#[test]
fn tampered_published_at_fails_signature_verification() {
    let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
    let tampered = REVOCATION_LIST_JSON.replacen(
        "\"published_at\": \"2026-02-01T00:00:00.000Z\"",
        "\"published_at\": \"2099-01-01T00:00:00.000Z\"",
        1,
    );
    assert_ne!(
        tampered, REVOCATION_LIST_JSON,
        "sanity: replacement matched"
    );

    let err = parse_and_verify(&tampered, &key).expect_err("tampered published_at must not verify");
    assert_eq!(err, AuthvonError::RevocationSignature);
}

#[test]
fn tampered_entry_fails_signature_verification() {
    let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
    // Flip the id of one entry — same shape, different signed bytes.
    let tampered = REVOCATION_LIST_JSON.replacen(
        "e3333333-3333-4333-8333-333333333333",
        "eeeeeeee-3333-4333-8333-333333333333",
        1,
    );
    assert_ne!(
        tampered, REVOCATION_LIST_JSON,
        "sanity: replacement matched"
    );

    let err = parse_and_verify(&tampered, &key).expect_err("tampered entry must not verify");
    assert_eq!(err, AuthvonError::RevocationSignature);
}

#[test]
fn corrupted_signature_field_fails_verification() {
    let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
    let doc: serde_json::Value = serde_json::from_str(REVOCATION_LIST_JSON).unwrap();
    let sig = doc["signature"].as_str().unwrap().to_string();

    // Flip an early character (not the last — unpadded base64's final
    // symbol only accepts a restricted subset of values, which could turn
    // the flip into a base64-decode error rather than a wrong-but-decodable
    // signature) so it's still syntactically valid base64url but decodes to
    // different signature bytes.
    let mut chars: Vec<char> = sig.chars().collect();
    chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
    let corrupted_sig: String = chars.into_iter().collect();

    let tampered = REVOCATION_LIST_JSON.replacen(&sig, &corrupted_sig, 1);
    assert_ne!(
        tampered, REVOCATION_LIST_JSON,
        "sanity: replacement matched"
    );

    let err = parse_and_verify(&tampered, &key).expect_err("corrupted signature must not verify");
    assert_eq!(err, AuthvonError::RevocationSignature);
}

#[test]
fn malformed_json_fails_to_parse_before_any_signature_check() {
    let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
    let err = parse_and_verify("{ not valid json", &key).expect_err("malformed JSON must fail");
    match err {
        AuthvonError::Json(_) => {}
        other => panic!("expected AuthvonError::Json, got {other:?}"),
    }
}
