//! Tests for anti-replay nonce primitive.
//!
//! Three things under test:
//! 1. [`generate_nonce`] produces distinct, non-empty, base64url-decodable
//!    strings across calls, with at least the expected byte length.
//! 2. [`verify_echoed_nonce`] (tolerant) and [`require_echoed_nonce`]
//!    (strict) classify match / mismatch / missing-echo exactly as
//!    documented — including the deliberate tolerance of a
//!    missing echo in [`verify_echoed_nonce`].
//! 3. The tolerant wiring into the wire DTOs: a request built without a
//!    `nonce` serializes with **no `nonce` key at all** (proving the
//!    addition is non-breaking against an older server), while a request
//!    built with one serializes it as an ordinary string field.

use authvon_core::error::AuthvonError;
use authvon_core::nonce::{generate_nonce, require_echoed_nonce, verify_echoed_nonce, NONCE_BYTES};
use authvon_core::wire::{AcquireSeatRequest, ActivateRequest, ValidateRequest};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::json;

// ─────────────────────────────────────────────────────────────────────────
// generate_nonce
// ─────────────────────────────────────────────────────────────────────────

#[test]
fn generate_nonce_is_non_empty_and_base64url_decodable_with_expected_length() {
    let nonce = generate_nonce().expect("RNG must succeed on this (native) target");
    assert!(!nonce.is_empty());
    let decoded = URL_SAFE_NO_PAD
        .decode(&nonce)
        .expect("must decode as unpadded base64url");
    assert!(
        decoded.len() >= NONCE_BYTES,
        "expected at least {NONCE_BYTES} random bytes, got {}",
        decoded.len()
    );
}

#[test]
fn generate_nonce_produces_distinct_values_across_many_calls() {
    let nonces: Vec<String> = (0..64).map(|_| generate_nonce().unwrap()).collect();
    let unique: std::collections::HashSet<&String> = nonces.iter().collect();
    assert_eq!(
        unique.len(),
        nonces.len(),
        "64 independently generated nonces must all be distinct"
    );
}

#[test]
fn generate_nonce_rejects_the_padded_and_standard_base64_alphabets() {
    // Sanity-check against this crate's unpadded-base64url-everywhere rule
    // (see crypto.rs) — a nonce must never contain '=', '+', or '/'.
    for _ in 0..16 {
        let nonce = generate_nonce().unwrap();
        assert!(!nonce.contains('='), "nonce must be unpadded: {nonce}");
        assert!(
            !nonce.contains('+'),
            "nonce must use URL-safe alphabet: {nonce}"
        );
        assert!(
            !nonce.contains('/'),
            "nonce must use URL-safe alphabet: {nonce}"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────
// verify_echoed_nonce (tolerant)
// ─────────────────────────────────────────────────────────────────────────

#[test]
fn verify_echoed_nonce_ok_on_match() {
    assert_eq!(verify_echoed_nonce("abc123", Some("abc123")), Ok(()));
}

#[test]
fn verify_echoed_nonce_err_nonce_mismatch_on_mismatch() {
    assert_eq!(
        verify_echoed_nonce("abc123", Some("xyz789")),
        Err(AuthvonError::NonceMismatch)
    );
}

#[test]
fn verify_echoed_nonce_ok_when_echo_is_absent_pre_phase_6_tolerance() {
    // The crux of the "tolerant" design: an older server never echoes a
    // nonce, so every current online response looks like `echoed: None` —
    // this must NOT be treated as an anti-replay failure.
    assert_eq!(verify_echoed_nonce("abc123", None), Ok(()));
}

#[test]
fn verify_echoed_nonce_mismatch_beats_case_or_whitespace_variants() {
    // Not a real security requirement, just confirms the compare is a
    // plain exact match, not some normalized/case-insensitive comparison
    // that could weaken the check.
    assert_eq!(
        verify_echoed_nonce("Abc123", Some("abc123")),
        Err(AuthvonError::NonceMismatch)
    );
    assert_eq!(
        verify_echoed_nonce("abc123", Some("abc123 ")),
        Err(AuthvonError::NonceMismatch)
    );
}

// ─────────────────────────────────────────────────────────────────────────
// require_echoed_nonce (strict)
// ─────────────────────────────────────────────────────────────────────────

#[test]
fn require_echoed_nonce_ok_on_match() {
    assert_eq!(require_echoed_nonce("abc123", Some("abc123")), Ok(()));
}

#[test]
fn require_echoed_nonce_err_nonce_mismatch_on_mismatch() {
    assert_eq!(
        require_echoed_nonce("abc123", Some("xyz789")),
        Err(AuthvonError::NonceMismatch)
    );
}

#[test]
fn require_echoed_nonce_err_nonce_missing_when_echo_is_absent() {
    // The strict counterpart: unlike verify_echoed_nonce, a missing echo is
    // itself a failure — this is what a transport that requires the echo switches to
    // once the server actually echoes.
    assert_eq!(
        require_echoed_nonce("abc123", None),
        Err(AuthvonError::NonceMissing)
    );
}

// ─────────────────────────────────────────────────────────────────────────
// Tolerant wiring into the wire DTOs — proves non-breaking
// ─────────────────────────────────────────────────────────────────────────

#[test]
fn activate_request_without_a_nonce_serializes_with_no_nonce_key() {
    let req = ActivateRequest {
        device_fingerprint: "fp-123".to_string(),
        device_name: None,
        device_metadata: None,
        user_ref: None,
        nonce: None,
    };
    let value = serde_json::to_value(&req).unwrap();
    // Byte-identical to the shape without a nonce: no "nonce" key appears at all.
    assert_eq!(value, json!({ "deviceFingerprint": "fp-123" }));
    assert!(
        value.as_object().unwrap().get("nonce").is_none(),
        "an absent nonce must not appear as a JSON key at all"
    );
}

#[test]
fn activate_request_with_a_nonce_serializes_it() {
    let req = ActivateRequest {
        device_fingerprint: "fp-123".to_string(),
        device_name: None,
        device_metadata: None,
        user_ref: None,
        nonce: Some("n0nce-value".to_string()),
    };
    let value = serde_json::to_value(&req).unwrap();
    assert_eq!(
        value,
        json!({ "deviceFingerprint": "fp-123", "nonce": "n0nce-value" })
    );
}

#[test]
fn validate_request_without_a_nonce_serializes_with_no_nonce_key() {
    let req = ValidateRequest {
        device_fingerprint: "fp-123".to_string(),
        scope: None,
        device_metadata: None,
        user_ref: None,
        nonce: None,
    };
    let value = serde_json::to_value(&req).unwrap();
    assert_eq!(value, json!({ "deviceFingerprint": "fp-123" }));
}

#[test]
fn validate_request_with_a_nonce_serializes_it() {
    let req = ValidateRequest {
        device_fingerprint: "fp-123".to_string(),
        scope: None,
        device_metadata: None,
        user_ref: None,
        nonce: Some("n0nce-value".to_string()),
    };
    let value = serde_json::to_value(&req).unwrap();
    assert_eq!(
        value,
        json!({ "deviceFingerprint": "fp-123", "nonce": "n0nce-value" })
    );
}

#[test]
fn acquire_seat_request_without_a_nonce_serializes_with_no_nonce_key() {
    let req = AcquireSeatRequest {
        device_fingerprint: Some("fp-123".to_string()),
        offline: Some(true),
        duration_seconds: None,
        nonce: None,
    };
    let value = serde_json::to_value(&req).unwrap();
    assert_eq!(
        value,
        json!({ "deviceFingerprint": "fp-123", "offline": true })
    );
}

#[test]
fn acquire_seat_request_with_a_nonce_serializes_it() {
    let req = AcquireSeatRequest {
        device_fingerprint: Some("fp-123".to_string()),
        offline: Some(true),
        duration_seconds: None,
        nonce: Some("n0nce-value".to_string()),
    };
    let value = serde_json::to_value(&req).unwrap();
    assert_eq!(
        value,
        json!({
            "deviceFingerprint": "fp-123",
            "offline": true,
            "nonce": "n0nce-value",
        })
    );
}

// ─────────────────────────────────────────────────────────────────────────
// Response DTOs carry no nonce: the echo is verified inside the signed
// attestation (`attestation.rs`), so a `nonce` key in `data` is ignored.
// ─────────────────────────────────────────────────────────────────────────

#[test]
fn response_dtos_ignore_a_nonce_key_in_data() {
    use authvon_core::wire::{Activation, LeaseResult, ValidationResult};
    let result: ValidationResult = serde_json::from_value(json!({
        "valid": true, "code": "VALID", "licenseId": "lic_1", "nonce": "n0nce-value",
    }))
    .unwrap();
    assert!(serde_json::to_value(&result).unwrap().get("nonce").is_none());
    let activation: Activation = serde_json::from_value(json!({
        "id": "act_1", "licenseId": "lic_1", "deviceFingerprint": "fp-123",
        "status": "active", "activatedAt": "2026-01-01T00:00:00.000Z", "nonce": "n0nce-value",
    }))
    .unwrap();
    assert!(serde_json::to_value(&activation).unwrap().get("nonce").is_none());
    let lease: LeaseResult = serde_json::from_value(json!({
        "leaseToken": "lt_1", "expiresAt": "2026-01-01T01:00:00.000Z", "isOffline": false,
        "heartbeatIntervalSeconds": 30, "nonce": "n0nce-value",
    }))
    .unwrap();
    assert!(serde_json::to_value(&lease).unwrap().get("nonce").is_none());
}

// ─────────────────────────────────────────────────────────────────────────
// End-to-end style: generate -> (simulate echo) -> verify
// ─────────────────────────────────────────────────────────────────────────

#[test]
fn end_to_end_generate_then_tolerant_verify_against_a_fresh_echo() {
    let sent = generate_nonce().unwrap();
    // Simulate a server that echoes the nonce back verbatim.
    let echoed = sent.clone();
    assert_eq!(verify_echoed_nonce(&sent, Some(echoed.as_str())), Ok(()));
    assert_eq!(require_echoed_nonce(&sent, Some(echoed.as_str())), Ok(()));
}

#[test]
fn end_to_end_generate_then_reject_a_replayed_stale_echo() {
    let sent = generate_nonce().unwrap();
    let stale_from_a_previous_exchange = generate_nonce().unwrap();
    assert_eq!(
        verify_echoed_nonce(&sent, Some(stale_from_a_previous_exchange.as_str())),
        Err(AuthvonError::NonceMismatch)
    );
}
