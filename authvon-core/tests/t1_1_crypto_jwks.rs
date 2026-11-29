//! Golden-vector tests for Ed25519 verify + base64url +
//! JWKS key parsing.
//!
//! These load the real fixtures emitted by the server's own signer
//! (`fixtures/generate.ts`) and prove
//! `authvon-core::crypto` + `authvon-core::jwks` are byte- and
//! crypto-compatible with the server: the JWKS parses to a 32-byte key,
//! that key verifies the real `activation_token.jwt` signature, a
//! single-bit tamper of the signature is rejected, and base64url
//! round-trips exactly.
//!
//! `std::fs` is intentionally NOT used here (or anywhere in this crate) —
//! fixtures are pulled in at compile time via `include_str!`/`include_bytes!`
//! so the library (and its tests) stay filesystem-free, per the hard
//! rule that `authvon-core` performs no I/O.

use authvon_core::crypto::{b64url_decode, b64url_encode, verify_ed25519};
use authvon_core::jwks::{self, KEY_LEN};

const JWKS_JSON: &str = include_str!("../../fixtures/jwks.json");
const RAW_PUBLIC_KEY_B64URL: &str = include_str!("../../fixtures/public_key.b64url.txt");
const ACTIVATION_TOKEN_JWT: &str = include_str!("../../fixtures/activation_token.jwt");

#[test]
fn jwks_fixture_parses_to_a_32_byte_ed25519_key() {
    let key = jwks::from_jwks_json(JWKS_JSON).expect("jwks.json fixture must parse");
    assert_eq!(key.as_bytes().len(), KEY_LEN);
    assert_eq!(key.as_bytes().len(), 32);
}

#[test]
fn activation_token_signature_verifies_against_the_jwks_key() {
    let key = jwks::from_jwks_json(JWKS_JSON).expect("jwks.json fixture must parse");

    let token = ACTIVATION_TOKEN_JWT.trim();
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "compact JWS must have exactly 3 parts");
    let [header_b64, payload_b64, sig_b64] = [parts[0], parts[1], parts[2]];

    // Verification is over the received `header.payload` ASCII bytes
    // exactly as transmitted — never a re-serialization.
    let message = format!("{header_b64}.{payload_b64}");
    let signature = b64url_decode(sig_b64).expect("signature must be valid base64url");

    verify_ed25519(key.as_bytes(), message.as_bytes(), &signature)
        .expect("real engine-signed activation token must verify");
}

#[test]
fn activation_token_signature_rejects_a_single_flipped_bit() {
    let key = jwks::from_jwks_json(JWKS_JSON).expect("jwks.json fixture must parse");

    let token = ACTIVATION_TOKEN_JWT.trim();
    let parts: Vec<&str> = token.split('.').collect();
    let [header_b64, payload_b64, sig_b64] = [parts[0], parts[1], parts[2]];
    let message = format!("{header_b64}.{payload_b64}");

    let mut signature = b64url_decode(sig_b64).expect("signature must be valid base64url");
    signature[0] ^= 0x01; // flip one bit of the signature

    let result = verify_ed25519(key.as_bytes(), message.as_bytes(), &signature);
    assert!(result.is_err(), "tampered signature must NOT verify");
}

#[test]
fn activation_token_signature_rejects_a_tampered_message() {
    // Same valid signature, but the message it's checked against is
    // altered (payload byte flipped) — must also fail.
    let key = jwks::from_jwks_json(JWKS_JSON).expect("jwks.json fixture must parse");

    let token = ACTIVATION_TOKEN_JWT.trim();
    let parts: Vec<&str> = token.split('.').collect();
    let [header_b64, payload_b64, sig_b64] = [parts[0], parts[1], parts[2]];
    let signature = b64url_decode(sig_b64).expect("signature must be valid base64url");

    let mut tampered_message = format!("{header_b64}.{payload_b64}").into_bytes();
    let last = tampered_message.len() - 1;
    tampered_message[last] ^= 0x01;

    let result = verify_ed25519(key.as_bytes(), &tampered_message, &signature);
    assert!(
        result.is_err(),
        "signature over a tampered message must NOT verify"
    );
}

#[test]
fn b64url_round_trip_matches_fixture_public_key_string() {
    let x = RAW_PUBLIC_KEY_B64URL.trim();
    let decoded = b64url_decode(x).expect("fixture x must decode");
    assert_eq!(decoded.len(), KEY_LEN);
    assert_eq!(
        b64url_encode(&decoded),
        x,
        "round-trip must reproduce the exact same string"
    );
}

#[test]
fn from_raw_b64url_and_from_jwks_json_agree_on_the_same_key() {
    let from_jwks = jwks::from_jwks_json(JWKS_JSON).unwrap();
    let from_raw = jwks::from_raw_b64url(RAW_PUBLIC_KEY_B64URL).unwrap();
    assert_eq!(from_jwks.as_bytes(), from_raw.as_bytes());
}
