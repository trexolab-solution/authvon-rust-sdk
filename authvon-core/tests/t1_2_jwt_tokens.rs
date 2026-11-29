//! Golden-vector tests for compact-JWS parse + claim
//! validation + token DTOs.
//!
//! Loads the real server-signed fixtures via `include_str!` (no
//! `std::fs` — fixtures are compiled in, keeping the crate + its tests
//! filesystem-free) and proves `authvon_core::tokens` verifies + decodes
//! each token type correctly, and rejects the negative cases (expired,
//! wrong scope, tampered signature).

use authvon_core::jwks;
use authvon_core::tokens::{
    verify_activation_token, verify_domain_token_raw, verify_floating_lease_token,
};

const JWKS_JSON: &str = include_str!("../../fixtures/jwks.json");
const ACTIVATION_TOKEN_JWT: &str = include_str!("../../fixtures/activation_token.jwt");
const DOMAIN_TOKEN_JWT: &str = include_str!("../../fixtures/domain_token.jwt");
const FLOATING_LEASE_TOKEN_JWT: &str = include_str!("../../fixtures/floating_lease_token.jwt");

/// Fixtures pin `iat`/`nbf` to 2026-01-01T00:00:00Z (1767225600) and `exp` to
/// 2099-12-31T23:59:59Z (4102444799) — this sits comfortably between the two.
const NOW_UNIX: i64 = 1_800_000_000;

#[test]
fn activation_token_verifies_and_decodes_matching_the_payload_fixture() {
    let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
    let payload =
        verify_activation_token(ACTIVATION_TOKEN_JWT.trim(), &key, NOW_UNIX, None).expect("must verify");

    assert_eq!(payload.sub, "a1111111-1111-4111-8111-111111111111");
    assert_eq!(payload.scope, "activation_offline");
    assert_eq!(
        payload.fpr,
        "3f1e6b0a1d9c8f2e7a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9012"
    );
    assert_eq!(payload.cid, "cust_activation_0001");
    assert_eq!(payload.wmk.as_deref(), Some("cust_activation_0001"));
    assert_eq!(payload.pid, "a2222222-2222-4222-8222-222222222222");
    assert_eq!(payload.exp, 4_102_444_799);
    assert_eq!(payload.iat, 1_767_225_600);
    assert_eq!(payload.nbf, 1_767_225_600);
    assert_eq!(payload.immut.id, "a1111111-1111-4111-8111-111111111111");
    assert_eq!(payload.immut.initial_max_activations, 3);
    assert_eq!(payload.immut.initial_expires_at, None);
    assert_eq!(
        payload.immut.initial_features,
        vec!["core".to_string(), "reporting".to_string()]
    );
    assert_eq!(payload.cur.status, "active");
    assert_eq!(payload.pol.type_, "perpetual");
    assert_eq!(payload.pol.expires_at, None);
    assert_eq!(payload.rev_max_age, Some(604_800));
    assert_eq!(payload.first_conn_by, Some(1_767_225_600 + 86_400));
}

#[test]
fn domain_token_verifies_and_decodes_matching_the_payload_fixture() {
    let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
    let payload =
        verify_domain_token_raw(DOMAIN_TOKEN_JWT.trim(), &key, NOW_UNIX, None).expect("must verify");

    assert_eq!(payload.sub, "b1111111-1111-4111-8111-111111111111");
    assert_eq!(payload.scope, "activation_domain");
    assert_eq!(payload.aud, "cust_domain_0001");
    assert_eq!(payload.wmk.as_deref(), Some("cust_domain_0001"));
    assert_eq!(
        payload.bind.hosts,
        vec!["app.example.com".to_string(), "*.example.org".to_string()]
    );
    assert_eq!(payload.bind.type_, "domain");
    assert!(payload.bind.allow_localhost);
    assert_eq!(payload.bind.enforcement, "degraded");
    assert_eq!(
        payload.immut.initial_expires_at.as_deref(),
        Some("2099-12-31T23:59:59.000Z")
    );
    assert_eq!(payload.pol.type_, "subscription");
}

#[test]
fn floating_lease_token_verifies_and_decodes_matching_the_payload_fixture() {
    let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
    let payload = verify_floating_lease_token(FLOATING_LEASE_TOKEN_JWT.trim(), &key, NOW_UNIX, None)
        .expect("must verify");

    assert_eq!(payload.sub, "c1111111-1111-4111-8111-111111111111");
    assert_eq!(payload.scope, "floating_offline");
    assert_eq!(payload.aud, "any");
    assert_eq!(payload.cid, "cust_floating_0001");
    assert_eq!(payload.wmk.as_deref(), Some("cust_floating_0001"));
    assert_eq!(payload.feat, vec!["core".to_string(), "seats".to_string()]);
    assert_eq!(payload.pol.max_concurrent, 5);
    assert_eq!(payload.pol.heartbeat_interval, 120);
    assert!(payload.pol.offline_enabled);
}

#[test]
fn activation_token_rejects_now_past_exp_as_expired() {
    let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
    let far_future_past_exp = 4_200_000_000_i64; // well past the fixture's 2099-12-31 exp
    let err = verify_activation_token(ACTIVATION_TOKEN_JWT.trim(), &key, far_future_past_exp, None)
        .expect_err("must be expired");
    assert_eq!(err, authvon_core::error::AuthvonError::Expired);
}

#[test]
fn floating_lease_token_rejects_now_past_exp_as_expired() {
    let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
    let far_future_past_exp = 4_200_000_000_i64;
    let err =
        verify_floating_lease_token(FLOATING_LEASE_TOKEN_JWT.trim(), &key, far_future_past_exp, None)
            .expect_err("must be expired");
    assert_eq!(err, authvon_core::error::AuthvonError::Expired);
}

#[test]
fn domain_token_rejects_wrong_expected_scope() {
    let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
    // Feed the domain token through the activation-scoped entry point —
    // signature verifies fine, but scope must not match.
    let err =
        authvon_core::tokens::verify_activation_token(DOMAIN_TOKEN_JWT.trim(), &key, NOW_UNIX, None)
            .expect_err("scope must not match activation_offline");
    match err {
        authvon_core::error::AuthvonError::ScopeMismatch { expected, actual } => {
            assert_eq!(expected, "activation_offline");
            assert_eq!(actual, "activation_domain");
        }
        other => panic!("expected ScopeMismatch, got {other:?}"),
    }
}

#[test]
fn activation_token_rejects_wrong_expected_scope_via_floating_entry_point() {
    let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
    let err = verify_floating_lease_token(ACTIVATION_TOKEN_JWT.trim(), &key, NOW_UNIX, None)
        .expect_err("scope must not match floating_offline");
    match err {
        authvon_core::error::AuthvonError::ScopeMismatch { expected, actual } => {
            assert_eq!(expected, "floating_offline");
            assert_eq!(actual, "activation_offline");
        }
        other => panic!("expected ScopeMismatch, got {other:?}"),
    }
}

#[test]
fn activation_token_rejects_a_tampered_signature() {
    let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
    let token = ACTIVATION_TOKEN_JWT.trim();
    let mut parts: Vec<String> = token.split('.').map(|s| s.to_string()).collect();
    assert_eq!(parts.len(), 3);

    // Flip one character of the base64url signature segment so it decodes
    // to different bytes but is still valid base64url (avoids masking a
    // signature failure behind a base64 decode failure). Deliberately NOT
    // the last character: unpadded base64's final symbol carries spare
    // zero-padding bits, so only a subset of characters are legal there
    // (e.g. flipping 'A' -> 'B' in that slot can decode as invalid base64
    // rather than a wrong-but-decodable signature — this fixture regenerates
    // a fresh keypair on every `generate.ts` run, so the signature's final
    // base64 symbol isn't pinned and this would be flaky ~1/16 of the time).
    // Index 0 has no such constraint.
    let sig = parts[2].clone();
    let mut sig_chars: Vec<char> = sig.chars().collect();
    let flip_at = 0;
    sig_chars[flip_at] = if sig_chars[flip_at] == 'A' { 'B' } else { 'A' };
    parts[2] = sig_chars.into_iter().collect();
    let tampered = parts.join(".");

    let err = verify_activation_token(&tampered, &key, NOW_UNIX, None)
        .expect_err("tampered signature must not verify");
    assert_eq!(err, authvon_core::error::AuthvonError::Signature);
}

#[test]
fn split_jws_rejects_a_wrong_part_count_before_touching_crypto() {
    let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
    let err = verify_activation_token("only.two", &key, NOW_UNIX, None)
        .expect_err("must reject malformed compact-JWS");
    match err {
        authvon_core::error::AuthvonError::Jws(_) => {}
        other => panic!("expected Jws error, got {other:?}"),
    }
}
