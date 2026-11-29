//! # Parity gate: golden-vector parity suite
//!
//! This is the **byte + crypto compatibility gate** between the server's
//! real signer (the Authvon server's license-signer module /
//! the Authvon server's revocation-list.service module / the Authvon server's jwks.route module) and `authvon-core`'s
//! verification code. It must be **100% green** before any transport
//! work builds on the core.
//!
//! Every case here is also covered, in more granular form, by the
//! module-scoped test files (`t1_1`..`t4_2`) and by the
//! `#[cfg(test)]` unit tests inside `src/*.rs`. This file is deliberately
//! redundant with those — it exists as ONE canonical, fully-enumerated
//! matrix a reviewer (or CI gate) can read top-to-bottom and know the whole
//! surface is covered, rather than having to reconstruct the matrix by
//! reading nine separate files.
//!
//! ## Coverage
//!
//! **Positive (every fixture verifies):**
//! - activation token (compact-JWS, scope `activation_offline`)
//! - floating-lease token (compact-JWS, scope `floating_offline`)
//! - domain token — exact host match (`app.example.com`)
//! - domain token — wildcard subdomain match (`*.example.org`)
//! - revocation-list signature (byte-exact `{published_at, revoked}` re-serialization)
//! - fingerprint golden vector (canonical SHA-256, cross-checked against the real TS `computeFingerprint`)
//! - JWKS parse (`kty=OKP, crv=Ed25519`, raw 32-byte `x`) + agreement with the standalone raw-key fixture
//!
//! **Negative matrix (one `#[test]` each, clearly labeled):**
//! - tampered signature (non-terminal byte flip — see "tamper-test hardening" below)
//! - expired (`now_unix` > `exp`)
//! - not-yet-valid (`now_unix` < `nbf`)
//! - wrong `expected_scope`
//! - revoked license id present in a fetched revocation list
//! - domain host not in `bind.hosts` — both `degraded` (→ `licensed: false`) and `hard_block` (→ `Err`)
//! - corrupted revocation-list signature
//! - malformed token (wrong part count) — both the 3-part and 2-part formats
//!
//! ## Tamper-test hardening note
//!
//! `fixtures/generate.ts` generates a **fresh Ed25519
//! keypair on every run** (only the payload timestamps/ids are pinned), so
//! every committed signature's bytes differ run-to-run. A tamper test that
//! flips the base64url-encoded signature's **last** character is
//! intermittently flaky: unpadded base64's final symbol only encodes a
//! restricted subset of bit patterns (the trailing padding bits must be
//! zero), so roughly 1-in-16 signatures (whenever the encoded length mod 4
//! is 2, leaving 4 spare/reserved bits in the last symbol) will have a last
//! character where *any* flip lands outside the legal alphabet subset for
//! that slot — turning the intended "signature verification fails" outcome
//! into a base64-decode failure instead. Every tamper test in this crate
//! (here and in `t1_2_jwt_tokens.rs` / `t2_2_domain.rs`, which were
//! hardened alongside this file) flips a **non-terminal** character (index
//! `0`, or an interior byte for raw-byte tampering) instead, which is always
//! legal in the base64url alphabet regardless of the random key, so the
//! result deterministically exercises signature verification rather than
//! base64 decoding.

use authvon_core::domain::DomainVerifyOptions;
use authvon_core::error::AuthvonError;
use authvon_core::revocation::RevokedEntry;
use authvon_core::{
    compute_fingerprint, from_jwks_json, from_raw_b64url, parse_and_verify,
    verify_activation_token, verify_domain_token, verify_floating_lease_token,
    verify_offline_activation, FingerprintInput, RevocationList,
};

const JWKS_JSON: &str = include_str!("../../fixtures/jwks.json");
const RAW_PUBLIC_KEY_B64URL: &str = include_str!("../../fixtures/public_key.b64url.txt");
const ACTIVATION_TOKEN_JWT: &str = include_str!("../../fixtures/activation_token.jwt");
const DOMAIN_TOKEN_JWT: &str = include_str!("../../fixtures/domain_token.jwt");
const FLOATING_LEASE_TOKEN_JWT: &str = include_str!("../../fixtures/floating_lease_token.jwt");
const REVOCATION_LIST_JSON: &str = include_str!("../../fixtures/revocation_list.json");
const FINGERPRINT_VECTOR_JSON: &str = include_str!("../../fixtures/fingerprint_vector.json");

/// Fixtures pin `iat`/`nbf` to 2026-01-01T00:00:00Z (1767225600) and `exp` to
/// 2099-12-31T23:59:59Z (4102444799). `NOW_UNIX` sits comfortably inside that
/// window — every positive-path test uses this.
const NOW_UNIX: i64 = 1_800_000_000;
/// Strictly after the fixtures' pinned `exp` (2099-12-31T23:59:59Z).
const PAST_EXP: i64 = 4_200_000_000;
/// Strictly before the fixtures' pinned `nbf`/`iat` (2026-01-01T00:00:00Z).
const BEFORE_NBF: i64 = 1_700_000_000;

const ACTIVATION_LICENSE_ID: &str = "a1111111-1111-4111-8111-111111111111";

fn public_key() -> authvon_core::PublicKey {
    from_jwks_json(JWKS_JSON).expect("fixture jwks.json must parse")
}

// ============================================================================
// POSITIVE MATRIX — every fixture must verify.
// ============================================================================

#[test]
fn positive_activation_token_verifies() {
    let key = public_key();
    let payload = verify_activation_token(ACTIVATION_TOKEN_JWT.trim(), &key, NOW_UNIX, None)
        .expect("real engine-signed activation token must verify");
    assert_eq!(payload.sub, ACTIVATION_LICENSE_ID);
    assert_eq!(payload.scope, "activation_offline");
    assert_eq!(payload.wmk.as_deref(), Some("cust_activation_0001"));
}

#[test]
fn positive_activation_token_carries_the_freshness_claims() {
    let key = public_key();
    let payload = verify_activation_token(ACTIVATION_TOKEN_JWT.trim(), &key, NOW_UNIX, None)
        .expect("activation token must verify");
    assert_eq!(payload.rev_max_age, Some(604_800));
    assert_eq!(payload.first_conn_by, Some(1_767_225_600 + 86_400));
}

#[test]
fn positive_freshness_check_behaves_for_the_fixture_token_at_fixture_time() {
    let key = public_key();
    let p = verify_activation_token(ACTIVATION_TOKEN_JWT.trim(), &key, NOW_UNIX, None)
        .expect("activation token must verify");
    // fetched one hour before NOW_UNIX, well inside rev_max_age (7 days)
    authvon_core::check_offline_freshness(
        p.rev_max_age,
        p.first_conn_by,
        Some(NOW_UNIX - 3_600),
        NOW_UNIX,
    )
    .expect("fresh revocation list passes");
    // never fetched and first_conn_by long past
    match authvon_core::check_offline_freshness(p.rev_max_age, p.first_conn_by, None, NOW_UNIX) {
        Err(AuthvonError::License { code, .. }) => assert_eq!(code, "FIRST_CONNECTION_REQUIRED"),
        other => panic!("expected FIRST_CONNECTION_REQUIRED, got {other:?}"),
    }
}

#[test]
fn positive_floating_lease_token_verifies() {
    let key = public_key();
    let payload = verify_floating_lease_token(FLOATING_LEASE_TOKEN_JWT.trim(), &key, NOW_UNIX, None)
        .expect("real engine-signed floating-lease token must verify");
    assert_eq!(payload.sub, "c1111111-1111-4111-8111-111111111111");
    assert_eq!(payload.scope, "floating_offline");
    assert_eq!(payload.wmk.as_deref(), Some("cust_floating_0001"));
}

#[test]
fn positive_domain_token_exact_host_verifies() {
    let opts = DomainVerifyOptions {
        public_key: public_key(),
        host: "app.example.com".to_string(),
        enforcement: None,
        now_unix: NOW_UNIX,
        expected_issuer: None,
    };
    let result = verify_domain_token(DOMAIN_TOKEN_JWT.trim(), &opts)
        .expect("domain token verification itself must not error");
    assert!(
        result.licensed,
        "exact host app.example.com must be licensed"
    );
    assert_eq!(result.reason, None);
}

#[test]
fn positive_domain_token_wildcard_subdomain_verifies() {
    // bind.hosts includes "*.example.org" — a subdomain (at any depth) and
    // the bare root must all match.
    for host in ["example.org", "foo.example.org", "a.b.example.org"] {
        let opts = DomainVerifyOptions {
            public_key: public_key(),
            host: host.to_string(),
            enforcement: None,
            now_unix: NOW_UNIX,
            expected_issuer: None,
        };
        let result = verify_domain_token(DOMAIN_TOKEN_JWT.trim(), &opts)
            .unwrap_or_else(|_| panic!("domain token verification must not error for {host}"));
        assert!(
            result.licensed,
            "{host} must match the *.example.org wildcard"
        );
    }
}

#[test]
fn positive_revocation_list_signature_verifies() {
    let key = public_key();
    let list = parse_and_verify(REVOCATION_LIST_JSON, &key)
        .expect("real engine-signed revocation list must verify");
    assert_eq!(list.revoked.len(), 3);
    // And the lookup this list exists for actually works.
    assert!(list.is_revoked("e1111111-1111-4111-8111-111111111111"));
    assert!(!list.is_revoked(ACTIVATION_LICENSE_ID));
}

#[test]
fn positive_fingerprint_vector_matches_the_real_ts_computefingerprint() {
    #[derive(serde::Deserialize)]
    struct FingerprintVectorFixture {
        input: FingerprintInput,
        expected_sha256: String,
    }
    let fx: FingerprintVectorFixture =
        serde_json::from_str(FINGERPRINT_VECTOR_JSON).expect("fingerprint vector must parse");
    assert_eq!(
        compute_fingerprint(&fx.input),
        fx.expected_sha256,
        "authvon-core's compute_fingerprint must byte-match the real TS computeFingerprint()"
    );
}

#[test]
fn positive_jwks_parses_to_a_32_byte_key_matching_the_raw_fixture() {
    let from_jwks = from_jwks_json(JWKS_JSON).expect("fixture jwks.json must parse");
    assert_eq!(from_jwks.as_bytes().len(), 32);

    let from_raw = from_raw_b64url(RAW_PUBLIC_KEY_B64URL).expect("fixture raw key must parse");
    assert_eq!(
        from_jwks, from_raw,
        "jwks.json and public_key.b64url.txt must describe the exact same key"
    );
}

// ============================================================================
// NEGATIVE MATRIX — one #[test] per failure mode, clearly labeled.
// ============================================================================

/// Negative: tampered signature (non-terminal byte flip — see the module
/// doc's "tamper-test hardening" note for why index 0, not the last index).
#[test]
fn negative_tampered_signature_is_rejected() {
    let key = public_key();
    let token = ACTIVATION_TOKEN_JWT.trim();
    let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
    assert_eq!(parts.len(), 3, "sanity: compact-JWS has 3 parts");

    let sig = &mut parts[2];
    let mut chars: Vec<char> = sig.chars().collect();
    let flip_at = 0; // non-terminal: safe against the unpadded-base64 last-symbol constraint
    chars[flip_at] = if chars[flip_at] == 'A' { 'B' } else { 'A' };
    *sig = chars.into_iter().collect();
    let tampered = parts.join(".");

    let err = verify_activation_token(&tampered, &key, NOW_UNIX, None)
        .expect_err("a tampered signature must never verify");
    assert_eq!(err, AuthvonError::Signature);
}

/// Negative: expired (`now_unix` > `exp`).
#[test]
fn negative_expired_token_is_rejected() {
    let key = public_key();
    let err = verify_activation_token(ACTIVATION_TOKEN_JWT.trim(), &key, PAST_EXP, None)
        .expect_err("a token evaluated after its exp must be rejected");
    assert_eq!(err, AuthvonError::Expired);
}

/// Negative: not-yet-valid (`now_unix` < `nbf`). Uses the activation token,
/// which (unlike the floating-lease token) carries an `nbf` claim.
#[test]
fn negative_not_yet_valid_token_is_rejected() {
    let key = public_key();
    let err = verify_activation_token(ACTIVATION_TOKEN_JWT.trim(), &key, BEFORE_NBF, None)
        .expect_err("a token evaluated before its nbf must be rejected");
    assert_eq!(err, AuthvonError::NotYetValid);
}

/// Negative: wrong `expected_scope` (feed a `activation_domain`-scoped token
/// through the `activation_offline` entry point).
#[test]
fn negative_wrong_expected_scope_is_rejected() {
    let key = public_key();
    let err = verify_activation_token(DOMAIN_TOKEN_JWT.trim(), &key, NOW_UNIX, None)
        .expect_err("a domain token must not satisfy the activation_offline scope");
    match err {
        AuthvonError::ScopeMismatch { expected, actual } => {
            assert_eq!(expected, "activation_offline");
            assert_eq!(actual, "activation_domain");
        }
        other => panic!("expected ScopeMismatch, got {other:?}"),
    }
}

/// Negative: revoked id present in a fetched revocation list — the license
/// verifies cryptographically but is rejected as revoked.
#[test]
fn negative_revoked_license_id_is_rejected() {
    let key = public_key();
    let list = RevocationList {
        published_at: "2026-01-01T00:00:00.000Z".to_string(),
        revoked: vec![RevokedEntry {
            id: ACTIVATION_LICENSE_ID.to_string(),
            revoked_at: "2026-01-01T00:00:00.000Z".to_string(),
            reason: Some("chargeback".to_string()),
        }],
        signature: String::new(), // not re-verified here; already-parsed list is handed in directly
    };
    let err = verify_offline_activation(ACTIVATION_TOKEN_JWT.trim(), &key, NOW_UNIX, Some(&list), None)
        .expect_err("a license id present in the revocation list must be rejected");
    match err {
        AuthvonError::License { code, .. } => assert_eq!(code, "LICENSE_REVOKED"),
        other => panic!("expected AuthvonError::License(LICENSE_REVOKED), got {other:?}"),
    }
}

/// Negative: domain host not in `bind.hosts` — `degraded` enforcement
/// degrades to `licensed: false` (never errors).
#[test]
fn negative_domain_host_not_allowed_degraded_is_licensed_false() {
    let opts = DomainVerifyOptions {
        public_key: public_key(),
        host: "evil.com".to_string(),
        enforcement: None, // defers to the fixture token's own bind.enforcement: "degraded"
        now_unix: NOW_UNIX,
        expected_issuer: None,
    };
    let result = verify_domain_token(DOMAIN_TOKEN_JWT.trim(), &opts)
        .expect("degraded enforcement must never surface an Err for an unmatched host");
    assert!(!result.licensed);
    assert_eq!(result.reason.as_deref(), Some("DOMAIN_NOT_ALLOWED"));
}

/// Negative: domain host not in `bind.hosts` — `hard_block` enforcement
/// turns the same failure into an `Err`.
#[test]
fn negative_domain_host_not_allowed_hard_block_errors() {
    let opts = DomainVerifyOptions {
        public_key: public_key(),
        host: "evil.com".to_string(),
        enforcement: Some("hard_block".to_string()),
        now_unix: NOW_UNIX,
        expected_issuer: None,
    };
    let err = verify_domain_token(DOMAIN_TOKEN_JWT.trim(), &opts)
        .expect_err("hard_block enforcement must error on an unmatched host");
    match err {
        AuthvonError::DomainBlocked(reason) => assert_eq!(reason, "DOMAIN_NOT_ALLOWED"),
        other => panic!("expected DomainBlocked, got {other:?}"),
    }
}

/// Negative: corrupted revocation-list signature (non-terminal byte flip —
/// same hardening rationale as `negative_tampered_signature_is_rejected`).
#[test]
fn negative_corrupted_revocation_list_signature_is_rejected() {
    let key = public_key();
    let doc: serde_json::Value =
        serde_json::from_str(REVOCATION_LIST_JSON).expect("fixture revocation list must parse");
    let sig = doc["signature"]
        .as_str()
        .expect("fixture must have a signature field")
        .to_string();

    let mut chars: Vec<char> = sig.chars().collect();
    let flip_at = 0; // non-terminal — see module doc's hardening note
    chars[flip_at] = if chars[flip_at] == 'A' { 'B' } else { 'A' };
    let corrupted_sig: String = chars.into_iter().collect();

    let tampered = REVOCATION_LIST_JSON.replacen(&sig, &corrupted_sig, 1);
    assert_ne!(
        tampered, REVOCATION_LIST_JSON,
        "sanity: replacement matched"
    );

    let err = parse_and_verify(&tampered, &key)
        .expect_err("a corrupted revocation-list signature must never verify");
    assert_eq!(err, AuthvonError::RevocationSignature);
}

/// Negative: malformed token — wrong part count on the 3-part compact-JWS
/// format (too few parts).
#[test]
fn negative_malformed_token_wrong_part_count_compact_jws_is_rejected() {
    let key = public_key();
    let err = verify_activation_token("only.two", &key, NOW_UNIX, None)
        .expect_err("a 2-part string must not be accepted as a 3-part compact-JWS");
    match err {
        AuthvonError::Jws(_) => {}
        other => panic!("expected Jws error, got {other:?}"),
    }
}
