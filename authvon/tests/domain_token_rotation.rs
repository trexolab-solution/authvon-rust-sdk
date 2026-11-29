//! Rotation-survival tests for `authvon::verify_domain_token` with a JWKS
//! document as its key material.
//!
//! Mirrors the TypeScript SDK's 4 new
//! "rotation-survival" cases scenario-for-scenario: a domain token signed
//! under the SECOND-listed key of a multi-key JWKS document (the shape
//! `/v1/.well-known/jwks.json` serves mid-rotation: active key first, then
//! any key still in its retiring window) must still verify — the plain
//! re-exported `authvon_core::verify_domain_token` can't do this on its own
//! because `authvon_core::from_jwks_json` only ever resolves the FIRST
//! matching entry.
//!
//! Builds real Ed25519 keypairs with `ed25519-compact` (dev-only — the same
//! library `authvon-core` itself depends on for verification, already used
//! for signing in its own `crypto.rs` test module) and hand-signs a compact
//! JWS matching `DomainTokenPayload`'s exact field shape
//! (`authvon-core/src/tokens.rs`), rather than depending on the shared
//! TS-generated fixtures (`sdk-rust/fixtures/*`), which are all signed with
//! a single ephemeral keypair regenerated on every `fixtures/generate.ts`
//! run — no multi-key rotation scenario to draw on there.

use authvon_core::crypto::b64url_encode;
use authvon::{verify_domain_token, DomainVerifyOptions};
use ed25519_compact::{KeyPair, Seed};
use serde_json::{json, Value};

/// One JWKS entry as the same JSON object shape
/// `authvon/src/attest.rs::parse_jwks_keys` (and the server's real
/// `/v1/.well-known/jwks.json`) produce: `kty: "OKP"`, `crv: "Ed25519"`.
fn jwk_entry(kid: &str, raw_public_key: &[u8]) -> Value {
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "use": "sig",
        "kid": kid,
        "x": b64url_encode(raw_public_key),
    })
}

fn jwks_doc(entries: &[Value]) -> String {
    json!({ "keys": entries }).to_string()
}

/// Hand-builds and signs a compact-JWS domain token matching
/// `DomainTokenPayload` field-for-field (`authvon-core/src/tokens.rs`),
/// the same 3-part `b64url(header).b64url(payload).b64url(sig)` shape
/// `authvon-core/src/jwt.rs::verify_and_decode` expects, signed with
/// `signing_key` over the raw `header.payload` ASCII bytes.
#[allow(clippy::too_many_arguments)]
fn sign_domain_token(signing_key: &KeyPair, now: i64, hosts: &[&str], enforcement: &str) -> String {
    let header = json!({ "alg": "EdDSA", "typ": "JWT" });
    let payload = json!({
        "iss": "authvon-engine",
        "sub": "lic_test",
        "aud": "cust_test",
        "wmk": "cust_test",
        "jti": "jti_test",
        "exp": now + 3600,
        "iat": now,
        "nbf": now - 5,
        "pid": "prod_test",
        "fpr": "fingerprint_test",
        "immut": {
            "id": "lic_test",
            "product_id": "prod_test",
            "policy_id_at_creation": "pol_test",
            "customer_external_id": "cust_test",
            "created_at": "2026-01-01T00:00:00Z",
            "initial_features": ["pro"],
            "initial_expires_at": Value::Null,
            "initial_max_activations": 5,
        },
        "cur": {
            "status": "active",
            "current_expires_at": Value::Null,
            "current_features": ["pro"],
        },
        "pol": {
            "type": "activation",
            "expires_at": Value::Null,
            "features": ["pro"],
        },
        "bind": {
            "type": "domain",
            "hosts": hosts,
            "allow_localhost": false,
            "enforcement": enforcement,
        },
        "scope": "activation_domain",
    });

    let header_b64 = b64url_encode(header.to_string().as_bytes());
    let payload_b64 = b64url_encode(payload.to_string().as_bytes());
    let message = format!("{header_b64}.{payload_b64}");
    let signature = signing_key.sk.sign(message.as_bytes(), None);
    let sig_b64 = b64url_encode(signature.as_ref());
    format!("{message}.{sig_b64}")
}

fn options(key_material: &str, now: i64, host: &str, enforcement: Option<&str>) -> DomainVerifyOptions {
    DomainVerifyOptions {
        public_key: key_material.to_string(),
        host: host.to_string(),
        enforcement: enforcement.map(str::to_string),
        now_unix: Some(now),
        expected_issuer: None,
    }
}

#[test]
fn verifies_a_token_signed_by_the_second_listed_key_in_a_multi_key_jwks_document() {
    let active = KeyPair::from_seed(Seed::generate());
    let retiring = KeyPair::from_seed(Seed::generate());
    let now = 1_800_000_000;

    // JWKS ordering per `/v1/.well-known/jwks.json`'s doc comment: active
    // key first, retiring key second — but the token was minted BEFORE the
    // rotation, so it's signed with `retiring`, not `active`.
    let jwks = jwks_doc(&[
        jwk_entry("active-kid", active.pk.as_ref()),
        jwk_entry("retiring-kid", retiring.pk.as_ref()),
    ]);
    let token = sign_domain_token(&retiring, now, &["example.com"], "degraded");

    let result =
        verify_domain_token(&token, &options(&jwks, now, "example.com", None))
            .expect("a token signed by a key still present in the JWKS set must verify");

    assert!(result.licensed);
    assert_eq!(result.features, vec!["pro".to_string()]);
    assert_eq!(result.reason, None);
}

#[test]
fn a_genuine_failure_under_the_correct_non_first_key_is_reported_not_misread_as_a_signature_failure_degraded(
) {
    let active = KeyPair::from_seed(Seed::generate());
    let retiring = KeyPair::from_seed(Seed::generate());
    let now = 1_800_000_000;

    let jwks = jwks_doc(&[
        jwk_entry("active-kid", active.pk.as_ref()),
        jwk_entry("retiring-kid", retiring.pk.as_ref()),
    ]);
    // Signed correctly by `retiring`, but bound to a different host than
    // the one we check against — a genuine post-verification failure, not
    // a signature mismatch, and the retiring key isn't first in the set.
    let token = sign_domain_token(&retiring, now, &["example.com"], "degraded");

    let result = verify_domain_token(
        &token,
        &options(&jwks, now, "not-example.com", None),
    )
    .expect("degraded enforcement never throws");

    assert!(!result.licensed);
    assert_eq!(result.reason, Some("DOMAIN_NOT_ALLOWED".to_string()));
}

#[test]
fn a_genuine_failure_under_the_correct_non_first_key_still_throws_under_a_hard_block_override() {
    let active = KeyPair::from_seed(Seed::generate());
    let retiring = KeyPair::from_seed(Seed::generate());
    let now = 1_800_000_000;

    let jwks = jwks_doc(&[
        jwk_entry("active-kid", active.pk.as_ref()),
        jwk_entry("retiring-kid", retiring.pk.as_ref()),
    ]);
    // Token's own `bind.enforcement` says "degraded", but the caller
    // overrides to "hard_block" here.
    let token = sign_domain_token(&retiring, now, &["example.com"], "degraded");

    let err = verify_domain_token(
        &token,
        &options(&jwks, now, "not-example.com", Some("hard_block")),
    )
    .expect_err("a genuine DOMAIN_NOT_ALLOWED failure must still throw under hard_block");

    match err {
        authvon::AuthvonError::DomainBlocked(reason) => {
            assert_eq!(reason, "DOMAIN_NOT_ALLOWED");
        }
        other => panic!("expected DomainBlocked(\"DOMAIN_NOT_ALLOWED\"), got {other:?}"),
    }
}

#[test]
fn a_token_signed_under_neither_key_in_the_set_reports_or_throws_invalid_signature_matching_single_key_behavior(
) {
    let active = KeyPair::from_seed(Seed::generate());
    let retiring = KeyPair::from_seed(Seed::generate());
    let unrelated = KeyPair::from_seed(Seed::generate());
    let now = 1_800_000_000;

    let jwks = jwks_doc(&[
        jwk_entry("active-kid", active.pk.as_ref()),
        jwk_entry("retiring-kid", retiring.pk.as_ref()),
    ]);
    let token = sign_domain_token(&unrelated, now, &["example.com"], "degraded");

    let degraded =
        verify_domain_token(&token, &options(&jwks, now, "example.com", None))
            .expect("degraded enforcement never throws, even on a total key-set miss");
    assert!(!degraded.licensed);
    assert_eq!(degraded.reason, Some("INVALID_SIGNATURE".to_string()));

    let err = verify_domain_token(
        &token,
        &options(&jwks, now, "example.com", Some("hard_block")),
    )
    .expect_err("a total key-set miss under hard_block must throw");
    match err {
        authvon::AuthvonError::DomainBlocked(reason) => {
            assert_eq!(reason, "INVALID_SIGNATURE");
        }
        other => panic!("expected DomainBlocked(\"INVALID_SIGNATURE\"), got {other:?}"),
    }
}

#[test]
fn a_non_jwks_bare_key_still_verifies_directly_no_rotation_ambiguity_to_resolve() {
    let solo = KeyPair::from_seed(Seed::generate());
    let now = 1_800_000_000;
    let token = sign_domain_token(&solo, now, &["example.com"], "degraded");
    let raw_key = b64url_encode(solo.pk.as_ref());

    let result =
        verify_domain_token(&token, &options(&raw_key, now, "example.com", None))
            .expect("a bare base64url key (not a JWKS document) must still verify directly");

    assert!(result.licensed);
}

#[test]
fn now_unix_defaults_to_the_local_clock_like_the_typescript_sdk() {
    let key = KeyPair::from_seed(Seed::generate());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let token = sign_domain_token(&key, now, &["example.com"], "degraded");
    let raw_key = b64url_encode(key.pk.as_ref());
    let mut opts = options(&raw_key, now, "example.com", None);
    opts.now_unix = None;
    let result = verify_domain_token(&token, &opts).expect("verifies against the local clock");
    assert!(result.licensed);
    // The result echoes what was checked, as in the TypeScript SDK.
    assert_eq!(result.host, "example.com");
    assert_eq!(result.hosts, vec!["example.com".to_string()]);
    assert_eq!(result.enforcement, "degraded");
}

/// `expected_issuer` is checked under the multi-key loop too. The token
/// is signed by the second-listed key, so the forced-`hard_block` probe sees an
/// issuer mismatch (not a wrong key) and the caller's real enforcement decides.
#[test]
fn expected_issuer_is_checked_under_a_multi_key_jwks_document() {
    let active = KeyPair::from_seed(Seed::generate());
    let retiring = KeyPair::from_seed(Seed::generate());
    let now = 1_800_000_000;
    let jwks = jwks_doc(&[
        jwk_entry("active-kid", active.pk.as_ref()),
        jwk_entry("retiring-kid", retiring.pk.as_ref()),
    ]);
    let token = sign_domain_token(&retiring, now, &["example.com"], "degraded");

    let mut opts = options(&jwks, now, "example.com", None);
    opts.expected_issuer = Some("authvon-engine/".to_string());
    assert!(verify_domain_token(&token, &opts).unwrap().licensed, "trailing slash is ignored");

    opts.expected_issuer = Some("https://licenses.other.example".to_string());
    let degraded = verify_domain_token(&token, &opts).expect("degraded never errors");
    assert!(!degraded.licensed);
    assert_eq!(degraded.reason.as_deref(), Some("ISSUER_MISMATCH"));
    assert!(degraded.features.is_empty());
    assert_eq!(degraded.status, None);

    opts.enforcement = Some("hard_block".to_string());
    match verify_domain_token(&token, &opts).expect_err("hard_block errors") {
        authvon::AuthvonError::DomainBlocked(reason) => assert_eq!(reason, "ISSUER_MISMATCH"),
        other => panic!("expected DomainBlocked(\"ISSUER_MISMATCH\"), got {other:?}"),
    }

    // A bad signature is reported as such, never as an issuer mismatch.
    let unrelated = KeyPair::from_seed(Seed::generate());
    let forged = sign_domain_token(&unrelated, now, &["example.com"], "degraded");
    let mut opts = options(&jwks, now, "example.com", None);
    opts.expected_issuer = Some("https://licenses.other.example".to_string());
    assert_eq!(verify_domain_token(&forged, &opts).unwrap().reason.as_deref(), Some("INVALID_SIGNATURE"));
}
