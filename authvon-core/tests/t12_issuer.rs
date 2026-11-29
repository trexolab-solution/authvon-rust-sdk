//! Optional expected-issuer check.
//!
//! Every signed token carries the deployment's public origin as `iss`. When the
//! caller names the issuer it expects, a token whose `iss` differs is refused with
//! `AuthvonError::IssuerMismatch` (code `ISSUER_MISMATCH`). The compare ignores
//! ASCII case (scheme and host are case-insensitive) and one trailing slash on
//! either side; nothing else is normalised. An empty or whitespace-only expected
//! issuer means "not given", as does `None`. The issuer is checked only after the
//! signature, the time claims and the scope, so those failures are always reported
//! first. On a domain token a mismatch honours the token's own `bind.enforcement`,
//! because the signature has already verified by then.
//!
//! The fixtures (`fixtures/generate.ts`) are signed with
//! `iss = "http://localhost:1360"`.

mod common;

use authvon_core::domain::{verify_domain_token, DomainVerifyOptions};
use authvon_core::error::AuthvonError;
use authvon_core::tokens::{
    verify_activation_token, verify_domain_token_raw, verify_floating_lease_token,
};
use authvon_core::revocation::{RevocationList, RevokedEntry};
use authvon_core::{check_issuer, jwks, verify_attestation, verify_offline_activation, PublicKey};
use common::{mint_domain_token, mint_public_key, MINT_NOW};
use serde_json::Value;

const JWKS_JSON: &str = include_str!("../../fixtures/jwks.json");
const ACTIVATION_TOKEN_JWT: &str = include_str!("../../fixtures/activation_token.jwt");
const DOMAIN_TOKEN_JWT: &str = include_str!("../../fixtures/domain_token.jwt");
const FLOATING_LEASE_TOKEN_JWT: &str = include_str!("../../fixtures/floating_lease_token.jwt");
const ATTESTATION_JWT: &str = include_str!("../../fixtures/attestation.jwt");
const ATTESTATION_DATA_JSON: &str = include_str!("../../fixtures/attestation_data.json");

const NOW_UNIX: i64 = 1_800_000_000;
const PAST_EXP: i64 = 4_200_000_000;

const FIXTURE_ISS: &str = "http://localhost:1360";
const OTHER_ISS: &str = "https://licenses.trexolab.com";

fn key() -> PublicKey {
    jwks::from_jwks_json(JWKS_JSON).unwrap()
}

/// Flips the first character of the signature segment (see `t1_2_jwt_tokens.rs`
/// for why the first and not the last).
fn tamper_signature(token: &str) -> String {
    let mut parts: Vec<String> = token.trim().split('.').map(str::to_string).collect();
    let mut sig: Vec<char> = parts[2].chars().collect();
    sig[0] = if sig[0] == 'A' { 'B' } else { 'A' };
    parts[2] = sig.into_iter().collect();
    parts.join(".")
}

fn mismatch(expected: &str) -> AuthvonError {
    AuthvonError::IssuerMismatch {
        expected: expected.to_string(),
        found: FIXTURE_ISS.to_string(),
    }
}

/// The expected issuers that must be accepted for a token with `iss = FIXTURE_ISS`.
const ACCEPTED: [Option<&str>; 7] = [
    None,
    Some(FIXTURE_ISS),
    Some("http://localhost:1360/"),
    Some("http://LOCALHOST:1360"),
    Some("HTTP://LocalHost:1360/"),
    Some(""),
    Some("   "),
];

/// The expected issuers that must be refused, with the `expected` value reported.
const REFUSED: [&str; 3] = [OTHER_ISS, "http://localhost:1361", "http://localhost:1360//"];

// ── check_issuer itself ────────────────────────────────────────────────────

#[test]
fn check_issuer_ignores_one_trailing_slash_on_either_side() {
    assert_eq!(check_issuer("https://a.example", Some("https://a.example/")), Ok(()));
    assert_eq!(check_issuer("https://a.example/", Some("https://a.example")), Ok(()));
    assert_eq!(check_issuer("https://a.example/", Some("https://a.example/")), Ok(()));
}

#[test]
fn check_issuer_treats_none_empty_and_whitespace_as_not_given() {
    assert_eq!(check_issuer("anything", None), Ok(()));
    assert_eq!(check_issuer("anything", Some("")), Ok(()));
    assert_eq!(check_issuer("anything", Some(" \t\n")), Ok(()));
}

#[test]
fn check_issuer_ignores_case() {
    assert_eq!(check_issuer("https://licenses.x", Some("https://Licenses.X")), Ok(()));
    assert_eq!(check_issuer("HTTPS://LICENSES.X/", Some("https://licenses.x")), Ok(()));
}

#[test]
fn check_issuer_normalises_nothing_else() {
    let err = check_issuer("https://a.example", Some("https://b.example")).unwrap_err();
    assert_eq!(
        err,
        AuthvonError::IssuerMismatch {
            expected: "https://b.example".into(),
            found: "https://a.example".into(),
        }
    );
    assert!(check_issuer("https://a.example", Some("https://a.example//")).is_err());
    assert!(check_issuer("https://a.example", Some(" https://a.example")).is_err());
    assert!(check_issuer("https://a.example", Some("https://a.example:443")).is_err());
    assert!(check_issuer("", Some("https://a.example")).is_err());
}

// ── activation token ───────────────────────────────────────────────────────

#[test]
fn activation_token_issuer_cases() {
    let token = ACTIVATION_TOKEN_JWT.trim();
    for expected in ACCEPTED {
        verify_activation_token(token, &key(), NOW_UNIX, expected)
            .unwrap_or_else(|e| panic!("{expected:?} must be accepted, got {e:?}"));
    }
    for expected in REFUSED {
        let err = verify_activation_token(token, &key(), NOW_UNIX, Some(expected)).unwrap_err();
        assert_eq!(err, mismatch(expected));
    }
}

#[test]
fn activation_token_signature_and_expiry_win_over_issuer_mismatch() {
    let err = verify_activation_token(&tamper_signature(ACTIVATION_TOKEN_JWT), &key(), NOW_UNIX, Some(OTHER_ISS))
        .unwrap_err();
    assert_eq!(err, AuthvonError::Signature);
    let err = verify_activation_token(ACTIVATION_TOKEN_JWT.trim(), &key(), PAST_EXP, Some(OTHER_ISS)).unwrap_err();
    assert_eq!(err, AuthvonError::Expired);
}

#[test]
fn offline_activation_checks_the_issuer_before_revocation() {
    let token = ACTIVATION_TOKEN_JWT.trim();
    verify_offline_activation(token, &key(), NOW_UNIX, None, Some(FIXTURE_ISS)).expect("matching issuer");
    let err = verify_offline_activation(token, &key(), NOW_UNIX, None, Some(OTHER_ISS)).unwrap_err();
    assert_eq!(err, mismatch(OTHER_ISS));

    // The licence is on the revocation list: with the right issuer that is the
    // answer, with a wrong one the issuer mismatch is reported first.
    let sub = verify_activation_token(token, &key(), NOW_UNIX, None).unwrap().sub;
    let list = RevocationList {
        published_at: "2026-02-01T00:00:00.000Z".into(),
        revoked: vec![RevokedEntry {
            id: sub,
            revoked_at: "2026-01-15T00:00:00.000Z".into(),
            reason: Some("chargeback".into()),
        }],
        signature: String::new(),
    };
    match verify_offline_activation(token, &key(), NOW_UNIX, Some(&list), Some(FIXTURE_ISS)).unwrap_err() {
        AuthvonError::License { code, .. } => assert_eq!(code, "LICENSE_REVOKED"),
        other => panic!("expected LICENSE_REVOKED, got {other:?}"),
    }
    let err = verify_offline_activation(token, &key(), NOW_UNIX, Some(&list), Some(OTHER_ISS)).unwrap_err();
    assert_eq!(err, mismatch(OTHER_ISS));
}

// ── floating lease token ───────────────────────────────────────────────────

#[test]
fn floating_lease_token_issuer_cases() {
    let token = FLOATING_LEASE_TOKEN_JWT.trim();
    for expected in ACCEPTED {
        verify_floating_lease_token(token, &key(), NOW_UNIX, expected)
            .unwrap_or_else(|e| panic!("{expected:?} must be accepted, got {e:?}"));
    }
    for expected in REFUSED {
        let err = verify_floating_lease_token(token, &key(), NOW_UNIX, Some(expected)).unwrap_err();
        assert_eq!(err, mismatch(expected));
    }
}

#[test]
fn floating_lease_token_signature_and_expiry_win_over_issuer_mismatch() {
    let err = verify_floating_lease_token(&tamper_signature(FLOATING_LEASE_TOKEN_JWT), &key(), NOW_UNIX, Some(OTHER_ISS))
        .unwrap_err();
    assert_eq!(err, AuthvonError::Signature);
    let err = verify_floating_lease_token(FLOATING_LEASE_TOKEN_JWT.trim(), &key(), PAST_EXP, Some(OTHER_ISS))
        .unwrap_err();
    assert_eq!(err, AuthvonError::Expired);
}

// ── domain token ───────────────────────────────────────────────────────────

fn domain_opts(enforcement: Option<&str>, now_unix: i64, expected_issuer: Option<&str>) -> DomainVerifyOptions {
    DomainVerifyOptions {
        public_key: key(),
        host: "app.example.com".to_string(),
        enforcement: enforcement.map(str::to_string),
        now_unix,
        expected_issuer: expected_issuer.map(str::to_string),
    }
}

#[test]
fn raw_domain_token_issuer_cases() {
    let token = DOMAIN_TOKEN_JWT.trim();
    for expected in ACCEPTED {
        verify_domain_token_raw(token, &key(), NOW_UNIX, expected)
            .unwrap_or_else(|e| panic!("{expected:?} must be accepted, got {e:?}"));
    }
    for expected in REFUSED {
        let err = verify_domain_token_raw(token, &key(), NOW_UNIX, Some(expected)).unwrap_err();
        assert_eq!(err, mismatch(expected));
    }
}

#[test]
fn domain_token_with_a_matching_issuer_is_licensed() {
    let token = DOMAIN_TOKEN_JWT.trim();
    for expected in ACCEPTED {
        let result = verify_domain_token(token, &domain_opts(None, NOW_UNIX, expected)).unwrap();
        assert!(result.licensed, "{expected:?} must be licensed");
        assert_eq!(result.reason, None);
    }
}

#[test]
fn domain_token_issuer_mismatch_in_degraded_is_unlicensed_with_nothing_granted() {
    for expected in REFUSED {
        let result = verify_domain_token(DOMAIN_TOKEN_JWT.trim(), &domain_opts(None, NOW_UNIX, Some(expected)))
            .expect("degraded never errors");
        assert!(!result.licensed);
        assert_eq!(result.reason.as_deref(), Some("ISSUER_MISMATCH"));
        assert!(result.features.is_empty());
        assert_eq!(result.status, None);
        assert_eq!(result.expires_at, None);
        // The token verified, so its allow-list and its own enforcement are reported.
        assert_eq!(result.enforcement, "degraded");
        assert_eq!(
            result.hosts,
            vec!["app.example.com".to_string(), "*.example.org".to_string()]
        );
    }
}

/// The signature has verified by the time the issuer is compared, so the token's own
/// `bind.enforcement` is trustworthy and decides the outcome, as for a host mismatch.
#[test]
fn domain_token_issuer_mismatch_honours_the_tokens_hard_block() {
    let token = mint_domain_token("hard_block", "active");
    let opts = DomainVerifyOptions {
        public_key: mint_public_key(),
        host: "app.example.com".to_string(),
        enforcement: None,
        now_unix: MINT_NOW,
        expected_issuer: Some(OTHER_ISS.to_string()),
    };
    let err = verify_domain_token(&token, &opts).unwrap_err();
    assert_eq!(err, AuthvonError::DomainBlocked("ISSUER_MISMATCH".into()));

    // The same token with the right issuer is licensed.
    let ok = verify_domain_token(
        &token,
        &DomainVerifyOptions { expected_issuer: Some(FIXTURE_ISS.to_string()), ..opts.clone() },
    )
    .unwrap();
    assert!(ok.licensed);

    // A caller override still wins over the token's hard_block.
    let degraded = verify_domain_token(
        &token,
        &DomainVerifyOptions { enforcement: Some("degraded".into()), ..opts },
    )
    .unwrap();
    assert!(!degraded.licensed);
    assert_eq!(degraded.reason.as_deref(), Some("ISSUER_MISMATCH"));
}

#[test]
fn domain_token_issuer_mismatch_under_the_tokens_degraded_is_unlicensed_with_blank_fields() {
    let token = mint_domain_token("degraded", "active");
    let opts = DomainVerifyOptions {
        public_key: mint_public_key(),
        host: "app.example.com".to_string(),
        enforcement: None,
        now_unix: MINT_NOW,
        expected_issuer: Some(OTHER_ISS.to_string()),
    };
    let result = verify_domain_token(&token, &opts).expect("degraded never errors");
    assert!(!result.licensed);
    assert_eq!(result.reason.as_deref(), Some("ISSUER_MISMATCH"));
    assert!(result.features.is_empty());
    assert_eq!(result.status, None);
    assert_eq!(result.expires_at, None);
    assert_eq!(result.enforcement, "degraded");
}

/// A bad signature under a token-level hard_block is still a pre-verification
/// failure: the token cannot choose its enforcement, so it stays degraded.
#[test]
fn a_bad_signature_never_gets_the_tokens_hard_block() {
    let token = tamper_signature(&mint_domain_token("hard_block", "active"));
    let result = verify_domain_token(
        &token,
        &DomainVerifyOptions {
            public_key: mint_public_key(),
            host: "app.example.com".to_string(),
            enforcement: None,
            now_unix: MINT_NOW,
            expected_issuer: Some(OTHER_ISS.to_string()),
        },
    )
    .expect("degraded default");
    assert_eq!(result.reason.as_deref(), Some("INVALID_SIGNATURE"));
    assert_eq!(result.enforcement, "degraded");
}

#[test]
fn domain_token_issuer_mismatch_in_hard_block_errors() {
    let err = verify_domain_token(DOMAIN_TOKEN_JWT.trim(), &domain_opts(Some("hard_block"), NOW_UNIX, Some(OTHER_ISS)))
        .unwrap_err();
    assert_eq!(err, AuthvonError::DomainBlocked("ISSUER_MISMATCH".into()));
}

#[test]
fn domain_token_signature_and_expiry_win_over_issuer_mismatch() {
    let result = verify_domain_token(&tamper_signature(DOMAIN_TOKEN_JWT), &domain_opts(None, NOW_UNIX, Some(OTHER_ISS)))
        .unwrap();
    assert_eq!(result.reason.as_deref(), Some("INVALID_SIGNATURE"));
    let result = verify_domain_token(DOMAIN_TOKEN_JWT.trim(), &domain_opts(None, PAST_EXP, Some(OTHER_ISS))).unwrap();
    assert_eq!(result.reason.as_deref(), Some("TOKEN_EXPIRED"));
}

// ── response attestation ───────────────────────────────────────────────────

fn attestation_data() -> Value {
    serde_json::from_str(ATTESTATION_DATA_JSON).unwrap()
}

#[test]
fn attestation_issuer_cases() {
    let jws = ATTESTATION_JWT.trim();
    for expected in ACCEPTED {
        verify_attestation(jws, &key(), &attestation_data(), None, NOW_UNIX, expected)
            .unwrap_or_else(|e| panic!("{expected:?} must be accepted, got {e:?}"));
    }
    for expected in REFUSED {
        let err = verify_attestation(jws, &key(), &attestation_data(), None, NOW_UNIX, Some(expected)).unwrap_err();
        assert_eq!(err, mismatch(expected));
    }
}

#[test]
fn attestation_signature_and_expiry_win_over_issuer_mismatch() {
    let err = verify_attestation(&tamper_signature(ATTESTATION_JWT), &key(), &attestation_data(), None, NOW_UNIX, Some(OTHER_ISS))
        .unwrap_err();
    assert_eq!(err, AuthvonError::Signature);
    let err = verify_attestation(ATTESTATION_JWT.trim(), &key(), &attestation_data(), None, PAST_EXP, Some(OTHER_ISS))
        .unwrap_err();
    assert_eq!(err, AuthvonError::Expired);
}
