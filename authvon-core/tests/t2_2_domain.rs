//! Golden-vector tests for domain Layer-5 verification +
//! enforcement modes.
//!
//! Loads the real server-signed `domain_token.jwt` fixture. Its
//! `bind.hosts` is `["app.example.com", "*.example.org"]`, `allow_localhost`
//! is `true`, and the token's own `bind.enforcement` is `"degraded"`.
//! Mirrors the TypeScript SDK's outcome table case-for-case: degraded
//! never errors, hard_block always errors on the same failures.

mod common;

use authvon_core::domain::{verify_domain_token, DomainVerifyOptions};
use authvon_core::error::AuthvonError;
use authvon_core::jwks;

const JWKS_JSON: &str = include_str!("../../fixtures/jwks.json");
const DOMAIN_TOKEN_JWT: &str = include_str!("../../fixtures/domain_token.jwt");
const ACTIVATION_TOKEN_JWT: &str = include_str!("../../fixtures/activation_token.jwt");

/// Fixture pins `iat`/`nbf` to 2026-01-01T00:00:00Z (1767225600) and `exp` to
/// 2099-12-31T23:59:59Z (4102444799) — this sits comfortably between the two.
const NOW_UNIX: i64 = 1_800_000_000;
/// Well past the fixture's 2099-12-31 `exp`.
const PAST_EXP: i64 = 4_200_000_000;
/// The domain token fixture's own pinned `exp` claim (`manifest.json`:
/// `2099-12-31T23:59:59.000Z`), reformatted as [`DomainVerifyResult::expires_at`]
/// renders it (no milliseconds). Every test below that reaches `outcome()`
/// (i.e. the token verified, even if `licensed` ends up `false` on a
/// post-verification check like a host mismatch) must report exactly this —
/// `expires_at` derives from the token's own `exp`, never from
/// `payload.cur.current_expires_at` (the license's expiry).
const EXPECTED_EXPIRES_AT: &str = "2099-12-31T23:59:59Z";

fn opts(host: &str, enforcement: Option<&str>, now_unix: i64) -> DomainVerifyOptions {
    DomainVerifyOptions {
        public_key: jwks::from_jwks_json(JWKS_JSON).unwrap(),
        host: host.to_string(),
        enforcement: enforcement.map(str::to_string),
        now_unix,
        expected_issuer: None,
    }
}

#[test]
fn exact_host_in_bind_hosts_is_licensed() {
    let o = opts("app.example.com", None, NOW_UNIX);
    let result = verify_domain_token(DOMAIN_TOKEN_JWT.trim(), &o).expect("must verify");
    assert!(result.licensed);
    assert_eq!(result.reason, None);
    assert_eq!(result.status.as_deref(), Some("active"));
    assert!(!result.features.is_empty(), "a licensed result keeps its features");
    assert_eq!(result.enforcement, "degraded");
    assert_eq!(result.host, "app.example.com");
    assert_eq!(
        result.hosts,
        vec!["app.example.com".to_string(), "*.example.org".to_string()]
    );
    // Sourced from the domain token's own `exp` claim, not the
    // license's `cur.current_expires_at`.
    assert_eq!(result.expires_at.as_deref(), Some(EXPECTED_EXPIRES_AT));
}

#[test]
fn subdomain_matching_the_wildcard_entry_is_licensed() {
    // bind.hosts includes "*.example.org" — a subdomain (and the root
    // itself) must match, at any depth.
    for host in ["example.org", "foo.example.org", "a.b.example.org"] {
        let o = opts(host, None, NOW_UNIX);
        let result = verify_domain_token(DOMAIN_TOKEN_JWT.trim(), &o)
            .unwrap_or_else(|_| panic!("must verify for host {host}"));
        assert!(
            result.licensed,
            "{host} should match the *.example.org wildcard"
        );
    }
}

#[test]
fn unrelated_host_in_degraded_mode_is_licensed_false_and_never_errors() {
    let o = opts("evil.com", None, NOW_UNIX);
    let result =
        verify_domain_token(DOMAIN_TOKEN_JWT.trim(), &o).expect("degraded must never error");
    assert!(!result.licensed);
    assert_eq!(result.reason.as_deref(), Some("DOMAIN_NOT_ALLOWED"));
    assert_eq!(result.enforcement, "degraded");
    // nothing is licensed when `licensed` is false. The token
    // verified, but a mismatched host gets no features, status or expiry;
    // only `host`/`hosts`/`reason`/`enforcement` describe the outcome.
    assert!(result.features.is_empty());
    assert_eq!(result.status, None);
    assert_eq!(result.expires_at, None);
    assert_eq!(result.host, "evil.com");
    assert!(!result.hosts.is_empty());
}

#[test]
fn unrelated_host_with_caller_hard_block_override_errors() {
    let o = opts("evil.com", Some("hard_block"), NOW_UNIX);
    let err = verify_domain_token(DOMAIN_TOKEN_JWT.trim(), &o).expect_err("hard_block must error");
    match err {
        AuthvonError::DomainBlocked(reason) => assert_eq!(reason, "DOMAIN_NOT_ALLOWED"),
        other => panic!("expected DomainBlocked, got {other:?}"),
    }
}

#[test]
fn expired_token_in_degraded_mode_is_licensed_false_and_never_errors() {
    let o = opts("app.example.com", None, PAST_EXP);
    let result =
        verify_domain_token(DOMAIN_TOKEN_JWT.trim(), &o).expect("degraded must never error");
    assert!(!result.licensed);
    assert_eq!(result.reason.as_deref(), Some("TOKEN_EXPIRED"));
    // The token never got far enough to be trusted, so status/hosts/features
    // are the pre-verification-failure defaults.
    assert_eq!(result.status, None);
    assert!(result.hosts.is_empty());
    // A pre-verification failure never exposes `expires_at`
    // either (there's no trusted `exp` to report) — must stay `None`, not
    // fall back to some other timestamp.
    assert_eq!(result.expires_at, None);
}

#[test]
fn expired_token_with_hard_block_errors() {
    let o = opts("app.example.com", Some("hard_block"), PAST_EXP);
    let err = verify_domain_token(DOMAIN_TOKEN_JWT.trim(), &o)
        .expect_err("hard_block must error on an expired token");
    match err {
        AuthvonError::DomainBlocked(reason) => assert_eq!(reason, "TOKEN_EXPIRED"),
        other => panic!("expected DomainBlocked, got {other:?}"),
    }
}

#[test]
fn caller_enforcement_override_beats_the_tokens_own_bind_enforcement() {
    // The fixture token's own `bind.enforcement` is "degraded". Force
    // "hard_block" via the caller override with a *matching* host (so the
    // call still succeeds) and confirm the *effective* enforcement reported
    // back is the caller's override, not the token's embedded value —
    // proving the precedence (caller > bind.enforcement > "degraded")
    // independent of whether the outcome errors.
    let o = opts("app.example.com", Some("hard_block"), NOW_UNIX);
    let result = verify_domain_token(DOMAIN_TOKEN_JWT.trim(), &o)
        .expect("a matching host must still verify even under hard_block");
    assert!(result.licensed);
    assert_eq!(result.enforcement, "hard_block");
    assert_eq!(result.expires_at.as_deref(), Some(EXPECTED_EXPIRES_AT));

    // And with a non-matching host, the override (not the token's
    // "degraded") is what turns the outcome into an error.
    let o2 = opts("evil.com", Some("hard_block"), NOW_UNIX);
    assert!(verify_domain_token(DOMAIN_TOKEN_JWT.trim(), &o2).is_err());
}

#[test]
fn allow_localhost_true_matches_localhost_even_though_unlisted() {
    // bind.allow_localhost is true in the fixture; "localhost" itself is
    // not in bind.hosts, so this only passes via the loopback bypass.
    let o = opts("localhost", None, NOW_UNIX);
    let result = verify_domain_token(DOMAIN_TOKEN_JWT.trim(), &o).expect("must verify");
    assert!(result.licensed);
}

#[test]
fn wrong_scope_token_in_degraded_mode_is_licensed_false_and_never_errors() {
    // An activation (activation_offline) token fed through domain
    // verification (which requires activation_domain) is a
    // pre-verification failure, same bucket as a bad signature.
    let o = opts("app.example.com", None, NOW_UNIX);
    let result = verify_domain_token(ACTIVATION_TOKEN_JWT.trim(), &o)
        .expect("degraded must never error, even on wrong scope");
    assert!(!result.licensed);
    assert_eq!(result.reason.as_deref(), Some("WRONG_TOKEN_SCOPE"));
    // Pre-verification failure — no trusted `exp` to report.
    assert_eq!(result.expires_at, None);
}

#[test]
fn wrong_scope_token_with_hard_block_errors() {
    let o = opts("app.example.com", Some("hard_block"), NOW_UNIX);
    let err = verify_domain_token(ACTIVATION_TOKEN_JWT.trim(), &o)
        .expect_err("hard_block must error on wrong scope");
    match err {
        AuthvonError::DomainBlocked(reason) => assert_eq!(reason, "WRONG_TOKEN_SCOPE"),
        other => panic!("expected DomainBlocked, got {other:?}"),
    }
}

#[test]
fn tampered_signature_in_degraded_mode_is_licensed_false_and_never_errors() {
    let token = DOMAIN_TOKEN_JWT.trim();
    let mut parts: Vec<String> = token.split('.').map(|s| s.to_string()).collect();
    assert_eq!(parts.len(), 3);
    // Flip an early (non-terminal) character of the base64url signature
    // segment, not the last one: unpadded base64's final symbol carries
    // spare zero-padding bits, so only a subset of characters are legal
    // there — flipping the last char can decode as invalid base64 rather
    // than a wrong-but-decodable signature. Since this fixture regenerates a
    // fresh keypair on every `generate.ts` run, the signature's final
    // base64 symbol isn't pinned, so a last-char flip would be flaky
    // (~1/16 of runs, whenever the encoded length mod 4 == 2) instead of
    // deterministically exercising `INVALID_SIGNATURE`.
    let sig = &mut parts[2];
    let flip_at = 0;
    let mut chars: Vec<char> = sig.chars().collect();
    chars[flip_at] = if chars[flip_at] == 'A' { 'B' } else { 'A' };
    *sig = chars.into_iter().collect();
    let tampered = parts.join(".");

    let o = opts("app.example.com", None, NOW_UNIX);
    let result = verify_domain_token(&tampered, &o).expect("degraded must never error");
    assert!(!result.licensed);
    assert_eq!(result.reason.as_deref(), Some("INVALID_SIGNATURE"));
    // Pre-verification failure — no trusted `exp` to report.
    assert_eq!(result.expires_at, None);
}

/// a suspended licence on the correct host is not licensed, so it
/// carries no features, status or expiry, whatever the host says.
#[test]
fn suspended_license_on_the_correct_host_is_unlicensed_with_blank_fields() {
    let token = common::mint_domain_token("degraded", "suspended");
    let o = DomainVerifyOptions {
        public_key: common::mint_public_key(),
        host: "app.example.com".to_string(),
        enforcement: None,
        now_unix: common::MINT_NOW,
        expected_issuer: None,
    };
    let result = verify_domain_token(&token, &o).expect("degraded never errors");
    assert!(!result.licensed);
    assert_eq!(result.reason.as_deref(), Some("LICENSE_SUSPENDED"));
    assert!(result.features.is_empty());
    assert_eq!(result.status, None);
    assert_eq!(result.expires_at, None);
    assert_eq!(result.hosts, vec!["app.example.com".to_string()]);

    // The same token under hard_block is refused with the status reason.
    let err = verify_domain_token(
        &token,
        &DomainVerifyOptions { enforcement: Some("hard_block".into()), ..o },
    )
    .unwrap_err();
    assert_eq!(err, AuthvonError::DomainBlocked("LICENSE_SUSPENDED".into()));
}
