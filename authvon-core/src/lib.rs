//! # authvon-core
//!
//! Network-agnostic Ed25519 license-verification core for Authvon.
//!
//! This crate reproduces (byte- and crypto-compatible) all Authvon license
//! verification primitives — Ed25519 signature checks, compact-JWS parsing,
//! domain (Layer-5) token verification, host-matching, revocation-list verification, canonical
//! fingerprinting, and clock-skew drift comparison — plus the `/v1` wire
//! DTOs and pure request/response builders — without performing any I/O of
//! its own.
//!
//! **What this crate does:** verify signed activation/floating-lease/domain
//! tokens offline, verify a signed revocation
//! list, match a host against a license's `bind.hosts` allow-list, compute
//! the canonical license fingerprint, compare clock skew, and build/parse
//! the `/v1` wire shapes a transport layer sends and receives.
//!
//! **What this crate deliberately does NOT do:** no networking
//! (`reqwest`/`tokio`), no `std::time`, no `std::fs`, no `std::thread`, and
//! no caching or session state of any kind. Every entry point is
//! **stateless**: callers pass in the bytes they fetched (tokens, JWKS,
//! revocation lists) and the current time (`now_unix`, seconds since the
//! Unix epoch) rather than this crate reaching out to the network, the
//! filesystem, or the system clock. That makes it usable unmodified from
//! native Rust, from WebAssembly (browser/edge), and from any future
//! language wrapper (Java, Python, etc.) that embeds it via FFI — HTTP
//! transport, local storage, and scheduling are the job of a host SDK (the
//! `authvon` Rust crate wraps this one for exactly that purpose).
//!
//! ## Module map
//!
//! - [`attestation`] — response-attestation verification:
//!   signature + scope + time claims + echoed nonce + `rdg` (response
//!   digest) against the actual received `data`.
//! - [`canonical_json`] — deterministic, recursively key-sorted, compact
//!   JSON serialization (a byte-for-byte port of the shared TypeScript
//!   `canonicalStringify`) that [`attestation`]'s `rdg` check is built on.
//! - [`jwks`] — parse the Ed25519 public key (JWKS JSON, raw base64url, or
//!   PEM SPKI).
//! - [`tokens`] — compact-JWS (3-part) token payload DTOs and
//!   their scope-checked verifiers.
//! - [`domain`] — Layer-5 domain-binding verification (host-match +
//!   `degraded`/`hard_block` enforcement).
//! - [`host_match`] — host normalization/matching that [`domain`] is built
//!   on (exact, `*.`-wildcard, loopback).
//! - [`revocation`] — revocation-list parsing with byte-exact signature
//!   verification.
//! - [`fingerprint`] — canonical SHA-256 license fingerprinting.
//! - [`device`] — SDK-side device identity
//! - [`clock_skew`] — pure clock-skew drift comparison.
//! - [`wire`] — every `/v1` request/response DTO (serde).
//! - [`request`] — pure HTTP request builders over the [`wire`] DTOs (no
//!   networking — just method/path/body/query).
//! - [`response`] — `/v1` response-envelope parsing + error classification.
//! - [`nonce`] — anti-replay nonce generation + echo verification.
//!   Tolerant by default (a missing echo is `Ok`, matching an older
//!   server, which doesn't echo) with a strict counterpart
//!   for servers that do.
//! - [`error`] — the crate's single [`error::AuthvonError`] type.
//! - [`crypto`] / [`jwt`] — lower-level byte-level and compact-JWS
//!   primitives the modules above are built on. These stay `pub` for
//!   advanced or FFI callers assembling a custom verification flow, but are
//!   deliberately excluded from the curated surface below — reach for them
//!   via their owning module (`authvon_core::crypto::verify_ed25519`, not
//!   the crate root or [`prelude`]).
//!
//! ## Public surface — two tiers
//!
//! - **Crate root** (this page) — the primary verification facade, curated
//!   so the common cases don't require remembering which module owns them:
//!   parse a key ([`PublicKey`], [`from_jwks_json`], [`from_raw_b64url`],
//!   [`from_spki_pem`]); verify a token
//!   ([`verify_activation_token`], [`verify_floating_lease_token`],
//!   [`verify_offline_activation`]); apply the
//!   offline freshness rule ([`check_offline_freshness`]); verify a
//!   domain-bound token ([`verify_domain_token`], [`DomainVerifyOptions`],
//!   [`DomainVerifyResult`]); check revocation ([`RevocationList`],
//!   [`parse_and_verify`]); match hosts ([`host_matches`],
//!   [`validate_host_entry`], [`HostEntryValidation`]); fingerprint license
//!   content ([`compute_fingerprint`], [`FingerprintInput`]); compare clock
//!   skew ([`skew_ms`], [`is_significant`]); parse a `/v1` response envelope
//!   ([`parse_api_response`]); generate and check an anti-replay nonce
//!   ([`generate_nonce`], [`verify_echoed_nonce`], [`require_echoed_nonce`]);
//!   verify a response attestation ([`verify_attestation`],
//!   [`ResponseAttestationPayload`]) and canonicalize JSON
//!   ([`canonical_json`]); and the shared [`AuthvonError`] type.
//! - [`prelude`] — every item above, **plus** the lower-level building
//!   blocks a full HTTP client needs in one glob-importable place: every
//!   `/v1` wire DTO ([`wire`]), every pure request builder ([`request`]),
//!   and the token payload structs (e.g.
//!   [`tokens::ActivationTokenPayload`]). Meant for a transport layer built
//!   on top of this crate (like the `authvon` Rust SDK) that wants
//!   the whole surface in scope with one `use authvon_core::prelude::*;`.
//!
//! ## Example
//!
//! Parse a JWKS document into a [`PublicKey`], then verify a domain
//! (Layer-5) token against a given host with an injected "current time" —
//! this crate never reads the system clock, so the host application always
//! supplies `now_unix` itself:
//!
//! ```rust
//! use authvon_core::{
//!     from_jwks_json, verify_domain_token, DomainVerifyOptions, DomainVerifyResult,
//! };
//!
//! // The server's `/v1/.well-known/jwks.json` document (OKP/Ed25519/EdDSA) —
//! // fetched once by the host application and handed in; this crate never
//! // fetches it itself.
//! let jwks_json = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"authvon-license-signer-1","x":"sMTsw2xgCtIFXihkSVbaakj2t0oKpBtgQV2OQE0PHSE"}]}"#;
//! let public_key = from_jwks_json(jwks_json)?;
//!
//! // A real Ed25519-signed domain token whose `bind.hosts` allow-list is
//! // `["app.example.com", "*.example.org"]`, `allow_localhost: true`,
//! // `enforcement: "degraded"` (committed test fixture — see
//! // `fixtures/domain_token.jwt`).
//! let domain_token = "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwOi8vbG9jYWxob3N0OjEzNjAiLCJzdWIiOiJiMTExMTExMS0xMTExLTQxMTEtODExMS0xMTExMTExMTExMTEiLCJhdWQiOiJjdXN0X2RvbWFpbl8wMDAxIiwianRpIjoiYjQ0NDQ0NDQtNDQ0NC00NDQ0LTg0NDQtNDQ0NDQ0NDQ0NDQ0IiwiZXhwIjo0MTAyNDQ0Nzk5LCJpYXQiOjE3NjcyMjU2MDAsIm5iZiI6MTc2NzIyNTYwMCwicGlkIjoiYjIyMjIyMjItMjIyMi00MjIyLTgyMjItMjIyMjIyMjIyMjIyIiwiZnByIjoiOWE4YjdjNmQ1ZTRmMzAyMTFmMGUwZDBjMGIwYTA5MDgwNzA2MDUwNDAzMDIwMTAwYTFiMmMzZDRlNWY2YTdiOCIsImltbXV0Ijp7ImlkIjoiYjExMTExMTEtMTExMS00MTExLTgxMTEtMTExMTExMTExMTExIiwicHJvZHVjdF9pZCI6ImIyMjIyMjIyLTIyMjItNDIyMi04MjIyLTIyMjIyMjIyMjIyMiIsInBvbGljeV9pZF9hdF9jcmVhdGlvbiI6ImIzMzMzMzMzLTMzMzMtNDMzMy04MzMzLTMzMzMzMzMzMzMzMyIsImN1c3RvbWVyX2V4dGVybmFsX2lkIjoiY3VzdF9kb21haW5fMDAwMSIsImNyZWF0ZWRfYXQiOiIyMDI1LTAxLTAxVDAwOjAwOjAwLjAwMFoiLCJpbml0aWFsX2ZlYXR1cmVzIjpbImNvcmUiXSwiaW5pdGlhbF9leHBpcmVzX2F0IjoiMjA5OS0xMi0zMVQyMzo1OTo1OS4wMDBaIiwiaW5pdGlhbF9tYXhfYWN0aXZhdGlvbnMiOjF9LCJjdXIiOnsic3RhdHVzIjoiYWN0aXZlIiwiY3VycmVudF9leHBpcmVzX2F0IjoiMjA5OS0xMi0zMVQyMzo1OTo1OS4wMDBaIiwiY3VycmVudF9mZWF0dXJlcyI6WyJjb3JlIl19LCJwb2wiOnsidHlwZSI6InN1YnNjcmlwdGlvbiIsImV4cGlyZXNfYXQiOiIyMDk5LTEyLTMxVDIzOjU5OjU5LjAwMFoiLCJmZWF0dXJlcyI6WyJjb3JlIl19LCJiaW5kIjp7InR5cGUiOiJkb21haW4iLCJob3N0cyI6WyJhcHAuZXhhbXBsZS5jb20iLCIqLmV4YW1wbGUub3JnIl0sImFsbG93X2xvY2FsaG9zdCI6dHJ1ZSwiZW5mb3JjZW1lbnQiOiJkZWdyYWRlZCJ9LCJzY29wZSI6ImFjdGl2YXRpb25fZG9tYWluIn0.t2h5jVnG4fOve5j8FP379rh2roIlCc-5tOsRohrXZtnelXSb3wtzTUPBxk3nYWDiCDBpiAbHO07JggyRKAJtBQ";
//!
//! let result: DomainVerifyResult = verify_domain_token(
//!     domain_token,
//!     &DomainVerifyOptions {
//!         public_key,
//!         host: "app.example.com".to_string(),
//!         // `None` defers to the token's own `bind.enforcement`
//!         // ("degraded" here) — pass `Some("hard_block".to_string())` to
//!         // force hard-blocking regardless of what the token says.
//!         enforcement: None,
//!         // Injected "now" (seconds since the Unix epoch) — this crate
//!         // never reads the system clock itself.
//!         now_unix: 1_800_000_000,
//!         // Optional: refuse a token whose `iss` is not this deployment's
//!         // public origin (`ISSUER_MISMATCH`); `None` skips the check.
//!         expected_issuer: Some("http://localhost:1360".to_string()),
//!     },
//! )?;
//!
//! assert!(result.licensed);
//! assert_eq!(result.status.as_deref(), Some("active"));
//! assert_eq!(result.features, vec!["core".to_string()]);
//! # Ok::<(), authvon_core::AuthvonError>(())
//! ```
#![forbid(unsafe_code)]

pub mod attestation;
pub mod canonical_json;
pub mod clock_skew;
pub mod crypto;
pub mod device;
pub mod domain;
pub mod error;
pub mod fingerprint;
pub mod host_match;
pub mod jwks;
pub mod jwt;
pub mod nonce;
pub mod request;
pub mod response;
pub mod revocation;
pub mod tokens;
pub mod wire;

// ── Curated crate-root re-exports ───────────────────────────────────────────
// The primary verification facade — see the "Public surface" section of the
// crate-level docs above for the rationale. Each `pub use` inherits the
// doc comments already written on the original item, so nothing here needs
// its own duplicate `///` — this block exists purely to promote these names
// to `authvon_core::X` instead of requiring `authvon_core::<module>::X`.
pub use attestation::{verify_attestation, ResponseAttestationPayload};
pub use canonical_json::canonical_json;
pub use clock_skew::{is_significant, skew_ms};
pub use device::{
    build_device_metadata, device_fingerprint, hash_component, normalize_component, DeviceProbeResult,
    COMPONENT_KEYS,
};
pub use domain::{verify_domain_token, DomainVerifyOptions, DomainVerifyResult};
pub use error::AuthvonError;
pub use fingerprint::{compute_fingerprint, FingerprintInput};
pub use host_match::{host_matches, validate_host_entry, HostEntryValidation};
pub use jwks::{from_jwks_json, from_raw_b64url, from_spki_pem, PublicKey};
pub use jwt::check_issuer;
pub use nonce::{generate_nonce, require_echoed_nonce, verify_echoed_nonce};
pub use response::parse_api_response;
pub use revocation::{parse_and_verify, RevocationList};
pub use tokens::{verify_activation_token, verify_floating_lease_token};

/// Verifies an offline activation token (see [`verify_activation_token`])
/// and, if a [`RevocationList`] is supplied, additionally rejects it when
/// the license has been revoked.
///
/// This is the one convenience function this crate adds on top of a direct
/// port of the server's verification primitives: an offline activation
/// check almost always wants "is this token valid **and** is the license
/// still in good standing per the last revocation list I fetched" as a
/// single call, rather than every caller hand-rolling
/// `verify_activation_token(..)?` followed by a separate
/// `revocation_list.is_revoked(&payload.sub)` check.
///
/// `expected_issuer` is the optional issuer check:
/// `None`/empty skips it, otherwise a token whose `iss` differs is refused with
/// [`AuthvonError::IssuerMismatch`] before the revocation lookup — see
/// [`check_issuer`].
///
/// Pass `revocation: None` to skip the revocation check entirely (e.g. the
/// caller hasn't fetched a revocation list yet, or revocation is enforced
/// elsewhere) — this function never fetches, caches, or verifies a
/// revocation list on its own; the caller still owns that (via
/// [`parse_and_verify`]) and simply hands in the result.
///
/// On a revoked license, returns [`AuthvonError::License`] with
/// `code: "LICENSE_REVOKED"` — the same code [`parse_api_response`] would
/// classify from a live `/v1` error — so callers only need one match arm to
/// treat "revoked" consistently whether it came from the online API or an
/// offline revocation-list check.
pub fn verify_offline_activation(
    token: &str,
    key: &PublicKey,
    now_unix: i64,
    revocation: Option<&RevocationList>,
    expected_issuer: Option<&str>,
) -> Result<tokens::ActivationTokenPayload, AuthvonError> {
    let payload = verify_activation_token(token, key, now_unix, expected_issuer)?;
    if let Some(list) = revocation {
        if list.is_revoked(&payload.sub) {
            return Err(AuthvonError::License {
                code: "LICENSE_REVOKED".to_string(),
                message: format!("license {} is revoked", payload.sub),
                details: None,
            });
        }
    }
    Ok(payload)
}

/// How far behind its stored high-water mark the device clock may run before
/// [`check_clock_rollback`] refuses it, in seconds.
pub const CLOCK_ROLLBACK_TOLERANCE_SECS: i64 = 300;

/// Clock rollback rule. `high_water` is the newest
/// unix time the device has ever been seen at (`None` = no mark yet) and `now`
/// the current unix time. The clock counts as rolled back when it runs more
/// than [`CLOCK_ROLLBACK_TOLERANCE_SECS`] behind the mark; exactly the
/// tolerance passes. Errors are [`AuthvonError::License`] with code
/// `CLOCK_ROLLED_BACK`. The rule table lives in
/// `fixtures/clock_rollback_vectors.json`. Pure: never reads the clock.
pub fn check_clock_rollback(high_water: Option<i64>, now: i64) -> Result<(), AuthvonError> {
    match high_water {
        Some(mark) if mark.saturating_sub(now) > CLOCK_ROLLBACK_TOLERANCE_SECS => {
            Err(AuthvonError::License {
                code: "CLOCK_ROLLED_BACK".into(),
                message: "this device's clock is earlier than a time it already saw; set the clock correctly or go online once".into(),
                details: None,
            })
        }
        _ => Ok(()),
    }
}

/// Offline freshness rule. `first_conn_by` asks whether the device ever completed a
/// real revocation-list fetch; `rev_max_age` asks how old the newest fetched list is.
///
/// Inputs are the activation token's `rev_max_age` / `first_conn_by` claims
/// ([`tokens::ActivationTokenPayload`]), the unix-seconds time of the
/// device's newest successful revocation-list fetch (`None` = never
/// fetched), and the current unix time. An absent claim means no check.
/// Boundaries are inclusive (`now == first_conn_by` and an age of exactly
/// `rev_max_age` pass), and a `fetched_at` in the future (clock skew) is
/// never stale. Errors are [`AuthvonError::License`] with code
/// `FIRST_CONNECTION_REQUIRED` or `REVOCATION_LIST_STALE`. The shared rule
/// table lives in `fixtures/offline_freshness_vectors.json`.
pub fn check_offline_freshness(
    rev_max_age: Option<i64>,
    first_conn_by: Option<i64>,
    fetched_at: Option<i64>,
    now: i64,
) -> Result<(), AuthvonError> {
    match fetched_at {
        None => match first_conn_by {
            Some(deadline) if now > deadline => Err(AuthvonError::License {
                code: "FIRST_CONNECTION_REQUIRED".into(),
                message: "this device must complete a first online revocation check".into(),
                details: None,
            }),
            _ => Ok(()),
        },
        Some(fetched) => match rev_max_age {
            Some(max) if now.saturating_sub(fetched) > max => Err(AuthvonError::License {
                code: "REVOCATION_LIST_STALE".into(),
                message: "the cached revocation list is older than this license allows offline".into(),
                details: None,
            }),
            _ => Ok(()),
        },
    }
}

/// Glob-friendly re-export of the crate's full caller-facing surface.
///
/// Includes everything re-exported at the crate root (see the module-level
/// docs) plus the lower-level pieces a full transport layer needs: every
/// `/v1` wire DTO ([`crate::wire`]), every pure request builder
/// ([`crate::request`]), and the token payload structs
/// ([`crate::tokens`]). Intended for a host SDK (like the `authvon` Rust
/// crate) that wants the whole surface in scope with one import:
///
/// ```rust
/// use authvon_core::prelude::*;
///
/// // `ActivateRequest` (a wire DTO) and `request::activate` (a pure
/// // request builder) are both in scope via the one glob import above.
/// let req = ActivateRequest {
///     device_fingerprint: "abc123".to_string(),
///     device_name: None,
///     device_metadata: None,
///     user_ref: None,
///     nonce: None,
/// };
/// let spec = activate("license-id-123", &req);
/// assert_eq!(spec.method, HttpMethod::Post);
/// assert_eq!(spec.path, "/v1/licenses/license-id-123/activate");
/// ```
pub mod prelude {
    pub use crate::attestation::{verify_attestation, ResponseAttestationPayload};
    pub use crate::canonical_json::canonical_json;
    pub use crate::clock_skew::{is_significant, skew_ms};
    pub use crate::domain::{verify_domain_token, DomainVerifyOptions, DomainVerifyResult};
    pub use crate::error::AuthvonError;
    pub use crate::fingerprint::{compute_fingerprint, FingerprintInput};
    pub use crate::host_match::{host_matches, validate_host_entry, HostEntryValidation};
    pub use crate::jwks::{from_jwks_json, from_raw_b64url, from_spki_pem, PublicKey};
    pub use crate::jwt::check_issuer;
    pub use crate::nonce::{generate_nonce, require_echoed_nonce, verify_echoed_nonce};
    pub use crate::request::*;
    pub use crate::response::parse_api_response;
    pub use crate::revocation::{parse_and_verify, RevocationList};
    pub use crate::tokens::{
        verify_activation_token, verify_floating_lease_token,
        ActivationTokenPayload, Bind, Cur, DomainTokenPayload, FloatingLeaseTokenPayload, Immut,
        PolActivation, PolFloating,
    };
    pub use crate::verify_offline_activation;
    pub use crate::check_offline_freshness;
    pub use crate::{check_clock_rollback, CLOCK_ROLLBACK_TOLERANCE_SECS};
    pub use crate::wire::*;
}

/// Returns the `authvon-core` crate version (from `CARGO_PKG_VERSION`).
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::revocation::RevokedEntry;

    const JWKS_JSON: &str = include_str!("../../fixtures/jwks.json");
    const ACTIVATION_TOKEN_JWT: &str = include_str!("../../fixtures/activation_token.jwt");
    /// Matches the fixture's own pinned `iat`/`nbf`/`exp` window — see
    /// `fixtures/manifest.json`.
    const NOW_UNIX: i64 = 1_800_000_000;
    /// `activation_token.payload.json`'s `sub` / `immut.id` — the license id
    /// the fixture's activation token was issued for.
    const FIXTURE_LICENSE_ID: &str = "a1111111-1111-4111-8111-111111111111";

    #[test]
    fn version_returns_cargo_pkg_version() {
        assert_eq!(version(), env!("CARGO_PKG_VERSION"));
        assert!(!version().is_empty());
    }

    #[test]
    fn verify_offline_activation_accepts_a_valid_unrevoked_token_with_no_list() {
        let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
        let payload = verify_offline_activation(ACTIVATION_TOKEN_JWT.trim(), &key, NOW_UNIX, None, None)
            .expect("must verify with no revocation list supplied");
        assert_eq!(payload.sub, FIXTURE_LICENSE_ID);
    }

    #[test]
    fn verify_offline_activation_accepts_a_valid_token_absent_from_the_list() {
        let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
        let list = RevocationList {
            published_at: "2026-01-01T00:00:00.000Z".to_string(),
            revoked: vec![RevokedEntry {
                id: "some-other-license-id".to_string(),
                revoked_at: "2026-01-01T00:00:00.000Z".to_string(),
                reason: None,
            }],
            signature: String::new(),
        };
        let payload =
            verify_offline_activation(ACTIVATION_TOKEN_JWT.trim(), &key, NOW_UNIX, Some(&list), None)
                .expect("must verify: license id is not on the list");
        assert_eq!(payload.sub, FIXTURE_LICENSE_ID);
    }

    #[test]
    fn verify_offline_activation_rejects_a_revoked_license() {
        let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
        let list = RevocationList {
            published_at: "2026-01-01T00:00:00.000Z".to_string(),
            revoked: vec![RevokedEntry {
                id: FIXTURE_LICENSE_ID.to_string(),
                revoked_at: "2026-01-01T00:00:00.000Z".to_string(),
                reason: Some("chargeback".to_string()),
            }],
            signature: String::new(),
        };
        let err =
            verify_offline_activation(ACTIVATION_TOKEN_JWT.trim(), &key, NOW_UNIX, Some(&list), None)
                .expect_err("must reject a revoked license");
        match err {
            AuthvonError::License { code, .. } => assert_eq!(code, "LICENSE_REVOKED"),
            other => panic!("expected AuthvonError::License, got {other:?}"),
        }
    }

    #[test]
    fn verify_offline_activation_still_rejects_an_expired_token_even_with_no_list() {
        let key = jwks::from_jwks_json(JWKS_JSON).unwrap();
        let far_future_past_exp = 4_200_000_000_i64;
        let err =
            verify_offline_activation(ACTIVATION_TOKEN_JWT.trim(), &key, far_future_past_exp, None, None)
                .expect_err("must still enforce exp before any revocation check runs");
        assert_eq!(err, AuthvonError::Expired);
    }
}
