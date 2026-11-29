//! Response-attestation verification.
//!
//! For anti-replay + response integrity on the (otherwise unsigned) online
//! exchanges (`activate`/`validate`/`acquire-seat`/`usage`), the server
//! returns a signed **response attestation** as a top-level sibling of
//! `data` in the API envelope: `{ "success": true, "data": {…},
//! "attestation": "<JWS>" }`. This module verifies that attestation:
//! signature + scope + time claims (via [`crate::jwt::verify_and_decode`]),
//! the echoed `nonce` (when the caller sent one), and the `rdg` (response
//! digest) against the actual `data` the caller received.
//!
//! This crate never fetches or attaches the attestation itself — a
//! transport layer (the `authvon` Rust SDK, or a future FFI/WASM host) is
//! responsible for pulling `attestation`/`data`/the-nonce-it-sent out of the
//! parsed envelope and calling [`verify_attestation`] with them, plus an
//! injected `now_unix` (this crate never reads the system clock).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::canonical_json::canonical_json;
use crate::crypto::b64url_encode;
use crate::error::AuthvonError;
use crate::jwks::PublicKey;
use crate::jwt::{check_issuer, verify_and_decode};

/// The scope every response-attestation JWS carries — checked by
/// [`verify_attestation`] via [`verify_and_decode`]'s `expected_scope`.
pub const RESPONSE_ATTESTATION_SCOPE: &str = "response_attestation";

/// Symmetric `exp` clock-skew leeway (seconds) applied only to
/// response-attestation verification.
///
/// The server mints a response attestation with a deliberately short
/// validity window — `exp = iat + 120` seconds — since it's
/// meant to bind one specific response, not to be a long-lived credential.
/// [`crate::jwt::validate_time_claims`] (via [`verify_and_decode`]) checks
/// `exp` against the caller-injected `now_unix` with **zero** tolerance by
/// default (unlike `iat`/`nbf`, which already get
/// [`crate::jwt::IAT_SKEW_TOLERANCE_SECS`] = 300s) — so a client whose clock
/// runs just barely fast (ahead of the server's clock by more than 120s)
/// would see every attested online exchange (`activate`/`validate`/
/// `acquire-seat`/`usage`) fail as "expired", with no offline fallback for
/// these exchanges. That's a plausible real-world failure mode (client
/// clocks drift), not a security requirement.
///
/// This constant adds a modest **symmetric** leeway strictly to the `exp`
/// side of the attestation's window: [`verify_attestation`] accepts the
/// attestation while `now_unix <= exp + ATTESTATION_SKEW_LEEWAY_SECS`
/// (`120`), rather than immediately rejecting anything past the raw `exp`.
/// Combined, the effective acceptance window is `iat` .. `exp +
/// ATTESTATION_SKEW_LEEWAY_SECS` — about 240 seconds — which still keeps
/// replay protection meaningful: an attacker replaying a captured
/// attestation is realistically working with something far older than a
/// four-minute-old response, not racing a clock-skew window that tight.
/// This is *defense-in-depth* in the core: the `authvon` Rust SDK
/// additionally applies its own measured clock-skew correction
/// ([`crate::clock_skew`]) before ever calling this crate, so a
/// well-behaved transport layer should rarely lean on this leeway at all —
/// it exists to fail safe when that correction hasn't kicked in yet (e.g.
/// the very first request of a session) or a caller embeds this crate
/// directly without that layer.
///
/// Only [`verify_attestation`] uses this leeway — [`crate::tokens`]'s
/// offline-token verifiers (activation/floating-lease/domain) all pass a
/// leeway of `0` to [`verify_and_decode`], so their `exp` boundary is
/// unchanged.
pub const ATTESTATION_SKEW_LEEWAY_SECS: i64 = 120;

/// Response-attestation payload (compact-JWS claims, scope
/// `response_attestation`). Mirrors `ResponseAttestationPayload` in
/// the Authvon server's license-signer module field-for-field,
/// in the same key order the server signs (`{iss, sub, nonce, iat, exp,
/// rdg, scope}` — see `attestation.payload.json` in the fixtures).
///
/// Deliberately has **no `nbf`** claim (unlike the activation/domain
/// tokens) — [`crate::jwt::CommonClaims`]'s `nbf` is already an `Option`
/// with `#[serde(default)]`, so [`verify_and_decode`] already tolerates its
/// absence with no changes needed: a missing `nbf` key simply decodes to
/// `None`, and [`crate::jwt::validate_time_claims`] skips the not-yet-valid
/// check entirely when `nbf` is `None`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseAttestationPayload {
    pub iss: String,
    /// License id this attestation covers.
    pub sub: String,
    /// The nonce the SDK sent with its request, echoed back — or `None`
    /// (JSON `null`) when the request didn't send one: an absent nonce
    /// still yields an attestation with `nonce: null`, which is backward
    /// compatible.
    pub nonce: Option<String>,
    pub iat: i64,
    /// `= iat + 120` seconds.
    pub exp: i64,
    /// Response digest: `base64url(SHA-256(canonical_json(data)))`, binding
    /// this attestation to the one specific response `data` value it was
    /// issued for.
    pub rdg: String,
    pub scope: String,
}

/// Verifies a response-attestation JWS against the `data` the
/// caller actually received and the `nonce` (if any) the caller's request
/// sent.
///
/// Checks performed, in order:
/// 1. [`verify_and_decode`] with `expected_scope = "response_attestation"` —
///    Ed25519 signature over the raw `header.payload` bytes, `exp` (with
///    the crate's standard clock-skew tolerance on `iat`, plus
///    [`ATTESTATION_SKEW_LEEWAY_SECS`] of extra leeway on `exp` itself —
///    see that constant's docs; there is no `nbf` to check here — see
///    [`ResponseAttestationPayload`]'s docs), and
///    `scope == "response_attestation"`.
/// 2. **Issuer** — only when `expected_issuer` is given (not `None`, empty or
///    whitespace): the payload's `iss` must match it (ASCII case and one
///    trailing slash ignored), or this returns [`AuthvonError::IssuerMismatch`] — see
///    [`crate::jwt::check_issuer`].
/// 3. **Nonce** — if `sent_nonce` is `Some(s)`, the payload's `nonce` claim
///    must equal `Some(s)` exactly, or this returns
///    [`AuthvonError::NonceMismatch`]. If `sent_nonce` is `None` (the
///    caller's request didn't send one), this step is skipped entirely —
///    whatever the payload's `nonce` claim is (including `Some` or `None`)
///    is accepted, matching the backward-compatible rule that an absent nonce still yields an
///    attestation with `nonce: null` (there is
///    nothing for a nonce-less request to check the echo against).
/// 4. **`rdg`** — recomputes `base64url(SHA-256(canonical_json(data)))` and
///    requires it to equal the payload's `rdg` claim exactly, or this
///    returns [`AuthvonError::AttestationDigestMismatch`]. This is what
///    detects a tampered or replayed-onto-a-different-response `data`
///    value — the signature alone only proves the *attestation* wasn't
///    forged, not that it belongs to *this* `data`.
///
/// `data` must be the exact same JSON value the caller parsed the response
/// body's `data` field into (a raw `serde_json::Value`, not a typed struct
/// re-serialization) — [`canonical_json`] is only guaranteed byte-identical
/// to the server's own `canonicalStringify` when it recurses over
/// the actual received JSON tree, matching how the server computes `rdg`
/// over the wire-form `data` it is about to send (see
/// the Authvon server's attest-response module).
///
/// `now_unix` is the caller-injected current time (seconds since the Unix
/// epoch) — this crate never reads the system clock.
///
/// Returns the attestation's verified `iat` (seconds since the Unix epoch),
/// only after every check above has passed. The `iat` is
/// signed by the server, so a caller can store it as the clock high-water
/// mark instead of trusting the local clock; on any error no `iat` is
/// returned.
pub fn verify_attestation(
    attestation_jws: &str,
    key: &PublicKey,
    data: &serde_json::Value,
    sent_nonce: Option<&str>,
    now_unix: i64,
    expected_issuer: Option<&str>,
) -> Result<i64, AuthvonError> {
    let payload: ResponseAttestationPayload = verify_and_decode(
        attestation_jws,
        key,
        now_unix,
        RESPONSE_ATTESTATION_SCOPE,
        ATTESTATION_SKEW_LEEWAY_SECS,
    )?;

    check_issuer(&payload.iss, expected_issuer)?;

    if let Some(sent) = sent_nonce {
        if payload.nonce.as_deref() != Some(sent) {
            return Err(AuthvonError::NonceMismatch);
        }
    }

    let digest = Sha256::digest(canonical_json(data).as_bytes());
    let rdg = b64url_encode(&digest);
    if rdg != payload.rdg {
        return Err(AuthvonError::AttestationDigestMismatch);
    }

    Ok(payload.iat)
}
