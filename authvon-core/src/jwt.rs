//! Compact-JWS (3-part) parsing and signature verification over the raw
//! `header.payload` bytes.
//!
//!
//! Every Authvon offline token (`ActivationTokenPayload`, `DomainTokenPayload`,
//! `FloatingLeaseTokenPayload`) is shipped as a 3-part compact JWS:
//! `b64url(header) + "." + b64url(payload) + "." + b64url(signature)`, with
//! header literal `{"alg":"EdDSA","typ":"JWT"}`. Per the byte-compat rules,
//! verification is over the **received** `header.payload`
//! ASCII bytes exactly as transmitted — this crate never re-serializes a JWT
//! to verify it, so JWT field order is never a concern here.

use serde::de::DeserializeOwned;
use serde::Deserialize;

use crate::crypto::{b64url_decode, verify_ed25519};
use crate::error::AuthvonError;
use crate::jwks::PublicKey;

/// Clock-skew tolerance for the `iat` sanity check: an `iat` more than this
/// many seconds ahead of the caller-supplied `now_unix` is rejected as
/// implausible (a token that claims to have been issued in the future).
/// This closes a gap the current TS SDK has — it never checks `iat` at all.
pub const IAT_SKEW_TOLERANCE_SECS: i64 = 300;

/// The fixed compact-JWS header shape every Authvon token uses:
/// `{"alg":"EdDSA","typ":"JWT"}`. Only `alg` is actually checked; `typ` is
/// accepted but not required, in case it's ever omitted.
#[derive(Debug, Deserialize)]
struct Header {
    alg: String,
    #[allow(dead_code)]
    #[serde(default)]
    typ: Option<String>,
}

/// The claims common to every Authvon offline token — `exp`/`iat` are
/// present on all three token types; `nbf` is present on activation and
/// domain tokens but **not** on floating-lease tokens (hence `Option`,
/// defaulting to `None` when the key is absent from the JSON); `scope`
/// distinguishes the token type.
#[derive(Debug, Deserialize)]
struct CommonClaims {
    exp: i64,
    iat: i64,
    #[serde(default)]
    nbf: Option<i64>,
    scope: String,
}

/// Splits a compact-JWS `token` into its three base64url-encoded segments
/// `(header_b64, payload_b64, sig_b64)`.
///
/// Rejects anything that isn't exactly 3 dot-separated parts (any
/// malformed/truncated token fails here with [`AuthvonError::Jws`]).
pub fn split_jws(token: &str) -> Result<(&str, &str, &str), AuthvonError> {
    let parts: Vec<&str> = token.split('.').collect();
    match parts.as_slice() {
        [header, payload, sig] => Ok((header, payload, sig)),
        other => Err(AuthvonError::Jws(format!(
            "expected exactly 3 compact-JWS parts, got {}",
            other.len()
        ))),
    }
}

/// Validates the common `exp`/`iat`/`nbf` time claims against the
/// caller-injected `now_unix`. This crate never reads the system clock —
/// `now_unix` must come from the host application.
///
/// - `now_unix >= exp + exp_leeway_secs` → [`AuthvonError::Expired`] (expiry is
///   inclusive: a token is no longer valid exactly at its
///   `exp + exp_leeway_secs` second).
/// - `nbf.is_some() && now_unix < nbf - IAT_SKEW_TOLERANCE_SECS` → [`AuthvonError::NotYetValid`].
/// - `iat > now_unix + IAT_SKEW_TOLERANCE_SECS` → [`AuthvonError::InvalidIat`].
///
/// `exp_leeway_secs` is normally `0` — every offline token type
/// (activation/floating-lease/domain, via [`verify_and_decode`]'s callers in
/// `tokens.rs`) passes `0`, preserving the exact original boundary
/// (`now_unix >= exp`). It exists so
/// [`crate::attestation::verify_attestation`] can pass a small positive
/// leeway (see [`crate::attestation::ATTESTATION_SKEW_LEEWAY_SECS`]) to
/// tolerate a client clock running fast against the server's short-lived
/// (`iat + 120s`) response-attestation window — see that constant's docs
/// for why this is safe.
///
/// `nbf` gets the *same* [`IAT_SKEW_TOLERANCE_SECS`] tolerance as `iat`
/// (rather than none at all): the server always mints `nbf == iat == now`,
/// so a token is only ever "not yet valid" because of clock skew between the
/// server and the verifying client, never because of an intentionally
/// future-dated `nbf`. Without this tolerance, a client clock lagging the
/// server's by even a single second would wrongly reject a token that is, in
/// every practical sense, already valid — the exact same class of skew
/// `iat`'s tolerance already absorbs in the other direction.
pub fn validate_time_claims(
    exp: i64,
    iat: i64,
    nbf: Option<i64>,
    now_unix: i64,
    exp_leeway_secs: i64,
) -> Result<(), AuthvonError> {
    if now_unix >= exp + exp_leeway_secs {
        return Err(AuthvonError::Expired);
    }
    if let Some(nbf) = nbf {
        if now_unix < nbf - IAT_SKEW_TOLERANCE_SECS {
            return Err(AuthvonError::NotYetValid);
        }
    }
    if iat > now_unix + IAT_SKEW_TOLERANCE_SECS {
        return Err(AuthvonError::InvalidIat);
    }
    Ok(())
}

/// Optional issuer check, shared by every decode
/// path that has an `iss` claim (activation, floating-lease and domain tokens,
/// and response attestations).
///
/// - `expected` is `None`, empty or whitespace-only → not given, always `Ok(())`
///   (`iss` is not checked at all).
/// - Otherwise `found` must equal `expected` ignoring ASCII case (scheme and
///   host are case-insensitive, and an issuer is an origin with no path) and
///   after removing **one** trailing `/` from each side; nothing else is
///   normalised (no trimming, no default-port folding), or this returns
///   [`AuthvonError::IssuerMismatch`].
///
/// Callers run this only after the signature, time claims and scope have
/// passed, so those failures are always reported in preference to a mismatch.
pub fn check_issuer(found: &str, expected: Option<&str>) -> Result<(), AuthvonError> {
    let expected = match expected {
        Some(e) if !e.trim().is_empty() => e,
        _ => return Ok(()),
    };
    fn strip_one_slash(s: &str) -> &str {
        s.strip_suffix('/').unwrap_or(s)
    }
    if strip_one_slash(found).eq_ignore_ascii_case(strip_one_slash(expected)) {
        Ok(())
    } else {
        Err(AuthvonError::IssuerMismatch {
            expected: expected.to_string(),
            found: found.to_string(),
        })
    }
}

/// Verifies a compact-JWS `token`'s Ed25519 signature against `key`, then
/// decodes and returns the typed payload `T`.
///
/// Steps (in order — signature verification always happens before any part
/// of the token's content is trusted):
/// 1. [`split_jws`] the token into its 3 parts.
/// 2. Verify the Ed25519 signature over the raw `header.payload` ASCII
///    bytes exactly as received (via [`crate::crypto::verify_ed25519`]).
/// 3. Decode the header and assert `alg == "EdDSA"`.
/// 4. Decode the payload once as [`CommonClaims`] and run
///    [`validate_time_claims`], then check `scope == expected_scope`.
/// 5. Decode the same payload bytes into the caller's typed payload `T` and
///    return it.
///
/// `now_unix` is the caller-injected current time (seconds since epoch) —
/// this crate never reads the system clock. `exp_leeway_secs` is forwarded
/// straight to [`validate_time_claims`] — pass `0` for the standard
/// (non-leeway) boundary every offline token type uses.
pub fn verify_and_decode<T: DeserializeOwned>(
    token: &str,
    key: &PublicKey,
    now_unix: i64,
    expected_scope: &str,
    exp_leeway_secs: i64,
) -> Result<T, AuthvonError> {
    let (header_b64, payload_b64, sig_b64) = split_jws(token)?;

    // Verify the signature over the exact `header.payload` ASCII bytes as
    // transmitted — never a re-serialization of decoded content.
    let message = format!("{header_b64}.{payload_b64}");
    let signature = b64url_decode(sig_b64)?;
    verify_ed25519(key.as_bytes(), message.as_bytes(), &signature)?;

    // Only decode header/payload content once the signature covering it has
    // been authenticated.
    let header_bytes = b64url_decode(header_b64)?;
    let header: Header =
        serde_json::from_slice(&header_bytes).map_err(|e| AuthvonError::Json(e.to_string()))?;
    if header.alg != "EdDSA" {
        return Err(AuthvonError::Jws(format!(
            "unsupported JWS alg: expected \"EdDSA\", got {:?}",
            header.alg
        )));
    }

    let payload_bytes = b64url_decode(payload_b64)?;

    let claims: CommonClaims =
        serde_json::from_slice(&payload_bytes).map_err(|e| AuthvonError::Json(e.to_string()))?;
    validate_time_claims(
        claims.exp,
        claims.iat,
        claims.nbf,
        now_unix,
        exp_leeway_secs,
    )?;
    if claims.scope != expected_scope {
        return Err(AuthvonError::ScopeMismatch {
            expected: expected_scope.to_string(),
            actual: claims.scope,
        });
    }

    serde_json::from_slice(&payload_bytes).map_err(|e| AuthvonError::Json(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_jws_accepts_exactly_three_parts() {
        let (h, p, s) = split_jws("aaa.bbb.ccc").unwrap();
        assert_eq!((h, p, s), ("aaa", "bbb", "ccc"));
    }

    #[test]
    fn split_jws_rejects_two_parts() {
        assert!(split_jws("aaa.bbb").is_err());
    }

    #[test]
    fn split_jws_rejects_four_parts() {
        assert!(split_jws("aaa.bbb.ccc.ddd").is_err());
    }

    #[test]
    fn validate_time_claims_rejects_now_at_or_past_exp() {
        assert_eq!(
            validate_time_claims(1000, 500, None, 1000, 0),
            Err(AuthvonError::Expired)
        );
        assert_eq!(
            validate_time_claims(1000, 500, None, 1001, 0),
            Err(AuthvonError::Expired)
        );
        assert!(validate_time_claims(1000, 500, None, 999, 0).is_ok());
    }

    #[test]
    fn validate_time_claims_rejects_before_nbf_minus_skew_tolerance() {
        // Genuinely too early — well outside the tolerance window — must
        // still be rejected.
        assert_eq!(
            validate_time_claims(10_000, 500, Some(600), 600 - IAT_SKEW_TOLERANCE_SECS - 1, 0),
            Err(AuthvonError::NotYetValid)
        );
        // Exactly at the tolerance boundary (`nbf - IAT_SKEW_TOLERANCE_SECS`)
        // is accepted — the boundary itself is inclusive, matching `exp`'s
        // and `iat`'s own boundary conventions elsewhere in this function.
        assert!(
            validate_time_claims(10_000, 500, Some(600), 600 - IAT_SKEW_TOLERANCE_SECS, 0).is_ok()
        );
        // At or after `nbf` itself is obviously fine too.
        assert!(validate_time_claims(10_000, 500, Some(600), 600, 0).is_ok());
    }

    #[test]
    fn validate_time_claims_tolerates_a_client_clock_lagging_nbf_by_one_second() {
        // The server always mints `nbf == iat == now` (see this fn's doc
        // comment) — a client whose clock lags the server's by even a
        // single second must not reject a freshly issued token as
        // "not yet valid". Before MINOR-6, `nbf` had zero tolerance (only
        // `iat` did), so this exact case used to fail.
        let nbf = 1_000_000;
        assert!(validate_time_claims(nbf + 10_000, nbf, Some(nbf), nbf - 1, 0).is_ok());
    }

    #[test]
    fn validate_time_claims_ignores_absent_nbf() {
        assert!(validate_time_claims(1000, 0, None, 500, 0).is_ok());
    }

    #[test]
    fn validate_time_claims_exp_leeway_extends_the_expiry_boundary() {
        // With a positive `exp_leeway_secs`, a token past its raw `exp` but
        // still within `exp + leeway` is accepted — the defense-in-depth
        // this crate's `attestation` module leans on to tolerate a client
        // clock running fast (see `ATTESTATION_SKEW_LEEWAY_SECS`'s docs).
        let exp = 1000;
        let leeway = 120;
        // Still within the raw exp (no leeway needed) — accepted regardless.
        assert!(validate_time_claims(exp, 500, None, 999, leeway).is_ok());
        // Past raw exp but within the leeway window — accepted only because
        // of the leeway (would be Expired with leeway 0, per the test above).
        assert!(validate_time_claims(exp, 500, None, 1050, leeway).is_ok());
        assert!(validate_time_claims(exp, 500, None, exp + leeway - 1, leeway).is_ok());
        // At/past `exp + leeway` — expired even with the leeway applied.
        assert_eq!(
            validate_time_claims(exp, 500, None, exp + leeway, leeway),
            Err(AuthvonError::Expired)
        );
        assert_eq!(
            validate_time_claims(exp, 500, None, exp + leeway + 1, leeway),
            Err(AuthvonError::Expired)
        );
    }

    #[test]
    fn validate_time_claims_rejects_iat_far_in_the_future() {
        let now = 1_000_000;
        assert!(
            validate_time_claims(now + 10_000, now + IAT_SKEW_TOLERANCE_SECS, None, now, 0).is_ok()
        );
        assert_eq!(
            validate_time_claims(
                now + 10_000,
                now + IAT_SKEW_TOLERANCE_SECS + 1,
                None,
                now,
                0
            ),
            Err(AuthvonError::InvalidIat)
        );
    }
}
