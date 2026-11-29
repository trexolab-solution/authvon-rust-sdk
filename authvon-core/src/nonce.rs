//! Anti-replay nonce primitive.
//!
//! **Why this exists, and why it's tolerant right now.** An online
//! activate/validate/acquire-seat exchange is vulnerable to a
//! man-in-the-middle (or a malicious local proxy) replaying a previously
//! captured *valid, signed* response — e.g. re-serving an old
//! `{valid:true,...}` validation result after the license has since been
//! revoked. The fix is a classic nonce challenge-response: the client
//! attaches a fresh, unpredictable `nonce` to its request, and the server
//! echoes that same value back inside the *signed* response payload; the
//! client then confirms the echo matches what it sent. A captured-and-replayed
//! old response will echo a stale nonce (or no longer be attached to the
//! nonce the client just generated), so the mismatch is detectable.
//!
//! The server's nonce echo is a protocol increment: an older server
//! may not echo a nonce back at all. This module therefore ships **both** halves needed
//! for a smooth transition:
//!
//! - [`generate_nonce`] + the tolerant [`verify_echoed_nonce`] work against
//!   **older** servers: every response is treated as `echoed: None`, which
//!   this function accepts (`Ok(())`) rather than failing every single
//!   online call against a codebase that hasn't shipped the echo yet.
//! - [`require_echoed_nonce`] is the **strict** counterpart a transport
//!   switches to once the server actually echoes: identical
//!   match/mismatch behavior, but a missing echo becomes
//!   [`AuthvonError::NonceMissing`] instead of `Ok(())`.
//!
//! Wiring: [`crate::wire`] carries an optional `nonce` field on the
//! activate/validate/acquire-seat request DTOs (so a transport *can* attach
//! one; nothing in `authvon-core` attaches it automatically — see the
//! module docs there) and on the corresponding response DTOs (so a parser
//! can read the echo once the server sends one). This module does not
//! reach into `wire` itself — it is a plain string-in/string-out primitive
//! a transport layer calls before/after making the request.
//!
//! This is the **only** module in `authvon-core` that calls `getrandom`.
//! Random-number generation is not I/O, clock access, or networking (the
//! things this crate otherwise forbids) — it is pure entropy consumption —
//! so it stays in-crate rather than being pushed out to a host SDK.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use subtle::ConstantTimeEq;

use crate::error::AuthvonError;

/// Number of random bytes a nonce is built from — 16 bytes (128 bits) of
/// CSPRNG entropy, matching a "16+ random bytes" floor and giving
/// a birthday-bound collision probability that's negligible for any
/// realistic request volume.
pub const NONCE_BYTES: usize = 16;

/// Generates a fresh anti-replay nonce: [`NONCE_BYTES`] bytes of CSPRNG
/// output (native OS RNG, or the browser/Node `crypto` API on `wasm32` via
/// the `wasm_js` feature already wired in `Cargo.toml`), unpadded-base64url
/// encoded — the same encoding every other byte string in this crate uses
/// (see [`crate::crypto::b64url_encode`]; this module encodes directly
/// rather than depending on `crypto` to keep its one `use` list minimal).
///
/// Call this once per online request that wants replay protection, send the
/// resulting string as the request's `nonce` field, and hold onto it to
/// pass as `sent` to [`verify_echoed_nonce`] / [`require_echoed_nonce`] once
/// the response comes back.
///
/// # Errors
///
/// Returns [`AuthvonError::Rng`] if the underlying CSPRNG source fails. This
/// should not happen on any supported native or `wasm32` (`wasm_js`
/// feature) target — `getrandom` is fallible in principle (e.g. a wholly
/// unsupported/exotic target with no known RNG backend), and this crate
/// surfaces that as a typed error rather than panicking, per its own rule
/// that every fallible operation returns `Result<_, AuthvonError>`.
pub fn generate_nonce() -> Result<String, AuthvonError> {
    let mut bytes = [0u8; NONCE_BYTES];
    getrandom::fill(&mut bytes).map_err(|e| AuthvonError::Rng(e.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// **Tolerant** anti-replay check (the default): compares the nonce
/// this request `sent` against the nonce the response `echoed` back.
///
/// - `echoed == Some(e)` and `e` matches `sent` → `Ok(())` — the response is
///   fresh, not a replay of some other exchange.
/// - `echoed == Some(e)` and `e` does **not** match `sent` →
///   `Err(`[`AuthvonError::NonceMismatch`]`)` — the response echoed a
///   different nonce than the one this request sent: the signature of a
///   replayed or stale cached response.
/// - `echoed == None` → `Ok(())`. **This is the deliberate tolerance**:
///   an older server
///   never echoes a nonce at all, so such a response hits this
///   branch. Once the server always echoes, a transport
///   that wants to *require* the echo (rather than merely check it when
///   present) should call [`require_echoed_nonce`] instead — swapping one
///   function for the other is the entire strict-mode migration; the
///   match/mismatch behavior above is identical between the two.
///
/// The equality check itself is constant-time (see [`ct_eq_str`]) so a
/// timing side-channel can't be used to guess a valid echo byte-by-byte.
pub fn verify_echoed_nonce(sent: &str, echoed: Option<&str>) -> Result<(), AuthvonError> {
    match echoed {
        None => Ok(()),
        Some(echoed) if ct_eq_str(sent, echoed) => Ok(()),
        Some(_) => Err(AuthvonError::NonceMismatch),
    }
}

/// **Strict** anti-replay check for use once the server actually
/// echoes the nonce inside the signed response: identical to
/// [`verify_echoed_nonce`] except a missing echo is itself a failure.
///
/// - `echoed == Some(e)` matching `sent` → `Ok(())`.
/// - `echoed == Some(e)` NOT matching `sent` →
///   `Err(`[`AuthvonError::NonceMismatch`]`)`.
/// - `echoed == None` → `Err(`[`AuthvonError::NonceMissing`]`)` — the
///   response didn't echo a nonce at all. Do **not** call this against
///   an older server: every response will fail this way, since
///   nothing echoes. Use [`verify_echoed_nonce`] until the server echo is wired
///   through a transport, then switch call sites to this
///   function to start *enforcing* the echo instead of merely checking it
///   when present.
pub fn require_echoed_nonce(sent: &str, echoed: Option<&str>) -> Result<(), AuthvonError> {
    match echoed {
        None => Err(AuthvonError::NonceMissing),
        Some(_) => verify_echoed_nonce(sent, echoed),
    }
}

/// Constant-time string equality: compares the raw UTF-8 bytes of `a` and
/// `b` via [`subtle::ConstantTimeEq`] rather than `str`'s own `PartialEq`
/// (which short-circuits on the first differing byte, a timing
/// side-channel for secret-dependent comparisons).
///
/// A length mismatch is still detected in variable time — `subtle`'s slice
/// impl short-circuits on differing *lengths* before it ever compares
/// bytes (see its own doc comment) — matching how every other
/// constant-time byte compare (e.g. Node's `crypto.timingSafeEqual`) only
/// promises a constant-time guarantee for equal-length inputs. A nonce's
/// fixed encoded length (see [`NONCE_BYTES`]) makes this a non-issue in
/// practice: a genuine echo is always the same length as what was sent, so
/// the length short-circuit alone reveals nothing an attacker doesn't
/// already know.
fn ct_eq_str(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_nonce_produces_non_empty_base64url_decodable_strings() {
        let nonce = generate_nonce().expect("RNG must succeed on a supported target");
        assert!(!nonce.is_empty());
        // No padding, no standard-alphabet characters — matches this
        // crate's unpadded-base64url-everywhere rule.
        assert!(!nonce.contains('='));
        assert!(!nonce.contains('+'));
        assert!(!nonce.contains('/'));
        let decoded = URL_SAFE_NO_PAD
            .decode(&nonce)
            .expect("must be valid unpadded base64url");
        assert_eq!(decoded.len(), NONCE_BYTES);
    }

    #[test]
    fn generate_nonce_produces_distinct_values_across_calls() {
        let a = generate_nonce().unwrap();
        let b = generate_nonce().unwrap();
        assert_ne!(a, b, "two independently generated nonces must not collide");
    }

    #[test]
    fn verify_echoed_nonce_accepts_a_matching_echo() {
        let sent = generate_nonce().unwrap();
        assert!(verify_echoed_nonce(&sent, Some(sent.as_str())).is_ok());
    }

    #[test]
    fn verify_echoed_nonce_rejects_a_mismatching_echo() {
        let sent = generate_nonce().unwrap();
        let other = generate_nonce().unwrap();
        assert_ne!(sent, other);
        let err = verify_echoed_nonce(&sent, Some(other.as_str())).expect_err("must mismatch");
        assert_eq!(err, AuthvonError::NonceMismatch);
    }

    #[test]
    fn verify_echoed_nonce_is_tolerant_of_a_missing_echo() {
        let sent = generate_nonce().unwrap();
        // An older server never echoes a nonce — this must NOT
        // be treated as an error by the tolerant check.
        assert!(verify_echoed_nonce(&sent, None).is_ok());
    }

    #[test]
    fn require_echoed_nonce_accepts_a_matching_echo() {
        let sent = generate_nonce().unwrap();
        assert!(require_echoed_nonce(&sent, Some(sent.as_str())).is_ok());
    }

    #[test]
    fn require_echoed_nonce_rejects_a_mismatching_echo() {
        let sent = generate_nonce().unwrap();
        let other = generate_nonce().unwrap();
        let err = require_echoed_nonce(&sent, Some(other.as_str())).expect_err("must mismatch");
        assert_eq!(err, AuthvonError::NonceMismatch);
    }

    #[test]
    fn require_echoed_nonce_rejects_a_missing_echo() {
        let sent = generate_nonce().unwrap();
        let err = require_echoed_nonce(&sent, None).expect_err("must require the echo");
        assert_eq!(err, AuthvonError::NonceMissing);
    }

    #[test]
    fn ct_eq_str_agrees_with_ordinary_equality_including_edge_cases() {
        // Basic correctness sanity check for the constant-time compare: it
        // must agree with `==` for equal strings, differing strings of the
        // same length, differing strings of different lengths, and empty
        // strings — i.e. it isn't accidentally short-circuiting to the
        // wrong answer for any of these shapes.
        assert!(ct_eq_str("abc", "abc"));
        assert!(!ct_eq_str("abc", "abd"));
        assert!(!ct_eq_str("abc", "abcd"));
        assert!(!ct_eq_str("abc", "ab"));
        assert!(ct_eq_str("", ""));
        assert!(!ct_eq_str("", "a"));
        // Differ only in the very last byte — a naive short-circuiting
        // compare would still get the right *answer* here, but this at
        // least confirms the whole string is considered, not just a prefix.
        assert!(!ct_eq_str("aaaaaaaaaaaaaaaaaaaax", "aaaaaaaaaaaaaaaaaaaay"));
    }
}
