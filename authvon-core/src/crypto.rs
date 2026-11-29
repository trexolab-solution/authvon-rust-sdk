//! Ed25519 signature verification and unpadded base64url encode/decode.
//!
//! JWKS / PEM-SPKI public-key parsing lives in [`crate::jwks`]; this module
//! only holds the byte-level primitives they (and every later phase) build
//! on.
//!
//! Byte-compat rules : base64url is
//! **unpadded** everywhere, and Ed25519 verification is pure RFC 8032 (no
//! pre-hash) over the exact raw message bytes that were signed.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use crate::error::AuthvonError;

/// Decodes unpadded base64url (`URL_SAFE_NO_PAD`) into raw bytes.
///
/// Rejects padded input (`=`) and the standard (`+`/`/`) alphabet, matching
/// the server's unpadded-base64url-everywhere rule.
pub fn b64url_decode(input: &str) -> Result<Vec<u8>, AuthvonError> {
    URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|e| AuthvonError::Base64(e.to_string()))
}

/// Encodes raw bytes as unpadded base64url (`URL_SAFE_NO_PAD`).
pub fn b64url_encode(input: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(input)
}

/// Verifies a raw Ed25519 signature over `message` (pure RFC 8032 — no
/// pre-hash, no re-serialization: the caller is responsible for passing the
/// exact bytes that were signed, e.g. the ASCII `header.payload` of a
/// compact JWS, or a canonical-JSON encoding).
///
/// `public_key` is the raw 32-byte Ed25519 public key and `signature` is the
/// raw 64-byte Ed25519 signature. Returns `Ok(())` iff the signature is
/// valid; any parse or verification failure collapses to
/// [`AuthvonError::Signature`] so callers can't distinguish "malformed signature"
/// from "wrong signature" (this crate never leaks that oracle).
pub fn verify_ed25519(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8],
) -> Result<(), AuthvonError> {
    let pk =
        ed25519_compact::PublicKey::from_slice(public_key).map_err(|_| AuthvonError::Signature)?;
    let sig =
        ed25519_compact::Signature::from_slice(signature).map_err(|_| AuthvonError::Signature)?;
    pk.verify(message, &sig)
        .map_err(|_| AuthvonError::Signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64url_round_trip_matches_fixture_public_key() {
        // `public_key.b64url.txt` is the bare unpadded-base64url `x` value
        // the SDK receives — round-tripping it through decode -> encode
        // must reproduce the exact same string (no padding added/removed,
        // no alphabet substitution).
        let x = include_str!("../../fixtures/public_key.b64url.txt").trim();
        let decoded = b64url_decode(x).expect("fixture key must decode");
        assert_eq!(decoded.len(), 32);
        assert_eq!(b64url_encode(&decoded), x);
    }

    #[test]
    fn b64url_decode_rejects_padded_input() {
        // Standard padded base64 ("Zm9vYg==") must NOT be accepted by the
        // unpadded-only decoder.
        assert!(b64url_decode("Zm9vYg==").is_err());
    }

    #[test]
    fn b64url_decode_rejects_standard_alphabet() {
        // '+' / '/' are not part of the URL-safe alphabet.
        assert!(b64url_decode("a+b/c").is_err());
    }

    #[test]
    fn verify_ed25519_round_trips_with_a_freshly_generated_key() {
        // Independent of the fixtures: generate a key pair in-test (this
        // only exercises `ed25519-compact`'s own signing, which is fine
        // inside `#[cfg(test)]` even though the crate never signs at
        // runtime) and confirm verify_ed25519 accepts a valid signature and
        // rejects a tampered one.
        let kp = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::generate());
        let message = b"authvon-core self-test message";
        let sig = kp.sk.sign(message, None);

        let pk_bytes: [u8; 32] = kp.pk.as_ref().try_into().expect("public key is 32 bytes");
        verify_ed25519(&pk_bytes, message, sig.as_ref()).expect("valid signature must verify");

        let mut tampered: Vec<u8> = sig.as_ref().to_vec();
        tampered[0] ^= 0x01;
        assert!(verify_ed25519(&pk_bytes, message, &tampered).is_err());
    }
}
