//! JWKS parsing and PEM-SPKI fallback parsing for the Ed25519 public key
//! used to verify every Authvon token / revocation-list
//! signature.
//!
//!
//! The server exposes its Ed25519 public key two ways:
//! - `/v1/.well-known/jwks.json` — `{keys:[{kty:"OKP",crv:"Ed25519",alg:"EdDSA",x:"..."}]}`,
//!   where `x` is the raw 32-byte key as **unpadded** base64url.
//! - A PEM SPKI public key (PKCS#8 `SubjectPublicKeyInfo`), used as a
//!   fallback representation. Ed25519 SPKI DER is a fixed 12-byte
//!   ASN.1/OID prefix followed by the 32 raw key bytes, so this module
//!   extracts the trailing 32 bytes rather than pulling in a full DER
//!   parser for one fixed-shape case.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::Deserialize;

use crate::crypto::b64url_decode;
use crate::error::AuthvonError;

/// Number of raw bytes in an Ed25519 public key.
pub const KEY_LEN: usize = 32;

/// A parsed Ed25519 public key: exactly 32 raw bytes, regardless of which
/// source encoding (JWKS `x`, bare base64url, or PEM SPKI) it was parsed
/// from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey([u8; KEY_LEN]);

impl PublicKey {
    /// Wraps an already-validated raw 32-byte Ed25519 public key.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        PublicKey(bytes)
    }

    /// Returns the raw 32-byte key.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<PublicKey> for [u8; KEY_LEN] {
    fn from(key: PublicKey) -> Self {
        key.0
    }
}

/// Minimal JWKS document shape — only the fields this crate needs.
#[derive(Debug, Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Debug, Deserialize)]
struct Jwk {
    kty: String,
    crv: String,
    x: String,
}

/// Parses a JWKS JSON document and returns the Ed25519 public key described
/// by the first `OKP`/`Ed25519` entry in `keys`.
///
/// Scans the whole `keys` array (rather than only inspecting `keys[0]`) so a
/// document produced during key rotation — where the server may list a new
/// key ahead of, or alongside, an old one, or interleave a non-Ed25519 entry
/// — still resolves correctly as long as *some* entry is `kty == "OKP"` /
/// `crv == "Ed25519"`; `x` on that entry is decoded as unpadded base64url
/// and must produce exactly 32 bytes.
pub fn from_jwks_json(json: &str) -> Result<PublicKey, AuthvonError> {
    let jwks: Jwks = serde_json::from_str(json).map_err(|e| AuthvonError::Jwks(e.to_string()))?;
    let jwk = jwks
        .keys
        .iter()
        .find(|jwk| jwk.kty == "OKP" && jwk.crv == "Ed25519")
        .ok_or_else(|| {
            AuthvonError::Jwks(
                "JWKS document has no OKP/Ed25519 key (expected kty=OKP, crv=Ed25519 on at least one entry)"
                    .to_string(),
            )
        })?;
    bytes_to_key(b64url_decode(&jwk.x)?)
}

/// Parses a bare unpadded-base64url `x` string — the form shipped in
/// `public_key.b64url.txt` — into an Ed25519 public key.
pub fn from_raw_b64url(x: &str) -> Result<PublicKey, AuthvonError> {
    bytes_to_key(b64url_decode(x.trim())?)
}

/// The fixed 12-byte Ed25519 SPKI DER prefix — SEQUENCE / AlgorithmIdentifier
/// OID 1.3.101.112 (id-Ed25519) / BIT STRING — that precedes the 32 raw key
/// bytes in every Ed25519 `SubjectPublicKeyInfo` document. Every Ed25519 SPKI
/// key (e.g. from `crypto.generateKeyPairSync("ed25519", {...encoding:
/// "spki"})`) is byte-identical here since Ed25519 has no algorithm
/// parameters to vary.
const SPKI_ED25519_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Parses a PEM SPKI Ed25519 public key (the server's other public-key
/// representation — a fallback path for callers that only have the PEM
/// form, not the JWKS).
///
/// Ed25519 SPKI DER (`SubjectPublicKeyInfo`) is always exactly the fixed
/// 12-byte [`SPKI_ED25519_PREFIX`] followed by the 32 raw key bytes — so
/// rather than running a general DER parser, this requires the decoded body
/// to be *exactly* `12 + 32` bytes long and requires those first 12 bytes to
/// match the known Ed25519 prefix byte-for-byte before slicing the trailing
/// 32 bytes as the key. Both checks matter: without the length check, a
/// same-or-longer non-Ed25519 SPKI document (e.g. RSA, which is far longer,
/// or a hypothetical same-length key type) would silently have its own
/// trailing 32 bytes misread as an Ed25519 key instead of being rejected;
/// without the prefix check, any DER document that merely happens to be
/// exactly 44 bytes would pass. Rejects with a clear key-type error instead
/// of either panicking or (worse) silently returning the wrong key.
pub fn from_spki_pem(pem: &str) -> Result<PublicKey, AuthvonError> {
    let body = extract_pem_body(pem).ok_or_else(|| {
        AuthvonError::Jwks("not a PEM SPKI public key (missing PEM markers)".to_string())
    })?;
    let der = STANDARD
        .decode(body)
        .map_err(|e| AuthvonError::Base64(e.to_string()))?;
    let expected_len = SPKI_ED25519_PREFIX.len() + KEY_LEN;
    if der.len() != expected_len {
        return Err(AuthvonError::KeyLength {
            expected: expected_len,
            actual: der.len(),
        });
    }
    if der[..SPKI_ED25519_PREFIX.len()] != SPKI_ED25519_PREFIX {
        return Err(AuthvonError::Jwks(
            "not an Ed25519 SPKI key (unexpected ASN.1/OID prefix — expected id-Ed25519, \
             1.3.101.112)"
                .to_string(),
        ));
    }
    let tail = &der[SPKI_ED25519_PREFIX.len()..];
    bytes_to_key(tail.to_vec())
}

/// Strips the `-----BEGIN ... KEY-----` / `-----END ... KEY-----` markers
/// (accepting both `PUBLIC KEY` and the generic `PRIVATE KEY`-shaped
/// wrapper labels are deliberately NOT accepted here — only public keys)
/// and whitespace/newlines from a PEM document, returning the base64 body.
fn extract_pem_body(pem: &str) -> Option<String> {
    const LABEL: &str = "PUBLIC KEY";
    let begin = format!("-----BEGIN {LABEL}-----");
    let end = format!("-----END {LABEL}-----");
    let start = pem.find(&begin)? + begin.len();
    let stop = pem[start..].find(&end)? + start;
    Some(
        pem[start..stop]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect(),
    )
}

fn bytes_to_key(bytes: Vec<u8>) -> Result<PublicKey, AuthvonError> {
    let actual = bytes.len();
    let arr: [u8; KEY_LEN] = bytes.try_into().map_err(|_| AuthvonError::KeyLength {
        expected: KEY_LEN,
        actual,
    })?;
    Ok(PublicKey(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    const JWKS_JSON: &str = include_str!("../../fixtures/jwks.json");
    const RAW_PUBLIC_KEY_B64URL: &str = include_str!("../../fixtures/public_key.b64url.txt");

    #[test]
    fn from_jwks_json_parses_fixture_into_a_32_byte_key() {
        let key = from_jwks_json(JWKS_JSON).expect("fixture JWKS must parse");
        assert_eq!(key.as_bytes().len(), KEY_LEN);
    }

    #[test]
    fn from_jwks_json_matches_from_raw_b64url_same_fixture_key() {
        // jwks.json and public_key.b64url.txt are generated together from
        // the same key material — they must decode to identical bytes.
        let from_jwks = from_jwks_json(JWKS_JSON).unwrap();
        let from_raw = from_raw_b64url(RAW_PUBLIC_KEY_B64URL).unwrap();
        assert_eq!(from_jwks, from_raw);
    }

    #[test]
    fn from_jwks_json_rejects_wrong_kty_or_crv() {
        let bad = r#"{"keys":[{"kty":"RSA","crv":"Ed25519","x":"sMTsw2xgCtIFXihkSVbaakj2t0oKpBtgQV2OQE0PHSE"}]}"#;
        assert!(from_jwks_json(bad).is_err());

        let bad_crv = r#"{"keys":[{"kty":"OKP","crv":"X25519","x":"sMTsw2xgCtIFXihkSVbaakj2t0oKpBtgQV2OQE0PHSE"}]}"#;
        assert!(from_jwks_json(bad_crv).is_err());
    }

    #[test]
    fn from_jwks_json_rejects_empty_keys_array() {
        assert!(from_jwks_json(r#"{"keys":[]}"#).is_err());
    }

    #[test]
    fn from_jwks_json_finds_a_rotated_key_that_is_not_first_in_the_array() {
        // Key-rotation scenario: the server lists an old/unsupported entry
        // ahead of the real Ed25519 key (or interleaves one) — `keys[0]`
        // alone would wrongly reject the whole document even though a
        // usable key is present later in the array.
        let x = RAW_PUBLIC_KEY_B64URL.trim();
        let rotated = format!(
            r#"{{"keys":[{{"kty":"RSA","crv":"Ed25519","x":"not-actually-used"}},{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}]}}"#
        );
        let from_rotated = from_jwks_json(&rotated)
            .expect("must find the Ed25519 key by scanning past the leading non-Ed25519 entry");
        let from_raw = from_raw_b64url(RAW_PUBLIC_KEY_B64URL).unwrap();
        assert_eq!(from_rotated, from_raw);
    }

    #[test]
    fn from_jwks_json_rejects_malformed_json() {
        assert!(from_jwks_json("not json").is_err());
    }

    #[test]
    fn from_raw_b64url_rejects_wrong_length() {
        // Decodes fine as base64url but isn't 32 bytes.
        assert!(from_raw_b64url("YWJj").is_err());
    }

    #[test]
    fn from_spki_pem_extracts_same_32_bytes_as_the_raw_fixture_key() {
        // No PEM fixture is shipped (the fixtures only include jwks.json +
        // public_key.b64url.txt), so this constructs a real Ed25519 SPKI
        // DER document in-test: the fixed 12-byte SPKI prefix
        // (30 2a 30 05 06 03 2b 65 70 03 21 00 — SEQUENCE / AlgorithmIdentifier
        // OID 1.3.101.112 (id-Ed25519) / BIT STRING) followed by the 32 raw
        // key bytes from the fixture, PEM-wrapped exactly like
        // `crypto.generateKeyPairSync("ed25519", {...encoding: "spki"})`
        // produces.
        let raw = from_raw_b64url(RAW_PUBLIC_KEY_B64URL).unwrap();
        let mut der = Vec::with_capacity(SPKI_ED25519_PREFIX.len() + KEY_LEN);
        der.extend_from_slice(&SPKI_ED25519_PREFIX);
        der.extend_from_slice(raw.as_bytes());
        let body = STANDARD.encode(&der);
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            body.as_bytes()
                .chunks(64)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
        );

        let parsed = from_spki_pem(&pem).expect("constructed SPKI PEM must parse");
        assert_eq!(parsed, raw);
    }

    #[test]
    fn from_spki_pem_rejects_non_pem_input() {
        assert!(from_spki_pem("not a pem document").is_err());
    }

    /// Wraps arbitrary DER bytes as a PEM SPKI document, mirroring the
    /// wrapping `from_spki_pem_extracts_same_32_bytes_as_the_raw_fixture_key`
    /// does for a real Ed25519 key, so these two rejection tests can build
    /// malformed variants without duplicating the PEM-wrapping logic.
    fn wrap_pem(der: &[u8]) -> String {
        let body = STANDARD.encode(der);
        format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            body.as_bytes()
                .chunks(64)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
        )
    }

    #[test]
    fn from_spki_pem_rejects_wrong_total_length() {
        // Right prefix, but the key payload is short by one byte — must be
        // rejected outright rather than silently accepted with a shifted
        // (wrong) slice of key bytes.
        let raw = from_raw_b64url(RAW_PUBLIC_KEY_B64URL).unwrap();
        let mut der = Vec::with_capacity(SPKI_ED25519_PREFIX.len() + KEY_LEN - 1);
        der.extend_from_slice(&SPKI_ED25519_PREFIX);
        der.extend_from_slice(&raw.as_bytes()[..KEY_LEN - 1]);

        let err = from_spki_pem(&wrap_pem(&der)).expect_err("wrong-length SPKI must be rejected");
        match err {
            AuthvonError::KeyLength { expected, actual } => {
                assert_eq!(expected, SPKI_ED25519_PREFIX.len() + KEY_LEN);
                assert_eq!(actual, der.len());
            }
            other => panic!("expected AuthvonError::KeyLength, got {other:?}"),
        }
    }

    #[test]
    fn from_spki_pem_rejects_wrong_asn1_oid_prefix() {
        // Exactly the right total length (12 + 32 bytes), but the leading
        // 12 bytes don't match the known Ed25519 SPKI prefix — e.g. a
        // different (same-length-by-coincidence) DER structure. Must be
        // rejected as a key-type mismatch, not silently accepted with the
        // trailing 32 bytes misread as an Ed25519 key.
        let raw = from_raw_b64url(RAW_PUBLIC_KEY_B64URL).unwrap();
        let mut der = vec![0u8; SPKI_ED25519_PREFIX.len()];
        der.extend_from_slice(raw.as_bytes());
        assert_eq!(der.len(), SPKI_ED25519_PREFIX.len() + KEY_LEN);

        let err = from_spki_pem(&wrap_pem(&der)).expect_err("wrong-prefix SPKI must be rejected");
        match err {
            AuthvonError::Jwks(msg) => assert!(
                msg.contains("Ed25519"),
                "error message should explain the key-type mismatch, got: {msg}"
            ),
            other => panic!("expected AuthvonError::Jwks, got {other:?}"),
        }
    }

    #[test]
    fn b64url_round_trip_matches_fixture_x() {
        use crate::crypto::{b64url_decode, b64url_encode};
        let x = RAW_PUBLIC_KEY_B64URL.trim();
        let decoded = b64url_decode(x).unwrap();
        assert_eq!(b64url_encode(&decoded), x);
    }
}
