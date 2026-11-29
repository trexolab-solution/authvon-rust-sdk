//! Revocation-list parsing (`{published_at, revoked, signature}`) with
//! byte-exact re-serialization of `{published_at, revoked}` for signature
//! verification, plus `is_revoked(license_id)` lookup.
//!
//!
//! Mirrors the Authvon server's revocation-list module
//! (`getSignedRevocationList`) byte-for-byte: the signed body is
//! `JSON.stringify({ published_at, revoked })` — the `signature` field
//! itself is EXCLUDED from what gets signed, entries are already sorted by
//! `id` ascending by the time the server signs them (this crate preserves
//! whatever order it receives; it never re-sorts), and each entry is
//! serialized in `{id, revoked_at, reason}` key order with `reason: null`
//! always emitted (never `#[serde(skip_serializing_if = ..)]`).
//! `serde_json`'s default output (compact, no extra whitespace, `None` ->
//! `null`) matches `JSON.stringify` byte-for-byte for these shapes as long
//! as the struct field order matches — this is the one place in the core
//! where byte-compat bites (canonical JSON must be byte-exact), so the
//! signature check below *is* the proof the re-serialization is exact: if
//! `serde_json`'s output ever drifted from the server's `JSON.stringify`
//! (field order, spacing, null handling), the fixture's real signature
//! would stop verifying.

use serde::{Deserialize, Serialize};

use crate::crypto::{b64url_decode, verify_ed25519};
use crate::error::AuthvonError;
use crate::jwks::PublicKey;

/// A single revoked-license entry, in the exact key order the server signs
/// (`{id, revoked_at, reason}`) — struct field declaration order drives
/// `serde_json`'s serialized key order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RevokedEntry {
    pub id: String,
    pub revoked_at: String,
    /// `null` when the license was revoked without a recorded reason.
    /// Deliberately has no `skip_serializing_if` — the server always emits
    /// the `reason` key (as `null` when absent), and omitting it here on
    /// re-serialization would desync the verified bytes from what the
    /// server actually signed.
    pub reason: Option<String>,
}

/// The full parsed revocation-list document as received over the wire:
/// `{published_at, revoked, signature}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RevocationList {
    pub published_at: String,
    pub revoked: Vec<RevokedEntry>,
    pub signature: String,
}

impl RevocationList {
    /// `true` iff `license_id` appears in `revoked[].id`.
    pub fn is_revoked(&self, license_id: &str) -> bool {
        self.revoked.iter().any(|entry| entry.id == license_id)
    }
}

/// The exact shape the server signs — `{published_at, revoked}`, WITHOUT
/// `signature`. Never deserialized from the wire directly; used only to
/// re-derive the signed bytes from an already-parsed [`RevocationList`] via
/// `serde_json::to_vec`, mirroring the server's
/// `JSON.stringify({ published_at, revoked })` verbatim (field order,
/// compact spacing, `null` reasons).
#[derive(Debug, Serialize)]
struct SignedBody<'a> {
    published_at: &'a str,
    revoked: &'a [RevokedEntry],
}

/// Parses a revocation-list JSON document and verifies its Ed25519
/// signature against `key`.
///
/// Re-serializes `{published_at, revoked}` (excluding `signature`) via
/// `serde_json::to_vec` and Ed25519-verifies it against the
/// base64url-decoded `signature` field. Returns the parsed
/// [`RevocationList`] only if the signature checks out; a malformed
/// `signature` field or any mismatch — a tampered `published_at`, a
/// tampered/reordered/added/removed entry — surfaces as
/// [`AuthvonError::RevocationSignature`]. Malformed JSON (wrong shape entirely)
/// surfaces as [`AuthvonError::Json`] before signature verification is even
/// attempted.
pub fn parse_and_verify(json: &str, key: &PublicKey) -> Result<RevocationList, AuthvonError> {
    let list: RevocationList =
        serde_json::from_str(json).map_err(|e| AuthvonError::Json(e.to_string()))?;

    let signed_body = SignedBody {
        published_at: &list.published_at,
        revoked: &list.revoked,
    };
    // `serde_json::to_vec` on a plain struct (no pretty-printer, no
    // `skip_serializing_if`) is compact by default — no spaces after `:` or
    // `,` — which is exactly what `JSON.stringify(obj)` (no indent arg)
    // produces on the server side.
    let message =
        serde_json::to_vec(&signed_body).map_err(|e| AuthvonError::Json(e.to_string()))?;

    let sig_bytes =
        b64url_decode(&list.signature).map_err(|_| AuthvonError::RevocationSignature)?;
    verify_ed25519(key.as_bytes(), &message, &sig_bytes)
        .map_err(|_| AuthvonError::RevocationSignature)?;

    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    const JWKS_JSON: &str = include_str!("../../fixtures/jwks.json");
    const REVOCATION_LIST_JSON: &str = include_str!("../../fixtures/revocation_list.json");

    fn key() -> PublicKey {
        crate::jwks::from_jwks_json(JWKS_JSON).unwrap()
    }

    #[test]
    fn parse_and_verify_succeeds_on_the_real_fixture() {
        let list = parse_and_verify(REVOCATION_LIST_JSON, &key()).expect("fixture must verify");
        assert_eq!(list.published_at, "2026-02-01T00:00:00.000Z");
        assert_eq!(list.revoked.len(), 3);
    }

    #[test]
    fn is_revoked_true_for_known_id_false_for_unknown_id() {
        let list = parse_and_verify(REVOCATION_LIST_JSON, &key()).unwrap();
        assert!(list.is_revoked("e1111111-1111-4111-8111-111111111111"));
        assert!(list.is_revoked("e2222222-2222-4222-8222-222222222222"));
        assert!(list.is_revoked("e3333333-3333-4333-8333-333333333333"));
        assert!(!list.is_revoked("not-a-revoked-license-id"));
    }

    #[test]
    fn reason_null_entry_round_trips_and_is_present() {
        let list = parse_and_verify(REVOCATION_LIST_JSON, &key()).unwrap();
        let entry = list
            .revoked
            .iter()
            .find(|e| e.id == "e2222222-2222-4222-8222-222222222222")
            .expect("the reason:null entry must be present");
        assert_eq!(entry.reason, None);
        // And the other two entries kept their non-null reasons.
        assert_eq!(
            list.revoked[0].reason.as_deref(),
            Some("chargeback"),
            "entries must be in as-received order, not re-sorted"
        );
    }

    #[test]
    fn tampered_published_at_fails_signature_verification() {
        let tampered =
            REVOCATION_LIST_JSON.replace("2026-02-01T00:00:00.000Z", "2099-01-01T00:00:00.000Z");
        assert_ne!(tampered, REVOCATION_LIST_JSON);
        let err = parse_and_verify(&tampered, &key()).expect_err("tampered published_at must fail");
        assert_eq!(err, AuthvonError::RevocationSignature);
    }

    #[test]
    fn tampered_entry_reason_fails_signature_verification() {
        let tampered = REVOCATION_LIST_JSON.replace("\"chargeback\"", "\"totally-not-fraud\"");
        assert_ne!(tampered, REVOCATION_LIST_JSON);
        let err = parse_and_verify(&tampered, &key()).expect_err("tampered entry must fail");
        assert_eq!(err, AuthvonError::RevocationSignature);
    }

    #[test]
    fn corrupted_signature_field_fails_verification() {
        // Flip one character inside the signature value itself (not the
        // last character — unpadded base64's final symbol only accepts a
        // restricted subset of characters for a 64-byte payload, so an
        // early character is used to guarantee the flip still decodes as
        // valid-but-wrong base64url rather than an outright decode error).
        let original: serde_json::Value = serde_json::from_str(REVOCATION_LIST_JSON).unwrap();
        let sig = original["signature"].as_str().unwrap();
        let mut chars: Vec<char> = sig.chars().collect();
        chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
        let corrupted_sig: String = chars.into_iter().collect();
        let tampered = REVOCATION_LIST_JSON.replace(sig, &corrupted_sig);
        assert_ne!(tampered, REVOCATION_LIST_JSON);

        let err = parse_and_verify(&tampered, &key()).expect_err("corrupted signature must fail");
        assert_eq!(err, AuthvonError::RevocationSignature);
    }

    #[test]
    fn byte_exact_reserialization_matches_hand_built_expected_string() {
        // Belt-and-suspenders on top of the signature check above: hand-build
        // the exact string the server would have signed from the fixture's
        // own parsed values and assert `serde_json::to_vec` on `SignedBody`
        // reproduces it byte-for-byte. This fails loudly (independent of any
        // crypto) if serde's field order, spacing, or null handling ever
        // drifts from `JSON.stringify({ published_at, revoked })`.
        let list: RevocationList = serde_json::from_str(REVOCATION_LIST_JSON).unwrap();
        let signed_body = SignedBody {
            published_at: &list.published_at,
            revoked: &list.revoked,
        };
        let actual = String::from_utf8(serde_json::to_vec(&signed_body).unwrap()).unwrap();

        let expected = format!(
            "{{\"published_at\":\"{}\",\"revoked\":[{}]}}",
            list.published_at,
            list.revoked
                .iter()
                .map(|e| format!(
                    "{{\"id\":\"{}\",\"revoked_at\":\"{}\",\"reason\":{}}}",
                    e.id,
                    e.revoked_at,
                    match &e.reason {
                        Some(r) => format!("\"{r}\""),
                        None => "null".to_string(),
                    }
                ))
                .collect::<Vec<_>>()
                .join(",")
        );

        assert_eq!(actual, expected);
    }

    #[test]
    fn malformed_json_is_a_json_error_not_a_signature_error() {
        let err = parse_and_verify("not json at all", &key()).expect_err("must fail to parse");
        match err {
            AuthvonError::Json(_) => {}
            other => panic!("expected AuthvonError::Json, got {other:?}"),
        }
    }
}
