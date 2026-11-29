//! Strict response-attestation parsing for the 4 online exchanges
//! (activate / validate / acquire-seat / usage flush).
//!
//! Every one of the 4 online exchanges sends a fresh
//! [`authvon_core::generate_nonce`] nonce and, on a `success: true`
//! response, requires the server to answer with a signed **response
//! attestation** as a sibling of `data`: `{ "success": true, "data": {…},
//! "attestation": "<JWS>" }`. This module is the one place in the `authvon`
//! crate that parses that specific envelope shape and calls
//! [`authvon_core::verify_attestation`] — every call site in
//! [`crate::client`] / [`crate::usage_queue`] goes through [`parse_attested_with_keys`]
//! rather than re-implementing any part of this. All cryptographic
//! verification stays delegated to `authvon-core`; nothing here re-derives
//! the JWS/scope/exp/nonce/rdg checks.
//!
//! **Strict, not tolerant.** Unlike `authvon_core::verify_echoed_nonce`
//! (which accepts a response that simply doesn't echo a nonce at all — the
//! default for servers that never echo), a request that sent a nonce and gets back a
//! `success: true` response with **no** `attestation` field is rejected here
//! The rule is: a missing attestation on a nonce-bearing request →
//! reject (no silent downgrade). This crate always sends a nonce on the 4
//! attested exchanges (see the call sites), so in practice every attested
//! call goes through the `Some(attestation)` branch below; the `None` branch
//! exists purely to enforce the "no silent downgrade" rule if a response
//! ever omits it.
//!
//! **`validate`'s offline-fallback exception lives one layer up.**
//! [`crate::client::AuthvonClient::validate`] wraps its entire online
//! attempt (which uses this module) in one
//! `match ... { Err(_) => validate_offline() }` — an attestation failure
//! surfaced from here is just another `Err` to that wrapper, so it falls
//! back to offline validation exactly like a network failure would. No
//! special-casing is needed in this module, or in `validate` itself, beyond
//! the wrapper that already existed.
//!
//! **`success: false` classification is not re-implemented here** — a
//! failed envelope is handed straight to [`authvon_core::parse_api_response`],
//! the exact same license/API error classifier every non-attested call in
//! this crate already uses, so the two paths can never drift out of sync.
//!
//! ## Key-set verification (signing-key rotation)
//!
//! `authvon-core` still only ever verifies against **one** key per call —
//! nothing about that changes here, and `authvon-core` itself is never
//! modified by this. What changes is that this crate now holds the whole
//! JWKS set (`AuthvonClient::ensure_public_keys`) instead of a single
//! pinned key, so a token or attestation signed before a rotation — whose
//! signing key is no longer the active one — still verifies: try the key
//! named by the token/attestation's JWT/JWS header `kid` first, then fall
//! back to every other key in the set, in server-supplied order.
//!
//! This mirrors the TypeScript SDK's jwt module
//! (`verifyWithKeys` / `verifyEachKey` / `SIGNATURE_FAILURES`) exactly:
//! same ordering rule, same stop-at-a-claim-failure rule. The one
//! unavoidable difference is mechanical, not behavioral — TypeScript
//! recognizes a signature-class failure by a string `code` on the thrown
//! error (`INVALID_SIGNATURE` / `INVALID_KEY_MATERIAL` /
//! `REVOCATION_LIST_INVALID`); this crate's `authvon-core` throws a typed
//! `AuthvonError` enum instead, so [`is_signature_failure`] matches on enum
//! variants (`AuthvonError::Signature` / `AuthvonError::KeyLength` /
//! `AuthvonError::Jwks` / `AuthvonError::RevocationSignature`) rather than
//! a string set — the same three failure classes the wasm boundary maps
//! those codes from (see `authvon-wasm/src/lib.rs`).

use authvon_core::crypto::b64url_decode;
use authvon_core::{from_raw_b64url, parse_api_response, verify_attestation, AuthvonError, PublicKey};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;

/// The `{success, data, attestation, error}` envelope shape — a strict
/// superset of `authvon_core::wire::ApiResponse<T>` (adds the `attestation`
/// sibling). `data` is kept as a raw [`Value`] here (not the caller's `T`)
/// since it must be handed to [`verify_attestation`] byte-for-byte before
/// anything trusts its shape enough to deserialize it further. `error` is
/// deliberately **not** modeled here — a `success: false` envelope is
/// re-parsed via [`parse_api_response`] on the raw `body` instead (see
/// [`parse_attested_with_keys`]), so this struct only needs enough shape to decide
/// which branch to take.
#[derive(Debug, Deserialize)]
struct AttestedEnvelope {
    success: bool,
    #[serde(default)]
    data: Option<Value>,
    #[serde(default)]
    attestation: Option<String>,
}

/// One Ed25519 signing key from a JWKS document, kept alongside its `kid`
/// so `order_keys` can prefer the key a token actually names. `kid` is
/// `""` for a document entry that omits it (the pre-rotation single-key
/// case, and `authvon-wasm`'s own JWKS fixtures) — an empty `kid` never
/// collides with a real rotation's `kid`, which the server always sets.
///
/// `x` is the same unpadded-base64url raw-key encoding
/// [`authvon_core::from_raw_b64url`] takes — see
/// `key_material_to_public_key`.
#[derive(Debug, Clone, PartialEq)]
pub struct JwksKey {
    pub kid: String,
    pub x: String,
}

/// Reads the (optional) `kid` claim from a compact JWT/JWS's header segment
/// — the first `.`-delimited component, base64url-decoded as JSON. Returns
/// `None` for anything that doesn't parse that way (malformed token, no
/// `kid` claim at all, or a token/attestation issued before this feature
/// existed) — [`order_keys`] treats "no named key" and "malformed header"
/// identically: try every key.
fn decode_header_kid(token: &str) -> Option<String> {
    let header_segment = token.split('.').next()?;
    let header_bytes = b64url_decode(header_segment).ok()?;
    let header: Value = serde_json::from_slice(&header_bytes).ok()?;
    header.get("kid")?.as_str().map(|s| s.to_string())
}

/// Failures that mean "wrong key, try the next one" rather than "this
/// token (or document) is genuinely bad" — the same three failure classes
/// the TypeScript SDK's `SIGNATURE_FAILURES` recognizes by string code
/// (`INVALID_SIGNATURE` / `INVALID_KEY_MATERIAL` / `REVOCATION_LIST_INVALID`,
/// the TypeScript SDK's jwt module). `AuthvonError::Base64` is
/// deliberately **excluded** — a malformed token is not "wrong key", it
/// maps to `INVALID_TOKEN` at the wasm boundary and TypeScript excludes it
/// from `SIGNATURE_FAILURES` the same way. Everything else (expiry,
/// not-yet-valid, scope mismatch, nonce mismatch, a tampered `rdg`,
/// malformed payload, ...) is a real answer about the thing being
/// verified and must not be retried against a different key.
pub(crate) fn is_signature_failure(err: &AuthvonError) -> bool {
    matches!(
        err,
        AuthvonError::Signature
            | AuthvonError::KeyLength { .. }
            | AuthvonError::Jwks(_)
            | AuthvonError::RevocationSignature
    )
}

/// Orders `keys` so the one named by `token`'s (optional) JWT/JWS header
/// `kid` is tried first, then every other key — verbatim the same rule as
/// the TypeScript SDK's `verifyWithKeys` (the TypeScript SDK's jwt module).
///
/// A token with no `kid` (every token issued before this feature existed,
/// and a `kid` naming nothing in `keys`) simply tries every key in the
/// server-supplied order — the backward-compatibility guarantee this
/// mechanism exists for.
///
/// Excludes the already-tried named key from the fallback tail by
/// reference identity (`std::ptr::eq`), not by `kid` equality — matching
/// the TypeScript implementation's `keys.filter((k) => k !== named)`
/// rather than the value-equality a naive port would reach for; two
/// distinct entries that happened to share a `kid` (never true in
/// practice — the server's `kid`s are unique per rotation) would still
/// both be tried under this rule.
pub(crate) fn order_keys<'a>(token: &str, keys: &'a [JwksKey]) -> Vec<&'a JwksKey> {
    let kid = decode_header_kid(token);
    let named = kid.and_then(|k| keys.iter().find(|c| c.kid == k));
    match named {
        Some(named) => std::iter::once(named)
            .chain(keys.iter().filter(|c| !std::ptr::eq(*c, named)))
            .collect(),
        None => keys.iter().collect(),
    }
}

/// Tries every key in `keys`, in order, until one succeeds. The shared loop
/// underneath [`verify_with_keys`] (which orders `keys` by a JWT's `kid`
/// first via [`order_keys`]) and also used directly for documents with no
/// in-band key identifier at all — the revocation list carries exactly one
/// signature over the whole document, nothing shaped like a JWT header to
/// read a `kid` from (`authvon_core::revocation::parse_and_verify`'s
/// `AuthvonError::RevocationSignature` is this module's equivalent of a
/// signature failure for that document).
///
/// Stops immediately (does not try another key) on any error for which
/// [`is_signature_failure`] is `false` — see its doc comment.
///
/// Returns the last signature-class error if every key fails that way, or
/// `AuthvonError::Signature` if `keys` is empty. The empty case is
/// unreachable in practice: `AuthvonClient::ensure_public_keys` always
/// yields at least one key or fails earlier with its own clear error
/// (`NO_PUBLIC_KEY`) — unlike the TypeScript SDK, whose equivalent fallback
/// is a generic, code-less `Error`, this crate's typed `AuthvonError` enum
/// has no such generic constructor, so `AuthvonError::Signature` is the
/// closest honest answer for a case that should never occur.
pub(crate) fn verify_each_key<T, F>(keys: &[&JwksKey], mut verify_one: F) -> Result<T, AuthvonError>
where
    F: FnMut(&str) -> Result<T, AuthvonError>,
{
    let mut last: Option<AuthvonError> = None;
    for k in keys {
        match verify_one(&k.x) {
            Ok(v) => return Ok(v),
            Err(err) if is_signature_failure(&err) => last = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(last.unwrap_or(AuthvonError::Signature))
}

/// Verifies `token` against every key in `keys` until one works, preferring
/// the key named by the token's (optional) JWT/JWS header `kid` — see
/// [`order_keys`]. `verify_one` is expected to delegate every actual
/// cryptographic check to `authvon-core` (which still only ever sees one
/// key per call); this loop is what makes that behave like "verify against
/// a set" from the caller's point of view.
pub(crate) fn verify_with_keys<T, F>(token: &str, keys: &[JwksKey], mut verify_one: F) -> Result<T, AuthvonError>
where
    F: FnMut(&str, &str) -> Result<T, AuthvonError>,
{
    let ordered = order_keys(token, keys);
    verify_each_key(&ordered, |key_material| verify_one(token, key_material))
}

/// Decodes a JWKS entry's `x` (unpadded base64url raw Ed25519 key bytes)
/// into the [`PublicKey`] `authvon-core`'s verification functions take.
/// Thin wrapper over [`authvon_core::from_raw_b64url`], kept here so every
/// call site in this module goes through one name.
pub(crate) fn key_material_to_public_key(x: &str) -> Result<PublicKey, AuthvonError> {
    from_raw_b64url(x)
}

/// The `{"keys":[{"kty","crv","kid"?,"x",...}]}` document shape served at
/// `/v1/.well-known/jwks.json` — only the fields this module needs. Extra
/// fields (`alg`, `use`) are ignored (serde's default for an undecorated
/// struct is to ignore unknown fields).
#[derive(Debug, Deserialize)]
struct JwksDocumentEntry {
    kty: String,
    crv: String,
    #[serde(default)]
    kid: Option<String>,
    x: String,
}

#[derive(Debug, Deserialize)]
struct JwksDocument {
    keys: Vec<JwksDocumentEntry>,
}

/// Parses a JWKS document into the whole set of Ed25519 signing keys it
/// describes — every `OKP`/`Ed25519` entry, not just the first. Uses the
/// same `kty`/`crv` discriminant `authvon_core::from_jwks_json` uses
/// (deliberately, not the TypeScript SDK's `alg === "EdDSA"` filter — both
/// select the same real-world entries since the server always sets both,
/// but this keeps the wrapper crate's filter consistent with its own core
/// crate's rather than importing a second convention).
///
/// A missing `kid` on an entry becomes `""` (see [`JwksKey`]'s doc
/// comment). Returns [`AuthvonError::Jwks`] if the document has no
/// Ed25519 entry at all, or doesn't parse as a JWKS document.
pub(crate) fn parse_jwks_keys(json: &str) -> Result<Vec<JwksKey>, AuthvonError> {
    let doc: JwksDocument = serde_json::from_str(json).map_err(|e| AuthvonError::Jwks(e.to_string()))?;
    let keys: Vec<JwksKey> = doc
        .keys
        .into_iter()
        .filter(|k| k.kty == "OKP" && k.crv == "Ed25519")
        .map(|k| JwksKey {
            kid: k.kid.unwrap_or_default(),
            x: k.x,
        })
        .collect();
    if keys.is_empty() {
        return Err(AuthvonError::Jwks(
            "JWKS document has no OKP/Ed25519 key (expected kty=OKP, crv=Ed25519 on at least one entry)"
                .to_string(),
        ));
    }
    Ok(keys)
}

/// A response `data` payload together with the `iat` of the attestation that was
/// verified over it. The `iat` is signed server time: after a
/// verified online exchange it, not the unsigned HTTP `Date` header, is what the
/// clock high-water mark is set to.
#[derive(Debug)]
pub(crate) struct Attested<T> {
    pub data: T,
    pub iat: i64,
}

/// The key-set-aware core of [`parse_attested_with_keys`] — see that function's doc
/// comment for the exact envelope-parsing / verification contract. The
/// only difference is that this tries every key in `keys` (preferring the
/// one the attestation's JWS header names), rather than a single key,
/// exactly per [`verify_with_keys`].
pub(crate) fn parse_attested_with_keys<T: DeserializeOwned>(
    status: u16,
    body: &str,
    keys: &[JwksKey],
    sent_nonce: &str,
    now_unix: i64,
    expected_issuer: Option<&str>,
) -> Result<Attested<T>, AuthvonError> {
    let envelope: AttestedEnvelope = match serde_json::from_str(body) {
        Ok(envelope) => envelope,
        Err(_) => {
            // The body is not an attested envelope. `parse_api_response` yields the
            // classified error for failures. A SUCCESS body only gets here when its
            // `attestation` field is malformed (non-string) or duplicated: it still
            // parses as a plain response, but its data was never verified, so it is
            // rejected like a missing attestation instead of being returned. This
            // closes a bypass where such a body delivered unverified data.
            return match parse_api_response::<T>(status, body) {
                Err(err) => Err(err),
                Ok(_) => Err(AuthvonError::NonceMissing),
            };
        }
    };

    if !envelope.success {
        // `error` classification is identical regardless of attestation —
        // reuse the existing classifier on the very same raw body rather
        // than re-deriving the LICENSE_ERROR_CODES table here.
        return match parse_api_response::<Value>(status, body) {
            Err(err) => Err(err),
            Ok(_) => Err(AuthvonError::Api {
                code: "UNKNOWN_ERROR".to_string(),
                message: "expected an error envelope for a success:false response".to_string(),
                status,
                details: None,
            }),
        };
    }

    let data = envelope.data.ok_or_else(|| AuthvonError::Api {
        code: "UNKNOWN_ERROR".to_string(),
        message: "success response envelope had no data".to_string(),
        status,
        details: None,
    })?;

    let iat = match envelope.attestation {
        Some(attestation) => verify_with_keys(&attestation, keys, |jws, key_material| {
            let key = key_material_to_public_key(key_material)?;
            verify_attestation(jws, &key, &data, Some(sent_nonce), now_unix, expected_issuer)
        })?,
        None => return Err(AuthvonError::NonceMissing),
    };

    let data = serde_json::from_value(data).map_err(|err| AuthvonError::Api {
        code: "UNKNOWN_ERROR".to_string(),
        message: format!("attested response data did not match the expected shape: {err}"),
        status,
        details: None,
    })?;
    Ok(Attested { data, iat })
}

#[cfg(test)]
mod tests {
    use super::*;
    use authvon_core::crypto::b64url_encode;

    /// Parses one of the 4 attested online-exchange responses (`activate`,
    /// `validate`, `acquire-seat`, `usage`), strictly verifying the response
    /// attestation before trusting `data`.
    ///
    /// - `body` doesn't even parse as `{success, ...}` JSON → delegates to
    ///   [`parse_api_response`] purely for its "unparseable body"
    ///   [`AuthvonError::Api`] fallback — the same behavior every other call
    ///   site in this crate gets for a malformed response.
    /// - `success: false` → delegates to `parse_api_response::<Value>` for the
    ///   exact same license/API error classification every non-attested call in
    ///   this crate uses (never duplicated here). A `success:false` envelope is
    ///   never attested by the server, so no attestation check applies to this
    ///   branch.
    /// - `success: true`, `attestation` present → [`verify_attestation`] against
    ///   `key`/`data`/`sent_nonce`/`now_unix`; any failure (bad signature,
    ///   wrong scope, expiry, nonce mismatch, or a tampered `rdg`) propagates
    ///   as-is — the caller-visible [`AuthvonError`] variant is whatever
    ///   `authvon-core` itself produced, never re-labeled here.
    /// - `success: true`, `attestation` **missing** → [`AuthvonError::NonceMissing`]
    ///   — every one of the 4 call sites in this crate always sends a nonce, so
    ///   a response with no attestation to check it against is rejected outright
    ///   (the "no silent downgrade" rule).
    /// - `success: true` with a malformed (non-string) or duplicated `attestation`
    ///   field → [`AuthvonError::NonceMissing`]: the body is not an attested
    ///   envelope, so its data is never returned unverified.
    /// - Verification passes → `data` is deserialized into `T`; a shape
    ///   mismatch becomes an [`AuthvonError::Api`] carrying `status` and a
    ///   descriptive message (mirrors `parse_api_response`'s own "success
    ///   response envelope had no data" fallback style).
    ///
    /// This single-key signature is kept for every existing call site and test
    /// in this crate; it is a thin wrapper around [`parse_attested_with_keys`]
    /// over a synthetic one-element key set (`kid` is irrelevant with exactly
    /// one key, so it is left `""`). `key.as_bytes()` is re-encoded through
    /// [`b64url_encode`] and decoded back via [`key_material_to_public_key`] —
    /// the same unpadded-base64url round trip `authvon_core::crypto` itself
    /// uses, so this never loses precision.
    fn parse_attested<T: DeserializeOwned>(
        status: u16,
        body: &str,
        key: &PublicKey,
        sent_nonce: &str,
        now_unix: i64,
    ) -> Result<T, AuthvonError> {
        let keys = [JwksKey {
            kid: String::new(),
            x: b64url_encode(key.as_bytes()),
        }];
        parse_attested_with_keys(status, body, &keys, sent_nonce, now_unix, None).map(|a| a.data)
    }
    use authvon_core::from_jwks_json;

    const JWKS_JSON: &str = include_str!("../../fixtures/jwks.json");
    const ATTESTATION_JWT: &str = include_str!("../../fixtures/attestation.jwt");
    const ATTESTATION_DATA_JSON: &str = include_str!("../../fixtures/attestation_data.json");

    // From fixtures/manifest.json's "attestation" entry — the nonce the
    // fixture attestation's payload echoes.
    const FIXTURE_NONCE: &str = "YXR0ZXN0YXRpb24tZml4dHVyZS1ub25jZS0wMDAwMQ";
    // Comfortably inside the fixture payload's [iat, exp) window
    // (iat = 1_767_225_600 == 2026-01-01T00:00:00Z,
    //  exp = 4_102_444_799 == 2099-12-31T23:59:59Z) — not on either boundary,
    // so this test isn't coupled to the exact edge-case semantics of
    // `validate_time_claims`.
    const FIXTURE_NOW: i64 = 2_000_000_000;

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(rename_all = "camelCase")]
    struct FixtureData {
        valid: bool,
        code: String,
        license_id: String,
        features: Vec<String>,
        expires_at: String,
    }

    fn fixture_key() -> PublicKey {
        from_jwks_json(JWKS_JSON).expect("fixture JWKS must parse")
    }

    fn fixture_data_value() -> Value {
        serde_json::from_str(ATTESTATION_DATA_JSON).expect("fixture data must parse")
    }

    fn success_body(data: Value, attestation: Option<&str>) -> String {
        let mut map = serde_json::Map::new();
        map.insert("success".to_string(), Value::Bool(true));
        map.insert("data".to_string(), data);
        if let Some(attestation) = attestation {
            map.insert(
                "attestation".to_string(),
                Value::String(attestation.to_string()),
            );
        }
        Value::Object(map).to_string()
    }

    #[test]
    fn parse_attested_verifies_and_deserializes_a_valid_attested_response() {
        let key = fixture_key();
        let body = success_body(fixture_data_value(), Some(ATTESTATION_JWT.trim()));

        let result: FixtureData = parse_attested(200, &body, &key, FIXTURE_NONCE, FIXTURE_NOW)
            .expect("a genuine fixture attestation over unmodified fixture data must verify");

        assert_eq!(
            result,
            FixtureData {
                valid: true,
                code: "VALID".to_string(),
                license_id: "f1111111-1111-4111-8111-111111111111".to_string(),
                features: vec!["core".to_string(), "reporting".to_string()],
                expires_at: "2099-12-31T23:59:59.000Z".to_string(),
            }
        );
    }

    /// the expected issuer is checked on the attestation (the
    /// fixture is signed with `iss = "http://localhost:1360"`).
    #[test]
    fn parse_attested_checks_the_expected_issuer() {
        let key = fixture_key();
        let keys = [JwksKey { kid: String::new(), x: b64url_encode(key.as_bytes()) }];
        let body = success_body(fixture_data_value(), Some(ATTESTATION_JWT.trim()));

        parse_attested_with_keys::<FixtureData>(200, &body, &keys, FIXTURE_NONCE, FIXTURE_NOW, Some("http://localhost:1360"))
            .expect("the matching issuer verifies");
        let err = parse_attested_with_keys::<FixtureData>(200, &body, &keys, FIXTURE_NONCE, FIXTURE_NOW, Some("https://other.example"))
            .expect_err("another issuer must be refused");
        assert_eq!(
            err,
            AuthvonError::IssuerMismatch {
                expected: "https://other.example".to_string(),
                found: "http://localhost:1360".to_string(),
            }
        );
        assert!(!is_signature_failure(&err), "an issuer mismatch must not trigger a JWKS refetch");
    }

    #[test]
    fn parse_attested_rejects_a_sent_nonce_that_does_not_match_the_echoed_one() {
        let key = fixture_key();
        let body = success_body(fixture_data_value(), Some(ATTESTATION_JWT.trim()));

        let err =
            parse_attested::<FixtureData>(200, &body, &key, "not-the-nonce-we-sent", FIXTURE_NOW)
                .expect_err("a sent nonce not matching the attestation's echoed nonce must fail");
        assert_eq!(err, AuthvonError::NonceMismatch);
    }

    #[test]
    fn parse_attested_rejects_data_tampered_after_the_attestation_was_signed() {
        let key = fixture_key();
        let mut data = fixture_data_value();
        data["valid"] = Value::Bool(false); // mutate after rdg was computed over the original
        let body = success_body(data, Some(ATTESTATION_JWT.trim()));

        let err = parse_attested::<FixtureData>(200, &body, &key, FIXTURE_NONCE, FIXTURE_NOW)
            .expect_err("data that no longer matches the attestation's rdg must fail");
        assert_eq!(err, AuthvonError::AttestationDigestMismatch);
    }

    #[test]
    fn parse_attested_rejects_a_missing_attestation_on_a_nonce_bearing_request() {
        let key = fixture_key();
        let body = success_body(fixture_data_value(), None);

        let err = parse_attested::<FixtureData>(200, &body, &key, FIXTURE_NONCE, FIXTURE_NOW)
            .expect_err("a missing attestation must be rejected, never silently downgraded");
        assert_eq!(err, AuthvonError::NonceMissing);
    }

    #[test]
    fn parse_attested_classifies_a_success_false_envelope_via_parse_api_response() {
        let key = fixture_key();
        let body = serde_json::json!({
            "success": false,
            "error": { "code": "LICENSE_REVOKED", "message": "license revoked" }
        })
        .to_string();

        let err = parse_attested::<FixtureData>(200, &body, &key, FIXTURE_NONCE, FIXTURE_NOW)
            .expect_err("success:false must classify as an error, not a verification bypass");
        assert_eq!(
            err,
            AuthvonError::License {
                code: "LICENSE_REVOKED".to_string(),
                message: "license revoked".to_string(),
                details: None,
            }
        );
    }

    #[test]
    fn parse_attested_falls_back_to_parse_api_response_for_an_unparseable_body() {
        let key = fixture_key();
        let err = parse_attested::<FixtureData>(
            502,
            "<html>Bad Gateway</html>",
            &key,
            FIXTURE_NONCE,
            FIXTURE_NOW,
        )
        .expect_err("an unparseable body must classify as an error, not panic");
        assert!(matches!(err, AuthvonError::Api { status: 502, .. }));
    }

    #[test]
    fn a_success_body_with_a_malformed_or_duplicate_attestation_is_never_returned_unverified() {
        let data = fixture_data_value().to_string();
        let jws = ATTESTATION_JWT.trim();
        let bodies = [
            format!(r#"{{"success":true,"data":{data},"attestation":5}}"#),
            format!(r#"{{"success":true,"data":{data},"attestation":{{}}}}"#),
            format!(r#"{{"success":true,"data":{data},"attestation":[]}}"#),
            format!(r#"{{"success":true,"data":{data},"attestation":"{jws}","attestation":"x"}}"#),
        ];
        for body in &bodies {
            let err = parse_attested::<FixtureData>(200, body, &fixture_key(), FIXTURE_NONCE, FIXTURE_NOW)
                .expect_err(body);
            assert!(matches!(err, AuthvonError::NonceMissing), "{body} -> {err:?}");
        }
    }

    #[test]
    fn a_failure_body_with_a_malformed_attestation_keeps_its_error_classification() {
        let key = fixture_key();
        let plain = r#"{"success":false,"error":{"code":"LICENSE_EXPIRED","message":"expired"}}"#;
        let with_att = r#"{"success":false,"error":{"code":"LICENSE_EXPIRED","message":"expired"},"attestation":5}"#;
        let expected = parse_api_response::<Value>(403, plain).unwrap_err();
        let err = parse_attested::<FixtureData>(403, with_att, &key, FIXTURE_NONCE, FIXTURE_NOW).unwrap_err();
        assert_eq!(format!("{err:?}"), format!("{expected:?}"));
        assert!(!matches!(err, AuthvonError::NonceMissing), "{err:?}");
    }
}

#[cfg(test)]
mod key_set_tests {
    use super::*;
    use authvon_core::crypto::b64url_encode;

    fn key(kid: &str) -> JwksKey {
        JwksKey {
            kid: kid.to_string(),
            x: format!("key-material-{kid}"),
        }
    }

    fn token(kid: Option<&str>) -> String {
        let header = match kid {
            Some(k) => format!(r#"{{"alg":"EdDSA","kid":"{k}"}}"#),
            None => r#"{"alg":"EdDSA"}"#.to_string(),
        };
        format!("{}.eyJ9.sig", b64url_encode(header.as_bytes()))
    }

    #[test]
    fn uses_the_named_key() {
        let keys = vec![key("new"), key("old")];
        assert_eq!(order_keys(&token(Some("old")), &keys)[0].kid, "old");
    }

    /// Tokens issued before `kid` existed.
    #[test]
    fn tries_every_key_when_none_is_named() {
        let keys = vec![key("new"), key("old")];
        assert_eq!(order_keys(&token(None), &keys).len(), 2);
    }

    /// A named `kid` that isn't in the set (e.g. a since-rotated-out key)
    /// falls back to every key in the server-supplied order, same as no
    /// `kid` at all.
    #[test]
    fn falls_back_to_every_key_when_the_named_kid_is_unknown() {
        let keys = vec![key("new"), key("old")];
        let ordered = order_keys(&token(Some("gone")), &keys);
        assert_eq!(ordered.len(), 2);
        assert_eq!(ordered[0].kid, "new");
    }

    #[test]
    fn falls_back_when_the_named_key_is_not_the_one_that_signed() {
        let keys = vec![key("new"), key("old")];
        let mut tried = Vec::new();
        let result = verify_with_keys(&token(Some("new")), &keys, |_, key_material| {
            tried.push(key_material.to_string());
            if key_material == "key-material-old" {
                Ok(key_material.to_string())
            } else {
                Err(AuthvonError::Signature)
            }
        })
        .expect("should fall back to the key that actually works after the named key fails");
        assert_eq!(result, "key-material-old");
        assert_eq!(tried, vec!["key-material-new", "key-material-old"]);
    }

    /// An expired token must surface as expired, not as a key problem.
    #[test]
    fn stops_at_claim_failures() {
        let keys = vec![key("a"), key("b")];
        let mut calls = 0;
        let err = verify_with_keys::<(), _>(&token(None), &keys, |_, _| {
            calls += 1;
            Err(AuthvonError::Expired)
        })
        .expect_err("a claim failure must propagate, not be swallowed");
        assert_eq!(err, AuthvonError::Expired);
        assert_eq!(calls, 1, "must not try a second key after a claim failure");
    }

    #[test]
    fn stops_at_a_scope_mismatch_instead_of_trying_other_keys() {
        let keys = vec![key("a"), key("b")];
        let mut calls = 0;
        let err = verify_with_keys::<(), _>(&token(None), &keys, |_, _| {
            calls += 1;
            Err(AuthvonError::ScopeMismatch {
                expected: "license_activate".to_string(),
                actual: "response_attestation".to_string(),
            })
        })
        .expect_err("a scope mismatch is a real answer, not a key problem");
        assert!(matches!(err, AuthvonError::ScopeMismatch { .. }));
        assert_eq!(calls, 1);
    }

    #[test]
    fn throws_the_signature_error_when_no_key_works() {
        let keys = vec![key("a"), key("b")];
        let err = verify_with_keys::<(), _>(&token(None), &keys, |_, _| Err(AuthvonError::Signature))
            .expect_err("every key failing signature verification must still error");
        assert_eq!(err, AuthvonError::Signature);
    }

    /// The revocation-list document has no JWT header at all, so
    /// `verify_each_key` (not the `kid`-aware `verify_with_keys`) is what
    /// `fetch_and_cache_revocation_list` uses — its equivalent of a
    /// signature failure is `AuthvonError::RevocationSignature`, which must
    /// fall through to the next key exactly like `AuthvonError::Signature`
    /// does for a JWT.
    #[test]
    fn revocation_signature_failure_is_treated_as_a_signature_class_failure() {
        let keys = vec![key("a"), key("b")];
        let mut tried = Vec::new();
        verify_each_key(&keys.iter().collect::<Vec<_>>(), |key_material| {
            tried.push(key_material.to_string());
            if key_material == "key-material-b" {
                Ok(())
            } else {
                Err(AuthvonError::RevocationSignature)
            }
        })
        .expect("REVOCATION_LIST_INVALID-equivalent failures must fall through to the next key");
        assert_eq!(tried, vec!["key-material-a", "key-material-b"]);
    }

    #[test]
    fn parse_jwks_keys_reads_every_ed25519_entry_and_defaults_a_missing_kid() {
        let json = serde_json::json!({
            "keys": [
                { "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "k1", "x": "AAAA" },
                { "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "x": "BBBB" },
                { "kty": "RSA", "crv": "irrelevant", "x": "CCCC" }
            ]
        })
        .to_string();

        let keys = parse_jwks_keys(&json).expect("a document with Ed25519 entries must parse");
        assert_eq!(
            keys,
            vec![
                JwksKey {
                    kid: "k1".to_string(),
                    x: "AAAA".to_string(),
                },
                JwksKey {
                    kid: String::new(),
                    x: "BBBB".to_string(),
                },
            ]
        );
    }

    #[test]
    fn parse_jwks_keys_rejects_a_document_with_no_ed25519_entry() {
        let json = serde_json::json!({ "keys": [{ "kty": "RSA", "crv": "irrelevant", "x": "AAAA" }] })
            .to_string();
        let err = parse_jwks_keys(&json).expect_err("a document with no Ed25519 key must error");
        assert!(matches!(err, AuthvonError::Jwks(_)));
    }

    #[test]
    fn key_material_round_trips_through_b64url_encode_and_decode() {
        // Exercises the exact round trip `parse_attested` relies on:
        // PublicKey bytes -> b64url_encode -> JwksKey.x -> key_material_to_public_key.
        let raw = authvon_core::from_raw_b64url("D7QCTkH6d8-D0nYpkbGyf0dyw0NLhc8B2HrHIBgFZyY")
            .expect("fixture key material must parse");
        let x = b64url_encode(raw.as_bytes());
        let recovered = key_material_to_public_key(&x).expect("must decode back to the same key");
        assert_eq!(recovered, raw);
    }
}
