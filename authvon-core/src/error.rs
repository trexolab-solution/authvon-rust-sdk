//! Typed error model (`thiserror`) shared across every verification module,
//! mapping cleanly to JS/Java/Python exceptions in language wrappers.
//!
//! One public error type for the whole crate: request builders, response
//! parsers and the typed error model sit on top of the crypto + JWKS parsing.
//! [`AuthvonError`] covers both the crypto/claim-verification failures
//! and the transport/API-classification variants a response
//! parser needs ([`AuthvonError::Network`], [`AuthvonError::Api`],
//! [`AuthvonError::License`], [`AuthvonError::Storage`],
//! [`AuthvonError::Download`]). The transport variants deliberately mirror
//! the TypeScript SDK's exception hierarchy
//! (`AuthvonNetworkError`/`AuthvonAPIError`/`AuthvonLicenseError`/
//! `AuthvonStorageError`/`AuthvonDownloadError`) field-for-field so a future
//! FFI/WASM boundary can map each variant to the idiomatic exception type in
//! JS/Java/Python without re-deriving the classification
//! logic per language.

use thiserror::Error;

/// The single public error type for `authvon-core` — every fallible
/// function in this crate (crypto/claim verification *and*
/// response-envelope parsing) returns `Result<_, AuthvonError>`.
///
/// Note: this type derives `PartialEq` but not `Eq` — the `details` payload
/// on the transport variants is a `serde_json::Value`, which itself only
/// implements `PartialEq` (its `Number` variant can hold a non-totally-ordered
/// `f64`), so `Eq` cannot be derived transitively. `PartialEq` alone is
/// enough for `assert_eq!` in tests.
#[derive(Debug, Error, PartialEq)]
pub enum AuthvonError {
    /// Input was not valid unpadded base64url.
    #[error("invalid base64url: {0}")]
    Base64(String),

    /// Ed25519 signature verification failed (bad signature, or a
    /// malformed public key / signature that could not even be parsed).
    #[error("Ed25519 signature verification failed")]
    Signature,

    /// A JWKS document was malformed or did not describe a supported
    /// (OKP / Ed25519) key.
    #[error("invalid JWKS: {0}")]
    Jwks(String),

    /// A decoded key (from JWKS `x`, a bare base64url string, or a PEM SPKI
    /// body) was not exactly the expected number of bytes.
    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    KeyLength { expected: usize, actual: usize },

    /// A compact-JWS token was structurally invalid: not exactly 3
    /// dot-separated parts, or an unsupported/missing `alg` in the header.
    #[error("invalid compact-JWS: {0}")]
    Jws(String),

    /// A base64url-decoded header or payload segment did not parse as the
    /// expected JSON shape.
    #[error("invalid JSON: {0}")]
    Json(String),

    /// The token's `exp` claim is at or before the caller-supplied
    /// `now_unix` — the token has expired.
    #[error("token has expired")]
    Expired,

    /// The token's `nbf` claim is in the future relative to the
    /// caller-supplied `now_unix` — the token is not yet valid.
    #[error("token is not yet valid (nbf is in the future)")]
    NotYetValid,

    /// The token's `iat` claim is implausibly far in the future relative to
    /// `now_unix` (beyond [`crate::jwt::IAT_SKEW_TOLERANCE_SECS`]) — this
    /// closes a gap the TS SDK has today (it never checks `iat` at all).
    #[error("token iat is implausibly far in the future")]
    InvalidIat,

    /// The token's `scope` claim did not match the scope the caller
    /// expected for this token type (e.g. an `activation_domain` token
    /// presented where `activation_offline` was required).
    #[error("scope mismatch: expected {expected:?}, got {actual:?}")]
    ScopeMismatch { expected: String, actual: String },

    /// The token's `iss` claim is not the issuer the caller said it expects
    /// (see [`crate::jwt::check_issuer`]). Code
    /// `ISSUER_MISMATCH`: the token comes from another server, or the server's
    /// `WRAPPER_URL` (the issuer it signs with) is not the origin the app was
    /// configured with. Only raised when an expected issuer was given, and only
    /// after the signature, time claims and scope have passed.
    #[error("issuer mismatch: expected {expected:?}, got {found:?}")]
    IssuerMismatch { expected: String, found: String },

    /// Domain (Layer-5) verification failed under `"hard_block"`
    /// enforcement (see [`crate::domain::verify_domain_token`]). Under the
    /// default `"degraded"` enforcement the very same failure instead
    /// yields `Ok(DomainVerifyResult { licensed: false, .. })` — this
    /// variant only surfaces when the effective enforcement mode (caller
    /// override > the token's own `bind.enforcement` > `"degraded"`) is
    /// `"hard_block"`. The string is the same `reason` code that would have
    /// been returned in `degraded` mode, e.g. `"DOMAIN_NOT_ALLOWED"`,
    /// `"LICENSE_SUSPENDED"`, `"TOKEN_EXPIRED"`, `"WRONG_TOKEN_SCOPE"`.
    #[error("domain access blocked: {0}")]
    DomainBlocked(String),

    /// A revocation-list document (`{published_at, revoked, signature}`)
    /// failed signature verification: either the base64url `signature`
    /// field itself was malformed, or the Ed25519 signature did not match
    /// the byte-exact re-serialization of `{published_at, revoked}` (e.g.
    /// because `published_at` or an entry was tampered with after signing).
    /// This is the check that closes the SDK's former "trust HTTPS, skip
    /// crypto" gap for revocation lists.
    #[error("revocation-list signature verification failed")]
    RevocationSignature,

    // ── Transport / API classification ──────────────────
    // These variants are produced by `crate::response::parse_api_response`
    // and consumed by the `authvon` SDK crate's HTTP
    // transport — `authvon-core` itself performs no networking, but the
    // classification of *what kind* of failure a fetched response
    // represents is pure and belongs here, mirroring
    // the TypeScript SDK's errors module + the TypeScript SDK's error-mapper module exactly
    // so a wrapper only has to translate one flat variant set.
    /// A network-transport-level failure (timeout, DNS, connection reset,
    /// TLS handshake, aborted request, …). Mirrors
    /// the TypeScript SDK's `AuthvonNetworkError` — the crate that actually
    /// performs I/O (the `authvon` SDK) is expected to stringify its
    /// underlying transport error into `message` when constructing this
    /// variant, since `authvon-core` has no networking types of its own to
    /// hold as a typed `#[source]`.
    #[error("network request failed: {0}")]
    Network(String),

    /// A `/v1` request failed with a server error `code` that is *not* one
    /// of the license/validation codes classified as
    /// [`AuthvonError::License`] — e.g. `VALIDATION_ERROR`, `UNAUTHORIZED`,
    /// `FORBIDDEN`, `NOT_FOUND`, `INTERNAL_ERROR`, or any code this crate
    /// doesn't recognize yet. Mirrors the TypeScript SDK's
    /// `AuthvonAPIError`, which additionally carries the HTTP `status`
    /// alongside `code`/`message`/`details` (unlike
    /// [`AuthvonError::License`], which never needs `status` — see that
    /// variant's docs).
    #[error("API error {status} {code}: {message}")]
    Api {
        code: String,
        message: String,
        status: u16,
        details: Option<serde_json::Value>,
    },

    /// A `/v1` request failed with a server error `code` that describes a
    /// license/entitlement problem rather than a generic API failure — the
    /// exact set classified by the TypeScript SDK's
    /// `LICENSE_ERROR_CODES`: `LICENSE_REVOKED`, `LICENSE_SUSPENDED`,
    /// `LICENSE_EXPIRED`, `LICENSE_NOT_FOUND`, `ACTIVATION_LIMIT_REACHED`,
    /// `USER_SCOPE_MISMATCH`, `FINGERPRINT_MISMATCH`,
    /// `STALE_REVOCATION_LIST`. Mirrors the TypeScript SDK's
    /// `AuthvonLicenseError`, which (like this variant) intentionally omits
    /// an HTTP `status` — the TS class never carries one either, since a
    /// license error is meaningful independent of the transport that
    /// delivered it (e.g. it's also the shape offline/JWT-based validation
    /// failures use).
    #[error("license error {code}: {message}")]
    License {
        code: String,
        message: String,
        details: Option<serde_json::Value>,
    },

    /// A local storage-adapter failure (cache file read/write, permissions,
    /// corrupt cached JSON, …). Mirrors the TypeScript SDK's
    /// `AuthvonStorageError`; like [`AuthvonError::Network`], the
    /// underlying cause is stringified into the message by the crate that
    /// actually owns storage I/O (the `authvon` SDK), since `authvon-core`
    /// has no storage types of its own.
    #[error("storage error: {0}")]
    Storage(String),

    /// An artifact-download failure (SHA-256 mismatch after streaming,
    /// download-url request failure, range/resume error, …). Mirrors
    /// the TypeScript SDK's `AuthvonDownloadError`, which — like
    /// [`AuthvonError::License`] — carries a `code` rather than an HTTP
    /// `status` (its failures aren't always transport-level; a SHA-256
    /// mismatch is detected entirely client-side after a *successful*
    /// download).
    #[error("download error {code}: {message}")]
    Download {
        code: String,
        message: String,
        details: Option<serde_json::Value>,
    },

    // ── Anti-replay nonce ──────
    /// The underlying CSPRNG failed while generating a nonce (see
    /// [`crate::nonce::generate_nonce`]) — should not happen on any
    /// supported native or `wasm32` (`wasm_js` feature) target, but
    /// `getrandom` is fallible in principle (e.g. an unsupported/exotic
    /// target), so this crate surfaces it as a typed error rather than
    /// panicking. The string is the stringified `getrandom::Error`.
    #[error("nonce generation failed: {0}")]
    Rng(String),

    /// [`crate::nonce::verify_echoed_nonce`] / [`crate::nonce::require_echoed_nonce`]:
    /// the server echoed a nonce back, but it does not match the nonce this
    /// request sent — the signature of a replayed or stale cached response.
    #[error("echoed nonce does not match the nonce sent with the request")]
    NonceMismatch,

    /// [`crate::nonce::require_echoed_nonce`] only: the response did not
    /// echo a nonce at all. With an older server this is simply "the server
    /// doesn't echo yet" (expected, not a security failure) — a transport
    /// still targeting an older server should use the tolerant
    /// [`crate::nonce::verify_echoed_nonce`] instead, which returns `Ok(())`
    /// for a missing echo. Once every response is
    /// expected to carry the echo, this variant is what a transport that
    /// has switched to [`crate::nonce::require_echoed_nonce`] will see if
    /// the server (or an on-path attacker) drops the echo.
    #[error("response did not echo the expected nonce")]
    NonceMissing,

    // ── Response attestation ─────────────
    /// [`crate::attestation::verify_attestation`]: the attestation's `rdg`
    /// claim did not match `base64url(SHA-256(canonical_json(data)))`
    /// recomputed from the `data` the caller actually received — either the
    /// response body was tampered with in transit, or the attestation was
    /// replayed onto a different response than the one it was originally
    /// signed for (`rdg` binds the attestation to one
    /// specific `data` value).
    #[error("attestation rdg does not match the recomputed digest of the response data")]
    AttestationDigestMismatch,
}

/// Convenience alias for `Result<T, authvon_core::error::AuthvonError>`.
pub type Result<T> = core::result::Result<T, AuthvonError>;
