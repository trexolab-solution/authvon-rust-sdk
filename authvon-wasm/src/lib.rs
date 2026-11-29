//! `authvon-wasm` — a thin `wasm-bindgen` wrapper around `authvon-core`.
//!
//! This crate was expanded from the original WASM-safety smoke (`verify_domain_token`,
//! `verify_activation_token`, `check_revocation`, `host_matches`, `version`)
//! to the FULL `authvon-core` verification surface the TypeScript SDK's
//! `policy/` modules will delegate to: JWT/token verification (activation,
//! floating-lease, domain), host-matching, revocation,
//! fingerprinting, clock-skew, and the nonce/attestation primitives
//! (which the native TS SDK doesn't implement at all today). `authvon-core`
//! stays pure (`#![forbid(unsafe_code)]`, no networking/clock/filesystem, no
//! JS-specific types); every JS-facing concern — `#[wasm_bindgen]` exports,
//! `JsValue` conversions, panic-hook wiring — lives ONLY here.
//!
//! Every export that needs "now" takes `now_unix` as an explicit `f64`
//! parameter (a JS `number`, truncated to `i64`) — this crate never reads
//! the system clock, exactly like `authvon-core` itself; the embedding JS
//! supplies "now" (e.g. `Date.now() / 1000`).
//!
//! De-risks the future verifyKit / TS-consolidation path:
//! if the core verifies every real token/list shape and rejects a
//! non-matching host, a wrong nonce, or tampered response data correctly
//! when compiled to `wasm32-unknown-unknown` and loaded from Node
//! (`--target nodejs`) and the browser ESM shape (`--target web`), a JS
//! wrapper can safely embed this core instead of reimplementing
//! verification in TypeScript.

use wasm_bindgen::prelude::*;

use authvon_core::{
    build_device_metadata as core_build_device_metadata,
    compute_fingerprint as core_compute_fingerprint, device_fingerprint as core_device_fingerprint, from_jwks_json, from_raw_b64url,
    from_spki_pem, generate_nonce as core_generate_nonce, host_matches as core_host_matches,
    is_significant as core_is_significant, parse_and_verify, skew_ms as core_skew_ms,
    verify_activation_token as core_verify_activation_token,
    verify_attestation as core_verify_attestation,
    verify_domain_token as core_verify_domain_token,
    verify_floating_lease_token as core_verify_floating_lease_token,
    AuthvonError, DomainVerifyOptions,
    DeviceProbeResult, DomainVerifyResult, FingerprintInput, PublicKey,
};

/// Runs once when the WASM module is instantiated: routes Rust panics to
/// `console.error` (via `console_error_panic_hook`) instead of the opaque
/// "unreachable executed" trap browsers/Node otherwise show. wasm32-only —
/// this crate isn't meaningfully built for native, but the hook itself only
/// makes sense in a JS host.
#[wasm_bindgen(start)]
pub fn init() {
    #[cfg(target_arch = "wasm32")]
    console_error_panic_hook::set_once();
}

/// JS-serializable mirror of [`authvon_core::DomainVerifyResult`].
///
/// The core type deliberately does NOT derive `Serialize` (`authvon-core`
/// has no JS/serde-wasm-bindgen dependency at all) — this crate is the one
/// place allowed to know about `JsValue` shapes, so the mirroring lives here
/// via a plain field-for-field `From` conversion rather than leaning on the
/// core to grow a JS-shaped derive it doesn't otherwise need. Every field
/// the TypeScript SDK's own `DomainVerifyResult` returns (`licensed`,
/// `reason`, `features`, `expiresAt`, `status`) is present here, plus a few
/// extras (`host`, `hosts`, `enforcement`) the Rust core additionally
/// exposes.
#[derive(serde::Serialize)]
struct DomainVerifyResultDto {
    licensed: bool,
    reason: Option<String>,
    host: String,
    hosts: Vec<String>,
    enforcement: String,
    status: Option<String>,
    features: Vec<String>,
    expires_at: Option<String>,
}

impl From<DomainVerifyResult> for DomainVerifyResultDto {
    fn from(r: DomainVerifyResult) -> Self {
        Self {
            licensed: r.licensed,
            reason: r.reason,
            host: r.host,
            hosts: r.hosts,
            enforcement: r.enforcement,
            status: r.status,
            features: r.features,
            expires_at: r.expires_at,
        }
    }
}

/// Wire shape thrown across the wasm boundary on any verify failure:
/// `{ code, message }`, serialized via `serde_wasm_bindgen` to a plain JS
/// object (consistent with every other JsValue this crate produces — see
/// `DomainVerifyResultDto` above — rather than introducing a second
/// conversion idiom just for errors).
///
/// Previously every failure crossed the boundary as a bare
/// `wasm_bindgen::JsError` (a real JS `Error`, but with only a `.message`
/// string — no machine-readable discriminant), so a host app could not branch
/// on "expired -> benign reconnect" vs. "bad signature -> tampering/security
/// incident". `code` alongside `message` (see [`error_code`]) carries that
/// distinction — purely how a failure is *reported* across the wasm/JS
/// boundary.
///
/// Deliberately NOT a real JS `Error` instance (no `instanceof Error`) —
/// `serde_wasm_bindgen::to_value` produces a plain data object, which is
/// enough for the TypeScript SDK's core adapter to read `.code`/`.message` off of
/// and construct a real `AuthvonLicenseError` on the TS side.
#[derive(serde::Serialize)]
struct WasmErrorDto {
    code: String,
    message: String,
}

/// Maps every [`AuthvonError`] variant to a stable, machine-checkable code
/// string that the TypeScript SDK's core adapter reads to construct the matching
/// `AuthvonLicenseError` code — restores the codes the pre-consolidation
/// native TS SDK exposed: `INVALID_SIGNATURE`, `TOKEN_EXPIRED`,
/// `INVALID_TOKEN`, `WRONG_TOKEN_SCOPE`, `TOKEN_NOT_YET_VALID` (the sixth,
/// `FINGERPRINT_MISMATCH`, is a TS-side equality check in the TypeScript SDK's jwt module,
/// never a core error, so it has no variant here). Deliberately an
/// EXHAUSTIVE match (no `_` catch-all): adding a new `AuthvonError` variant
/// without extending this function is now a compile error in this crate,
/// so a future core change can't silently regress back to an
/// undifferentiated code.
fn error_code(err: &AuthvonError) -> String {
    match err {
        AuthvonError::Base64(_) => "INVALID_TOKEN".to_string(),
        AuthvonError::Signature => "INVALID_SIGNATURE".to_string(),
        AuthvonError::Jwks(_) => "INVALID_KEY_MATERIAL".to_string(),
        AuthvonError::KeyLength { .. } => "INVALID_KEY_MATERIAL".to_string(),
        AuthvonError::Jws(_) => "INVALID_TOKEN".to_string(),
        AuthvonError::Json(_) => "INVALID_TOKEN".to_string(),
        AuthvonError::Expired => "TOKEN_EXPIRED".to_string(),
        AuthvonError::NotYetValid => "TOKEN_NOT_YET_VALID".to_string(),
        AuthvonError::InvalidIat => "INVALID_TOKEN".to_string(),
        AuthvonError::ScopeMismatch { .. } => "WRONG_TOKEN_SCOPE".to_string(),
        AuthvonError::IssuerMismatch { .. } => "ISSUER_MISMATCH".to_string(),
        // Already a stable reason-code string (e.g. "DOMAIN_NOT_ALLOWED",
        // "LICENSE_SUSPENDED", "TOKEN_EXPIRED") — see `domain.rs`'s
        // `reason_for_verify_error`/`outcome`, whose `reason` this variant
        // wraps verbatim when `hard_block` enforcement turns a would-be
        // `Ok(DomainVerifyResult{licensed:false,..})` into an `Err` instead.
        AuthvonError::DomainBlocked(reason) => reason.clone(),
        AuthvonError::RevocationSignature => "REVOCATION_LIST_INVALID".to_string(),
        AuthvonError::Network(_) => "NETWORK_ERROR".to_string(),
        AuthvonError::Api { code, .. } => code.clone(),
        AuthvonError::License { code, .. } => code.clone(),
        AuthvonError::Storage(_) => "STORAGE_ERROR".to_string(),
        AuthvonError::Download { code, .. } => code.clone(),
        AuthvonError::Rng(_) => "NONCE_GENERATION_FAILED".to_string(),
        AuthvonError::NonceMismatch => "NONCE_MISMATCH".to_string(),
        AuthvonError::NonceMissing => "NONCE_MISSING".to_string(),
        AuthvonError::AttestationDigestMismatch => "ATTESTATION_DIGEST_MISMATCH".to_string(),
    }
}

/// Converts an [`AuthvonError`] into the `{code, message}` [`WasmErrorDto`]
/// wire shape (see its doc comment) and serializes it to a `JsValue`. Falls
/// back to a bare string `JsValue` in the (practically unreachable, `dto` is
/// two plain `String` fields) case `serde_wasm_bindgen::to_value` itself
/// fails, so a caller still gets a readable message rather than a silent
/// panic.
fn to_js_error(err: AuthvonError) -> JsValue {
    let code = error_code(&err);
    let message = err.to_string();
    let dto = WasmErrorDto { code, message: message.clone() };
    serde_wasm_bindgen::to_value(&dto).unwrap_or_else(|_| JsValue::from_str(&message))
}

/// Wraps a plain string as the same `{code, message}` wire shape — used for
/// the handful of failures this crate itself detects before ever calling
/// into `authvon-core` (e.g. malformed input JSON handed to
/// [`compute_fingerprint`] / [`verify_attestation`], or the practically
/// unreachable `serde_wasm_bindgen::to_value` failure on an already-verified
/// payload), so those surface the same shape as a core [`AuthvonError`]
/// rather than an undifferentiated bare-string throw.
fn js_err(code: &str, message: impl core::fmt::Display) -> JsValue {
    let message = message.to_string();
    let dto = WasmErrorDto { code: code.to_string(), message: message.clone() };
    serde_wasm_bindgen::to_value(&dto).unwrap_or_else(|_| JsValue::from_str(&message))
}

/// Parses `key_material` into an [`authvon_core::PublicKey`], accepting any
/// of the three key shapes `authvon-core::jwks` supports — every verify
/// export below takes this one `key_material: &str` parameter so a JS
/// caller can hand in whichever representation it already has, rather than
/// this crate forcing a single shape:
///
/// - a JWKS JSON document (`{"keys":[...]}`), detected by a leading `{` —
///   parsed via [`from_jwks_json`];
/// - a PEM SPKI public key, detected by a leading `-----BEGIN` — parsed via
///   [`from_spki_pem`];
/// - otherwise, a bare unpadded-base64url-encoded raw 32-byte Ed25519 key
///   (e.g. exactly what the TypeScript SDK's `verifyJwt(token,
///   publicKeyBase64)` already takes as `opts.publicKey`, and what
///   the TypeScript SDK's `DomainVerifyOptions.publicKey` expects) —
///   parsed via [`from_raw_b64url`].
fn resolve_public_key(key_material: &str) -> Result<PublicKey, AuthvonError> {
    let trimmed = key_material.trim();
    if trimmed.starts_with('{') {
        from_jwks_json(trimmed)
    } else if trimmed.starts_with("-----BEGIN") {
        from_spki_pem(trimmed)
    } else {
        from_raw_b64url(trimmed)
    }
}

/// Verifies a Layer-5 domain-bound license token against `host`.
///
/// - `token` — the compact-JWS domain token (scope `activation_domain`).
/// - `key_material` — the server's public key, as a JWKS document, PEM SPKI
///   key, or bare base64url string — see [`resolve_public_key`].
/// - `host` — the origin host to check against the token's `bind.hosts`
///   (e.g. `location.hostname` in a browser embedding).
/// - `enforcement` — optional override (`"degraded"` | `"hard_block"`);
///   `undefined`/`null` defers to the token's own `bind.enforcement`.
/// - `now_unix` — current time, seconds since the Unix epoch (JS `number`,
///   e.g. `Date.now() / 1000`) — this crate never reads the system clock.
/// - `expected_issuer` — optional issuer check;
///   `undefined`/`null`/empty skips it, a mismatch is reason
///   `ISSUER_MISMATCH` (see `authvon_core::check_issuer`).
///
/// Resolves to the serialized [`DomainVerifyResultDto`] (`{licensed,
/// reason, host, hosts, enforcement, status, features, expires_at}`) in
/// `degraded` enforcement (even when `licensed` is `false` — that's the
/// point of degraded mode); rejects with a JS `Error` only for a
/// structurally-invalid key/token or `hard_block` enforcement blocking the
/// request (`AuthvonError::DomainBlocked`).
#[wasm_bindgen]
pub fn verify_domain_token(
    token: &str,
    key_material: &str,
    host: &str,
    enforcement: Option<String>,
    now_unix: f64,
    expected_issuer: Option<String>,
) -> Result<JsValue, JsValue> {
    let public_key = resolve_public_key(key_material).map_err(to_js_error)?;
    let opts = DomainVerifyOptions {
        public_key,
        host: host.to_string(),
        enforcement,
        now_unix: now_unix as i64,
        expected_issuer,
    };
    let result = core_verify_domain_token(token, &opts).map_err(to_js_error)?;
    let dto: DomainVerifyResultDto = result.into();
    serde_wasm_bindgen::to_value(&dto).map_err(|e| js_err("SERIALIZATION_FAILED", e))
}

/// Verifies an offline activation token (compact-JWS, scope
/// `activation_offline`) and resolves to its full decoded payload (`iss`,
/// `sub`, `jti`, `aud`, `exp`, `iat`, `nbf`, `cid`, `wmk`, `pid`, `fpr`,
/// `immut`, `cur`, `pol`, `scope`, plus the optional offline-freshness
/// claims `rev_max_age` / `first_conn_by`, `undefined` when the token
/// carries none) as a plain JS object. Rejects with a JS
/// `Error` on a bad signature, expired/not-yet-valid token, or wrong scope,
/// and — only when `expected_issuer` is a non-empty string — with
/// `ISSUER_MISMATCH` when the token's `iss` differs.
#[wasm_bindgen]
pub fn verify_activation_token(
    token: &str,
    key_material: &str,
    now_unix: f64,
    expected_issuer: Option<String>,
) -> Result<JsValue, JsValue> {
    let public_key = resolve_public_key(key_material).map_err(to_js_error)?;
    let payload = core_verify_activation_token(
        token,
        &public_key,
        now_unix as i64,
        expected_issuer.as_deref(),
    )
    .map_err(to_js_error)?;
    serde_wasm_bindgen::to_value(&payload).map_err(|e| js_err("SERIALIZATION_FAILED", e))
}

/// Applies the offline freshness rule — see
/// `authvon_core::check_offline_freshness`. Pass the activation token's
/// `rev_max_age` / `first_conn_by` claims, the unix-seconds time of the
/// newest successful revocation-list fetch, and the current unix time;
/// `undefined`/`null` means absent (no check / never fetched). Returns
/// nothing when the device may validate offline, and throws the structured
/// `{code, message}` error with code `FIRST_CONNECTION_REQUIRED` or
/// `REVOCATION_LIST_STALE` otherwise.
#[wasm_bindgen]
pub fn check_offline_freshness(
    rev_max_age: Option<f64>,
    first_conn_by: Option<f64>,
    fetched_at: Option<f64>,
    now_unix: f64,
) -> Result<(), JsValue> {
    authvon_core::check_offline_freshness(
        rev_max_age.map(|v| v as i64),
        first_conn_by.map(|v| v as i64),
        fetched_at.map(|v| v as i64),
        now_unix as i64,
    )
    .map_err(to_js_error)
}

/// Applies the clock rollback rule — see
/// `authvon_core::check_clock_rollback`. Pass the stored high-water mark
/// (`undefined`/`null` = none yet) and the current unix time. Returns nothing
/// when the clock is acceptable, and throws the structured `{code, message}`
/// error with code `CLOCK_ROLLED_BACK` otherwise.
#[wasm_bindgen]
pub fn check_clock_rollback(high_water: Option<f64>, now_unix: f64) -> Result<(), JsValue> {
    authvon_core::check_clock_rollback(high_water.map(|v| v as i64), now_unix as i64)
        .map_err(to_js_error)
}

/// Verifies a floating-lease offline token (compact-JWS, scope
/// `floating_offline`) and resolves to its full decoded payload (`iss`,
/// `sub`, `jti`, `aud`, `exp`, `iat`, `cid`, `wmk`, `pid`, `pol`, `feat`,
/// `scope` — note there is no `nbf` claim on this token type). Rejects with
/// a JS `Error` on a bad signature, expired token, or wrong scope, and — only
/// when `expected_issuer` is a non-empty string — with `ISSUER_MISMATCH` when
/// the token's `iss` differs.
#[wasm_bindgen]
pub fn verify_floating_lease_token(
    token: &str,
    key_material: &str,
    now_unix: f64,
    expected_issuer: Option<String>,
) -> Result<JsValue, JsValue> {
    let public_key = resolve_public_key(key_material).map_err(to_js_error)?;
    let payload = core_verify_floating_lease_token(
        token,
        &public_key,
        now_unix as i64,
        expected_issuer.as_deref(),
    )
    .map_err(to_js_error)?;
    serde_wasm_bindgen::to_value(&payload).map_err(|e| js_err("SERIALIZATION_FAILED", e))
}

/// Parses + Ed25519-signature-verifies a revocation-list document
/// (`{published_at, revoked, signature}`) against `key_material`, then
/// checks whether `license_id` appears in it. Rejects with a JS `Error` if
/// the list's signature doesn't verify (a tampered or malformed list) — a
/// caller never gets a silent `false` out of a list it can't trust.
#[wasm_bindgen]
pub fn check_revocation(
    revocation_json: &str,
    key_material: &str,
    license_id: &str,
) -> Result<bool, JsValue> {
    let public_key = resolve_public_key(key_material).map_err(to_js_error)?;
    let list = parse_and_verify(revocation_json, &public_key).map_err(to_js_error)?;
    Ok(list.is_revoked(license_id))
}

/// Checks whether `host` is allowed by a license's `bind.hosts` allow-list
/// (exact match, `*.`-single-level wildcard, or loopback when
/// `allow_localhost` is set). Pure, synchronous, infallible — see
/// [`authvon_core::host_matches`].
#[wasm_bindgen]
pub fn host_matches(host: &str, hosts: Vec<String>, allow_localhost: bool) -> bool {
    core_host_matches(host, &hosts, allow_localhost)
}

/// Computes the canonical SHA-256 license fingerprint (lowercase hex) for
/// `input_json` — a JSON-serialized [`FingerprintInput`] (`id`,
/// `product_id`, `policy_id`, `customer_external_id`, `created_at`,
/// `initial_expires_at`, `initial_max_activations`, `initial_features`).
/// Byte-identical to `computeFingerprint`
/// (the TypeScript SDK's fingerprint module). Rejects with a JS `Error` if
/// `input_json` doesn't parse into the expected shape — see
/// [`authvon_core::compute_fingerprint`].
#[wasm_bindgen]
pub fn compute_fingerprint(input_json: &str) -> Result<String, JsValue> {
    let input: FingerprintInput = serde_json::from_str(input_json)
        .map_err(|e| js_err("INVALID_INPUT", format!("invalid FingerprintInput JSON: {e}")))?;
    Ok(core_compute_fingerprint(&input))
}

/// SHA-256 device fingerprint — see [`authvon_core::device_fingerprint`].
#[wasm_bindgen]
pub fn device_fingerprint(machine_id: &str, product_id: &str) -> String {
    core_device_fingerprint(machine_id, product_id)
}

/// The `deviceMetadata` object for `probe_json` (a [`DeviceProbeResult`] as camelCase JSON),
/// returned as JSON text — see [`authvon_core::build_device_metadata`].
#[wasm_bindgen]
pub fn build_device_metadata(product_id: &str, probe_json: &str) -> Result<String, JsValue> {
    let probe = DeviceProbeResult::from_json(probe_json)
        .map_err(|e| js_err("INVALID_INPUT", format!("invalid DeviceProbeResult JSON: {e}")))?;
    Ok(core_build_device_metadata(product_id, &probe).to_string())
}

/// Computes the clock-skew drift between a server-reported epoch and the
/// caller's local epoch, both in milliseconds: `local_epoch_ms -
/// server_epoch_ms` (positive means the local clock is ahead of the
/// server). Mirrors `ClockSkewDetector.record`'s `drift` computation in
/// the TypeScript SDK's clock-skew module — see
/// [`authvon_core::skew_ms`]. Pure, synchronous, infallible.
#[wasm_bindgen]
pub fn clock_skew_ms(server_epoch_ms: f64, local_epoch_ms: f64) -> f64 {
    core_skew_ms(server_epoch_ms as i64, local_epoch_ms as i64) as f64
}

/// `true` iff `skew_ms`'s absolute value exceeds the 5-minute significance
/// threshold — mirrors `Math.abs(drift) > SKEW_WARNING_THRESHOLD_MS` in
/// the TypeScript SDK's clock-skew module. See [`authvon_core::is_significant`].
#[wasm_bindgen]
pub fn clock_skew_is_significant(skew_ms: f64) -> bool {
    core_is_significant(skew_ms as i64)
}

/// Verifies a response-attestation JWS: signature +
/// scope (`response_attestation`) + time claims, the echoed `nonce` (when
/// `sent_nonce` is supplied), and the `rdg` (response digest) against the
/// actual response `data` the caller received.
///
/// - `attestation_jws` — the compact-JWS attestation from the API
///   envelope's top-level `attestation` field.
/// - `key_material` — see [`resolve_public_key`].
/// - `data_json` — the response envelope's `data` value, as the EXACT JSON
///   text the caller received (not a re-serialization of a typed struct) —
///   this is parsed into a `serde_json::Value` and hashed via
///   `authvon-core`'s canonical-JSON digest, which is only guaranteed
///   byte-identical to the server's own `canonicalStringify` when it
///   recurses over the actual received JSON tree.
/// - `sent_nonce` — the nonce this request sent (from
///   [`generate_nonce`]), or `undefined`/`null` if the request didn't send
///   one; a mismatch throws.
/// - `now_unix` — current time, seconds since the Unix epoch — this crate
///   never reads the system clock.
/// - `expected_issuer` — optional issuer check;
///   `undefined`/`null`/empty skips it, a mismatch throws `ISSUER_MISMATCH`.
///
/// Resolves to the verified `iat` (seconds since the Unix epoch, as a JS
/// number) on success; rejects with a JS `Error` on a bad
/// signature, expired/wrong-scope token, nonce mismatch
/// (`AuthvonError::NonceMismatch`), or tampered/mismatched `data`
/// (`AuthvonError::AttestationDigestMismatch`).
#[wasm_bindgen]
pub fn verify_attestation(
    attestation_jws: &str,
    key_material: &str,
    data_json: &str,
    sent_nonce: Option<String>,
    now_unix: f64,
    expected_issuer: Option<String>,
) -> Result<f64, JsValue> {
    let public_key = resolve_public_key(key_material).map_err(to_js_error)?;
    let data: serde_json::Value =
        serde_json::from_str(data_json).map_err(|e| js_err("INVALID_INPUT", format!("invalid data JSON: {e}")))?;
    core_verify_attestation(
        attestation_jws,
        &public_key,
        &data,
        sent_nonce.as_deref(),
        now_unix as i64,
        expected_issuer.as_deref(),
    )
    .map(|iat| iat as f64)
    .map_err(to_js_error)
}

/// Generates a fresh anti-replay nonce (16 CSPRNG bytes, unpadded
/// base64url-encoded) — see [`authvon_core::generate_nonce`]. Call once per
/// online request that wants replay protection;
/// send the result as the request's `nonce` field and hold onto it to pass
/// as `sent_nonce` to [`verify_attestation`] once the response comes back.
/// Rejects with a JS `Error` only if the underlying CSPRNG source fails
/// (`AuthvonError::Rng`) — should not happen on any supported browser/Node
/// target.
#[wasm_bindgen]
pub fn generate_nonce() -> Result<String, JsValue> {
    core_generate_nonce().map_err(to_js_error)
}

/// Returns the `authvon-core` crate version this WASM build was compiled
/// against (`CARGO_PKG_VERSION`) — useful for a JS host to log/assert which
/// core version it loaded.
#[wasm_bindgen]
pub fn version() -> String {
    authvon_core::version().to_string()
}
