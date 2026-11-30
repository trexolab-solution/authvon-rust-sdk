//! The async `AuthvonClient`.
//!
//! Ports the request/response methods, local caching, and offline-fallback
//! logic of `AuthvonClient` in the TypeScript SDK's client module. Each method
//! here builds a pure [`authvon_core::request`] [`RequestSpec`], executes it
//! via [`HttpTransport`], and hands the raw `(status, body)` to
//! [`authvon_core::parse_api_response`] — every signature check (Ed25519,
//! compact-JWS, revocation-list) is delegated to `authvon-core`; this module
//! never re-implements any of it.
//!
//! **The background machinery**: a
//! [`crate::heartbeat::HeartbeatScheduler`] for floating leases (started by
//! [`AuthvonClient::acquire_seat`] for online leases, stopped by
//! [`AuthvonClient::release_seat`]/[`AuthvonClient::stop`]), a
//! [`crate::usage_queue::UsageQueue`] for batched metered-usage reporting
//! ([`AuthvonClient::report_usage`]/[`AuthvonClient::flush_usage`]/
//! [`AuthvonClient::get_usage`]), and a background revocation-list poller
//! started by [`AuthvonClient::start`] and stopped by
//! [`AuthvonClient::stop`].
//!
//! **Update and download:** [`AuthvonClient::check_for_update`] and
//! [`AuthvonClient::download_artifact`] — the update-check +
//! streaming-download surface, delegating all the download/hashing/resume
//! logic to [`crate::download`] (this module only builds the two
//! `RequestSpec`s and hands off).
//!
//! **Shared state, not a shared client**: rather than requiring the whole
//! `AuthvonClient` to be wrapped in `Arc` so background tasks can outlive a
//! single `&self` call (a much larger, invasive API change), only the
//! specific pieces of state a background task needs are `Arc`-wrapped
//! individually (`transport`, `storage`, `license_id`, `revocation_cache`,
//! and `public_keys`, so [`crate::usage_queue`]'s background
//! flush loop can verify a usage-report response's attestation without
//! holding a whole client). Three free functions, [`resolve_license_id`],
//! [`resolve_public_keys`], and [`fetch_and_cache_revocation_list`], take
//! these `Arc`-derived references as plain parameters (`&HttpTransport`,
//! `&dyn StorageAdapter`, `&Mutex<...>>`) via ordinary deref coercion — so
//! they're callable both from `&self` instance methods (passing
//! `&self.transport`, etc.) and from `'static` spawned tasks (passing cloned
//! `Arc`s). Only [`AuthvonClient::register_exit_cleanup`] needs
//! `self: &Arc<Self>`, since it alone needs to call back into full client
//! methods (`flush_usage`/`release_seat`) from a `'static` signal-handling
//! task.
//!
//! **Strict nonce + response-attestation
//! verification** to the 4 online exchanges — `activate`,
//! `validate_online`, `acquire_seat` here, plus the usage-flush POST in
//! [`crate::usage_queue`]. Each generates a fresh
//! [`authvon_core::generate_nonce`] nonce, sends it on the request, and
//! parses the response via [`crate::attest::parse_attested_with_keys`] instead of the
//! plain [`parse_api_response`] — every other (non-attested) call in this
//! file is unchanged. See [`crate::attest`]'s module docs for the exact
//! verification contract, including why `validate`'s existing
//! any-error-falls-back-to-offline wrapper (just above) already satisfies
//! the validate-only offline-fallback exception with no further
//! special-casing needed here.
//!
//! **Cache keys** mirror the TypeScript SDK's constants exactly (`"activation"`,
//! `"last-validation"`, `"lease"`, `"license-id"`), plus one new key this
//! crate adds — `"revocation-list"` — since `authvon-core`'s
//! [`verify_offline_activation`] can optionally reject a revoked license,
//! and [`AuthvonClient::validate_offline`] needs a cached list to check
//! against without ever touching the network.
//!
//! **Clock ownership**: `authvon-core` never reads the system clock — every
//! verification function takes an injected `now_unix`. This module is the
//! one place in the whole `authvon` crate (and the whole workspace) that
//! calls [`std::time::SystemTime::now`] — see [`now_unix`].
//!
//! **Offline results carry `code: ValidationCode::OfflineValid`** (`"OFFLINE_VALID"`),
//! exactly as the TypeScript SDK's `validateOffline` returns `code: "OFFLINE_VALID"`, and no
//! `meta`.
//!
//! **`validate_offline` never touches the network — deliberately unlike
//! the TypeScript SDK's client module.** The TS `validateOffline()` calls `ensurePublicKeys()`,
//! which fetches `/v1/.well-known/jwks.json` if it isn't cached yet. This
//! task's brief is explicit that the Rust offline path must not: if no
//! public key set has been memoized (via `ClientConfig::public_key` or a
//! prior [`AuthvonClient::ensure_public_keys`] call), offline validation
//! fails with `NO_PUBLIC_KEY` rather than reaching out. Rotation-era
//! addition: when a set *is* memoized, every key in it is tried (the
//! activation token's own `kid`, if any, tried first) via
//! [`crate::attest::verify_with_keys`] — still no network fallback.
//!
//! **`activate`'s offline token**: the TypeScript SDK's `activate()` reads a
//! top-level `activationToken` field *sibling to* `data` in the raw response
//! body (`{ success: true, data: Activation, activationToken?: string }`) —
//! not part of the [`Activation`] wire DTO itself. [`AuthvonClient::activate`]
//! mirrors this exactly via [`sniff_sibling_string_field`], so a future
//! server change that starts populating it is picked up for free without a
//! wire-DTO change in `authvon-core`.
//!
//! **`release_seat` is a silent no-op with no cached lease** — mirroring
//! the TypeScript SDK's `releaseSeat()`'s `if (!cached) return;`, not an error.
//!
//! **`transfer_to`'s fallback fingerprint lookup is lenient.** the TypeScript SDK's
//! `transferTo()` wraps only the cached-fingerprint `JSON.parse` in a local
//! try/catch that falls through to a `NO_ACTIVATION` error on failure,
//! distinct from every other method's error handling. [`AuthvonClient::load_cached_activation_lenient`]
//! mirrors that: it swallows both a storage read failure and a JSON parse
//! failure, returning `None` either way, and is used *only* by
//! [`AuthvonClient::transfer_to`]'s auto-resolution fallback — every other
//! call site uses the strict [`AuthvonClient::load_cached_activation`],
//! which propagates errors via `?`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use authvon_core::request::{self, HttpMethod, RequestSpec};
use authvon_core::wire::{
    AcquireSeatRequest, ApiResponse, ActivateRequest, Activation, DeactivateResult, DownloadUrl,
    DownloadUrlRequest, LatestArtifactResult, LeaseResult, LicenseSummary, MeterState,
    ReleaseRequest, ReleaseResult, TransferRequest, TransferResult, UsageReportResult,
    ValidateRequest, ValidationCode, ValidationResult,
};
use authvon_core::crypto::b64url_encode;
use authvon_core::{
    check_clock_rollback, check_offline_freshness, from_raw_b64url, from_spki_pem, generate_nonce, parse_and_verify,
    parse_api_response, skew_ms, verify_offline_activation, AuthvonError, RevocationList,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::attest::{self, JwksKey};
use crate::config::ClientConfig;
use crate::device::{resolve_identity, DeviceIdentity, HostProbe, SystemProbe};
use crate::download::{self, DownloadOptions, DownloadResult};
use crate::heartbeat::{HeartbeatScheduler, HeartbeatSender};
use crate::storage::{resolve_storage, StorageAdapter};
use crate::transport::{HttpResponse, HttpTransport};
use crate::usage_queue::{UsageQueue, UsageSender};

/// Storage keys — mirror the TypeScript SDK's `ACTIVATION_KEY`/`LAST_VALIDATION_KEY`/
/// `LEASE_KEY`/license-id caching exactly, plus `REVOCATION_LIST_KEY` (new —
/// see the module docs). `pub(crate)` (rather than private) where
/// [`crate::usage_queue`] needs to read the same cache
/// ([`ACTIVATION_KEY`]/[`LICENSE_ID_KEY`]) this module owns.
pub(crate) const ACTIVATION_KEY: &str = "activation";
const LAST_VALIDATION_KEY: &str = "last-validation";
const LEASE_KEY: &str = "lease";
pub(crate) const LICENSE_ID_KEY: &str = "license-id";
const PRODUCT_ID_KEY: &str = "product-id";
const REVOCATION_LIST_KEY: &str = "revocation-list";
/// Skew-corrected unix seconds (decimal string) of the newest revocation list
/// fetched over the network **and** signature-verified. Written
/// only by [`fetch_and_cache_revocation_list`]; a failed fetch, a rejected
/// signature, re-reading the cached list or an online validate never write
/// it. Read by [`AuthvonClient::validate_offline`]'s freshness check.
pub(crate) const REVOCATION_FETCHED_AT_KEY: &str = "revocation-fetched-at";

/// Storage key of the clock high-water mark: the
/// latest trustworthy "now" this install has seen, unix seconds. Replaced with
/// the skew-corrected time after each verified online exchange, only ever moved
/// forward by an offline pass, and compared with the clock by
/// [`AuthvonClient::validate_offline`]. Never fails or changes a validate result.
pub(crate) const CLOCK_HIGH_WATER_KEY: &str = "clock-high-water";

/// The current unix timestamp (seconds since the epoch) — the one place in
/// this crate that reads the system clock (see the module docs' "Clock
/// ownership" section). Every `authvon-core` verification call in this file
/// gets its `now_unix` from here.
pub(crate) fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// The current unix timestamp in **milliseconds** — a sibling of
/// [`now_unix`] (same clock read, same "one place in the crate" invariant),
/// so [`crate::usage_queue`] can stamp each buffered usage
/// event's `reportedAt` as an ISO-8601 string (mirrors the TypeScript SDK's
/// `new Date().toISOString()`) without introducing a second clock source.
pub(crate) fn now_unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

/// [`now_unix`] corrected by the MEMOIZED
/// clock skew in `skew_cache` — the `now_unix` every attested exchange
/// (`activate`/`validate`/`acquire_seat`/the usage flush) must pass to
/// [`crate::attest::parse_attested_with_keys`] instead of a raw, uncorrected
/// [`now_unix`] call.
///
/// [`skew_ms`] (from `authvon-core`, already used below in
/// [`update_clock_skew`]) is defined as *local minus server*, in
/// milliseconds: positive means the local clock is running fast (ahead of
/// the server's). So a local clock reading of `now_unix()` overshoots the
/// server's own notion of "now" by exactly that amount, which is why it's
/// subtracted back out here rather than added.
///
/// Concretely: a client whose clock is fast by 200s has `skew_cache` at
/// `+200_000`. A signed attestation's short-lived `exp` was computed from
/// the server's (correct) clock. Without this correction, this client's
/// `now_unix()` used to verify that `exp` is *also* 200s ahead of reality,
/// so it looks 200s closer to (or past) expiry than it really is — exactly
/// the "clock fast by >120s fails all attested exchanges" failure mode this
/// fix closes (on top of the core's own 120s leeway, for skew beyond that).
///
/// Callers MUST compute this from the skew memoized BEFORE this exchange
/// (i.e. measured from a PRIOR response), never from the response
/// currently being verified — see [`update_clock_skew`]'s docs for why.
pub(crate) fn corrected_now_unix(skew_cache: &Mutex<i64>) -> i64 {
    let skew = *skew_cache.lock().expect("clock_skew_ms mutex poisoned");
    now_unix() - skew / 1000
}

/// Updates `skew_cache` (see [`corrected_now_unix`]) from `response`'s
/// `Date` header, if present and parseable — a no-op otherwise. Mirrors the
/// skew-measurement `validate_online` already performed before attestation was added (via
/// [`skew_ms`]), just extracted as a free function (like
/// [`resolve_public_keys`]/[`resolve_license_id`]) so
/// [`crate::usage_queue`]'s flush path can share the identical update logic
/// through its own `Arc` clone of the same cache.
///
/// Callers MUST call this AFTER successfully verifying `response`'s
/// attestation, not before — [`corrected_now_unix`] for the CURRENT
/// exchange must only ever see the skew memoized from an EARLIER, already
/// -verified response. Updating from the current response's own `Date`
/// header before using it to verify that same response would let a
/// replayed or on-path-tampered response manipulate its own effective `exp`
/// leeway. The value written here is only ever read as the prior skew by
/// the *next* attested call.
pub(crate) fn update_clock_skew(skew_cache: &Mutex<i64>, response: &HttpResponse) {
    if let Some(date_header) = response.server_date_header() {
        if let Some(server_ms) = parse_http_date_to_epoch_ms(date_header) {
            let skew = skew_ms(server_ms, now_unix() * 1000);
            *skew_cache.lock().expect("clock_skew_ms mutex poisoned") = skew;
        }
    }
}

/// Parses an HTTP `Date` response header (RFC 7231 IMF-fixdate, e.g.
/// `"Tue, 07 Jul 2026 12:00:00 GMT"` — the only format the header is ever
/// sent in, and the only one this parses) into milliseconds since the Unix
/// epoch. Returns `None` on anything that doesn't match, rather than
/// panicking or erroring — a caller that can't parse the header simply
/// skips the clock-skew update for that response.
///
/// Hand-rolled rather than pulling in a date/time crate: this is the only
/// place in the `authvon` crate that would need one, and the format is
/// fixed and narrow enough that a small closed-form date→epoch-days
/// conversion (Howard Hinnant's `days_from_civil`,
/// <http://howardhinnant.github.io/date_algorithms.html>) is simpler than a
/// new dependency.
fn parse_http_date_to_epoch_ms(value: &str) -> Option<i64> {
    let parts: Vec<&str> = value.split_whitespace().collect();
    // ["Tue,", "07", "Jul", "2026", "12:00:00", "GMT"]
    if parts.len() != 6 || parts[5] != "GMT" {
        return None;
    }
    let day: i64 = parts[1].parse().ok()?;
    let month = month_number(parts[2])?;
    let year: i64 = parts[3].parse().ok()?;

    let time: Vec<&str> = parts[4].split(':').collect();
    let [hour_str, minute_str, second_str] = time.as_slice() else {
        return None;
    };
    let hour: i64 = hour_str.parse().ok()?;
    let minute: i64 = minute_str.parse().ok()?;
    let second: i64 = second_str.parse().ok()?;

    let days = days_since_epoch(year, month, day)?;
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second;
    Some(seconds * 1000)
}

fn month_number(name: &str) -> Option<i64> {
    Some(match name {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    })
}

/// Days since the Unix epoch (1970-01-01) for a proleptic-Gregorian
/// `(year, month, day)` — Howard Hinnant's `days_from_civil` closed-form
/// algorithm, reproduced verbatim (see [`parse_http_date_to_epoch_ms`]'s
/// doc comment for why this is hand-rolled instead of a dependency). Valid
/// for any real HTTP `Date` header a server would ever send; not intended
/// as a general-purpose calendar library.
fn days_since_epoch(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let year_of_era = y - era * 400; // [0, 399]
    let month_of_year = (month + 9) % 12; // [0, 11]: Mar=0 .. Feb=11
    let day_of_year = (153 * month_of_year + 2) / 5 + day - 1; // [0, 365]
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year; // [0, 146096]
    Some(era * 146_097 + day_of_era - 719_468)
}

/// Returns the cached activation JSON with `token` replaced by the offline
/// token a VALID validate returned, or `None` when nothing should change
/// (result not valid, no token, or the cached entry is not a JSON object).
pub(crate) fn merge_offline_token(cached_activation_json: &str, result: &ValidationResult) -> Option<String> {
    if !result.valid {
        return None;
    }
    let token = result.offline_token.as_ref()?;
    let mut value: Value = serde_json::from_str(cached_activation_json).ok()?;
    value
        .as_object_mut()?
        .insert("token".to_string(), Value::String(token.clone()));
    serde_json::to_string(&value).ok()
}

/// Returns the cached activation JSON with `deviceFingerprint` replaced by
/// `fingerprint` (and `deviceMetadata` by `metadata`, when given) — the
/// client side of a server re-baseline. `None` when the cached
/// entry is not a JSON object.
fn rebaseline_cached_activation(
    cached_activation_json: &str,
    fingerprint: &str,
    metadata: Option<&Value>,
    source: FingerprintSource,
) -> Option<String> {
    let mut value: Value = serde_json::from_str(cached_activation_json).ok()?;
    let object = value.as_object_mut()?;
    object.insert(
        "deviceFingerprint".to_string(),
        Value::String(fingerprint.to_string()),
    );
    if let Ok(source) = serde_json::to_value(source) {
        object.insert("fingerprintSource".to_string(), source);
    }
    if let Some(metadata) = metadata {
        object.insert("deviceMetadata".to_string(), metadata.clone());
    }
    serde_json::to_string(&value).ok()
}

/// Records or clears `deviceChangeAccepted` on the cached activation JSON.
/// A VALID result with `deviceChanged: true` that was not re-baselined is a soft-binding accept
/// of a changed device: the flag is set. Any other VALID result clears it. `None` when nothing
/// changes (result not valid, flag already in the right state, or not a JSON object).
fn with_device_change_flag(cached_activation_json: &str, result: &ValidationResult) -> Option<String> {
    if !result.valid {
        return None;
    }
    let accepted = result.device_changed == Some(true) && result.device_rebaselined != Some(true);
    let mut value: Value = serde_json::from_str(cached_activation_json).ok()?;
    let object = value.as_object_mut()?;
    let current = object.get("deviceChangeAccepted").and_then(Value::as_bool).unwrap_or(false);
    if current == accepted {
        return None;
    }
    if accepted {
        object.insert("deviceChangeAccepted".to_string(), Value::Bool(true));
    } else {
        object.remove("deviceChangeAccepted");
    }
    serde_json::to_string(&value).ok()
}

fn to_json<T: Serialize>(value: &T) -> Result<String, AuthvonError> {
    serde_json::to_string(value)
        .map_err(|err| AuthvonError::Storage(format!("failed to serialize cache entry: {err}")))
}

pub(crate) fn from_json<T: DeserializeOwned>(raw: &str) -> Result<T, AuthvonError> {
    serde_json::from_str(raw).map_err(|err| {
        AuthvonError::Storage(format!(
            "failed to parse cached value (cache may be corrupt): {err}"
        ))
    })
}

/// Best-effort read of a sibling string field at the top level of a raw
/// response body (alongside `success`/`data`) — see the module docs'
/// "activate's offline token" section. Returns `None` on anything other
/// than "valid JSON object with this key holding a string", never an error:
/// a caller that doesn't get a token back just doesn't cache one.
fn sniff_sibling_string_field(body: &str, field: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    value.get(field)?.as_str().map(str::to_string)
}

/// Dispatches a pinned public-key string ([`ClientConfig::public_key`]) to
/// the right parser based on its shape: a JWKS JSON document (`{...}`,
/// possibly describing more than one key — e.g. mid-rotation, outgoing and
/// incoming keys listed together), a PEM SPKI key (contains a `BEGIN`
/// marker), or a bare base64url string.
///
/// The JWKS branch goes through [`attest::parse_jwks_keys`] (this crate's
/// own multi-key parser), not `authvon_core::from_jwks_json` (which returns
/// only the first matching key) — a pinned JWKS document must still expose
/// every key it lists. The PEM/raw-base64url branches describe exactly one
/// key by construction, so each wraps the single `PublicKey`
/// `authvon-core` parses into a synthetic one-element [`JwksKey`] (`kid`
/// left `""`, `x` re-encoded via [`b64url_encode`]) — the same shape
/// [`attest::parse_attested_with_keys`] already builds for its own single-key call
/// sites.
fn parse_public_key_keys(raw: &str) -> Result<Vec<JwksKey>, AuthvonError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        attest::parse_jwks_keys(trimmed)
    } else {
        let key = if trimmed.contains("BEGIN") {
            from_spki_pem(trimmed)?
        } else {
            from_raw_b64url(trimmed)?
        };
        Ok(vec![JwksKey {
            kid: String::new(),
            x: b64url_encode(key.as_bytes()),
        }])
    }
}

/// Resolves the license id for `license_key` (as embedded in `transport`),
/// checking (in order) the in-memory `license_id_cache`, the storage cache
/// under [`LICENSE_ID_KEY`], then `GET /v1/licenses/me` — memoizing at each
/// step so later calls never repeat a cheaper lookup.
///
/// Extracted as a free function (rather than an `&self` method) so it can be
/// called identically from [`AuthvonClient::ensure_license_id`] and from
/// [`crate::usage_queue`]'s background flush loop, which only holds `Arc`
/// clones of `transport`/`storage`/`license_id` — not a whole client. Plain
/// reference parameters work at both call sites via deref coercion
/// (`&Arc<HttpTransport>` → `&HttpTransport`, etc.).
pub(crate) async fn resolve_license_id(
    transport: &HttpTransport,
    storage: &dyn StorageAdapter,
    license_id_cache: &Mutex<Option<String>>,
) -> Result<String, AuthvonError> {
    let cached = license_id_cache
        .lock()
        .expect("license_id mutex poisoned")
        .clone();
    if let Some(id) = cached {
        return Ok(id);
    }

    if let Some(cached) = storage.get(LICENSE_ID_KEY).await? {
        *license_id_cache.lock().expect("license_id mutex poisoned") = Some(cached.clone());
        return Ok(cached);
    }

    let summary = fetch_license_summary(transport, storage).await?;
    *license_id_cache.lock().expect("license_id mutex poisoned") = Some(summary.id.clone());
    Ok(summary.id)
}

/// `GET /v1/licenses/me`, persisting the license id and product id so neither
/// lookup repeats. Any 2xx answer that is not a licence summary with a non-empty `id`
/// and `productId` — `success: false`, a body that is not JSON, a missing or empty id —
/// is `UNEXPECTED_RESPONSE`, exactly as in the TypeScript SDK; a non-2xx answer keeps
/// its server error.
async fn fetch_license_summary(
    transport: &HttpTransport,
    storage: &dyn StorageAdapter,
) -> Result<LicenseSummary, AuthvonError> {
    let spec = request::license_summary();
    let response = transport.execute(&spec).await?;
    let unexpected = || AuthvonError::License {
        code: "UNEXPECTED_RESPONSE".to_string(),
        message: "unexpected response shape from /v1/licenses/me".to_string(),
        details: None,
    };
    if (200..300).contains(&response.status) {
        let summary = serde_json::from_str::<ApiResponse<LicenseSummary>>(&response.body)
            .ok()
            .filter(|envelope| envelope.success)
            .and_then(|envelope| envelope.data)
            .filter(|s| !s.id.is_empty() && !s.product_id.is_empty())
            .ok_or_else(unexpected)?;
        storage.set(LICENSE_ID_KEY, &summary.id).await?;
        storage.set(PRODUCT_ID_KEY, &summary.product_id).await?;
        return Ok(summary);
    }
    // Not 2xx: the server's own error, classified as everywhere else.
    Err(parse_api_response::<Value>(response.status, &response.body)
        .err()
        .unwrap_or_else(unexpected))
}

/// The local error for "no machine id to derive a fingerprint from".
fn device_fingerprint_required(hint: &str) -> AuthvonError {
    AuthvonError::License {
        code: "DEVICE_FINGERPRINT_REQUIRED".to_string(),
        message: format!("this platform exposes no machine id: {hint}"),
        details: None,
    }
}

fn is_fingerprint_required(err: &AuthvonError) -> bool {
    matches!(err, AuthvonError::License { code, .. } if code == "DEVICE_FINGERPRINT_REQUIRED")
}

/// Resolves the memoized JWKS key SET for `transport`'s server, fetching
/// `/v1/.well-known/jwks.json` and memoizing the result into `cache` on
/// first miss — or unconditionally when `force` is true, which is how
/// [`verify_attested_with_refresh`] and [`fetch_and_cache_revocation_list`]
/// pick up a signing-key rotation: refetch once, on a signature-class
/// verification failure, never on a timer.
///
/// The JWKS endpoint returns a raw `{"keys":[...]}` document, **not**
/// wrapped in the `{success,data,error}` envelope — this deliberately does
/// not go through [`parse_api_response`], and instead hands the raw body to
/// [`attest::parse_jwks_keys`] directly (which, unlike
/// `authvon_core::from_jwks_json`, keeps every Ed25519 entry rather than
/// just the first). There is no [`RequestSpec`] builder for this endpoint
/// in `authvon_core::request` (every other endpoint is license-scoped), so
/// the spec is built by hand.
///
/// Extracted as a free function for the same reason as
/// [`resolve_license_id`]: it is needed callable both from
/// [`AuthvonClient::ensure_public_keys`] (via `&self` fields) and from
/// [`crate::usage_queue`]'s background flush loop, which only holds an
/// `Arc` clone of `transport`/`public_keys` — not a whole client.
pub(crate) async fn resolve_public_keys(
    transport: &HttpTransport,
    cache: &Mutex<Option<Vec<JwksKey>>>,
    force: bool,
) -> Result<Vec<JwksKey>, AuthvonError> {
    if !force {
        let cached = cache.lock().expect("public_keys mutex poisoned").clone();
        if let Some(keys) = cached {
            return Ok(keys);
        }
    }

    let spec = RequestSpec {
        method: HttpMethod::Get,
        path: "/v1/.well-known/jwks.json".to_string(),
        body: None,
        query: Vec::new(),
    };
    let response = transport.execute(&spec).await?;
    let keys = attest::parse_jwks_keys(&response.body)?;

    *cache.lock().expect("public_keys mutex poisoned") = Some(keys.clone());
    Ok(keys)
}

/// Verifies one of the 4 attested online-exchange responses
/// (`activate`/`validate`/`acquire_seat`/usage-report-flush) against the
/// memoized key set, refetching the JWKS set once and retrying on a
/// signature-class failure — the Rust equivalent of the TypeScript SDK's
/// `verifyWithRefresh`. This is how a client picks up a signing-key
/// rotation without a cache TTL to guess at.
///
/// **Never refetches when `pinned`.** A caller that supplied
/// [`ClientConfig::public_key`] is pinning trust to that exact key (or key
/// set) — a verification failure against it is final, with no network
/// fallback at all. This follows the "refetch once, on failure,
/// never when pinned" rule.
///
/// **Why this resolves keys itself, rather than taking an already-resolved
/// key as a parameter (the pre-rotation shape of `activate`/`validate_online`
/// /`acquire_seat`, which called [`AuthvonClient::ensure_public_keys`]
/// *before* sending the request):** the retry needs the already-received
/// `(status, body)` in hand to re-verify against a freshly-fetched key set,
/// so key resolution has to happen at verify-time, after the response
/// arrives — not up front.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify_attested_with_refresh<T: DeserializeOwned>(
    transport: &HttpTransport,
    keys_cache: &Mutex<Option<Vec<JwksKey>>>,
    pinned: bool,
    status: u16,
    body: &str,
    sent_nonce: &str,
    now_unix: i64,
    expected_issuer: Option<&str>,
) -> Result<attest::Attested<T>, AuthvonError> {
    let keys = resolve_public_keys(transport, keys_cache, false).await?;
    match attest::parse_attested_with_keys(status, body, &keys, sent_nonce, now_unix, expected_issuer) {
        Ok(value) => Ok(value),
        Err(err) if !pinned && attest::is_signature_failure(&err) => {
            let refreshed = resolve_public_keys(transport, keys_cache, true).await?;
            attest::parse_attested_with_keys(status, body, &refreshed, sent_nonce, now_unix, expected_issuer)
        }
        Err(err) => Err(err),
    }
}

/// Fetches, verifies, and caches `/v1/.well-known/revocation-list.json`,
/// storing the raw (still-signed) JSON body under [`REVOCATION_LIST_KEY`]
/// and memoizing the parsed, verified list into `revocation_cache`.
///
/// Uses **zero retries** (`transport.execute_with_retries(&spec, 0)`, not
/// [`HttpTransport::execute`]'s default of 3 with exponential backoff) —
/// this mirrors the TypeScript SDK's `RevocationChecker.refresh()`
/// (which explicitly passes `retries: 0`), and keeps both
/// [`AuthvonClient::start`]'s one-time priming fetch and the background
/// poller's per-tick fetch fast even when the request fails (e.g. against a
/// loopback host with nothing listening in a test — a connection-refused
/// error is an always-retryable `NetworkError`, so without this the fetch
/// would otherwise burn several seconds of backoff sleeps every single
/// failure).
///
/// Extracted as a free function for the same reason as
/// [`resolve_license_id`]: it must be callable both from
/// [`AuthvonClient::start`] (via `&self` fields) and from the background
/// poller task `start` spawns (which only holds `Arc` clones).
pub(crate) async fn fetch_and_cache_revocation_list(
    transport: &HttpTransport,
    storage: &dyn StorageAdapter,
    revocation_cache: &Mutex<Option<RevocationList>>,
    public_keys: &Mutex<Option<Vec<JwksKey>>>,
    pinned: bool,
    clock_skew_ms: &Mutex<i64>,
) -> Result<(), AuthvonError> {
    let spec = RequestSpec {
        method: HttpMethod::Get,
        path: "/v1/.well-known/revocation-list.json".to_string(),
        body: None,
        query: Vec::new(),
    };
    let response = transport.execute_with_retries(&spec, 0).await?;
    // `execute_with_retries` returns a non-2xx response as `Ok`; it must not
    // count as a fetch (the body would fail verification anyway, but be
    // explicit: a failed fetch never records a fetch).
    if !(200..300).contains(&response.status) {
        return Err(AuthvonError::Network(format!(
            "revocation-list fetch answered {}",
            response.status
        )));
    }
    let list = verify_revocation_list(transport, public_keys, pinned, &response.body).await?;

    storage.set(REVOCATION_LIST_KEY, &response.body).await?;
    *revocation_cache
        .lock()
        .expect("revocation_cache mutex poisoned") = Some(list);
    // Recorded only now — after the network fetch, the signature
    // check and the cache write all succeeded. Skew-corrected so the offline
    // freshness check (which uses the same clock) compares like with like.
    storage
        .set(
            REVOCATION_FETCHED_AT_KEY,
            &corrected_now_unix(clock_skew_ms).to_string(),
        )
        .await?;
    Ok(())
}

/// Whether a revocation-list refresh is due: no list held, no
/// recorded fetch, or the recorded fetch is older than `interval_secs`.
pub(crate) fn revocation_refresh_due(
    has_list: bool,
    fetched_at: Option<i64>,
    interval_secs: i64,
    now: i64,
) -> bool {
    match (has_list, fetched_at) {
        (false, _) | (_, None) => true,
        (true, Some(fetched)) => now.saturating_sub(fetched) > interval_secs,
    }
}

/// The recorded [`REVOCATION_FETCHED_AT_KEY`] stamp; absent, unreadable or
/// garbled all mean "never fetched" (`None`).
async fn read_revocation_fetched_at(storage: &dyn StorageAdapter) -> Option<i64> {
    storage
        .get(REVOCATION_FETCHED_AT_KEY)
        .await
        .ok()
        .flatten()
        .and_then(|raw| raw.trim().parse::<i64>().ok())
}

/// The recorded [`CLOCK_HIGH_WATER_KEY`] mark; absent, unreadable or
/// unparsable all mean "no mark" (`None`).
pub(crate) async fn read_clock_high_water(storage: &dyn StorageAdapter) -> Option<i64> {
    storage
        .get(CLOCK_HIGH_WATER_KEY)
        .await
        .ok()
        .flatten()
        .and_then(|raw| raw.trim().parse::<i64>().ok())
}

/// Stores `value` as the [`CLOCK_HIGH_WATER_KEY`] mark; a storage failure is
/// swallowed (the mark is a safeguard, never a reason to fail a validate).
pub(crate) async fn write_clock_high_water(storage: &dyn StorageAdapter, value: i64) {
    let _ = storage.set(CLOCK_HIGH_WATER_KEY, &value.to_string()).await;
}

/// Fetches the revocation list when [`revocation_refresh_due`] says so.
/// Returns whether a verified fetch happened; every error is swallowed (the
/// caller is either a public best-effort method or a background task).
/// Free function for the same `Arc`-clone reason as
/// [`fetch_and_cache_revocation_list`].
#[allow(clippy::too_many_arguments)]
async fn refresh_revocation_if_stale_shared(
    transport: &HttpTransport,
    storage: &dyn StorageAdapter,
    revocation_cache: &Mutex<Option<RevocationList>>,
    public_keys: &Mutex<Option<Vec<JwksKey>>>,
    pinned: bool,
    clock_skew_ms: &Mutex<i64>,
    interval_secs: i64,
) -> bool {
    let has_list = revocation_cache
        .lock()
        .expect("revocation_cache mutex poisoned")
        .is_some();
    let fetched_at = read_revocation_fetched_at(storage).await;
    let now = corrected_now_unix(clock_skew_ms);
    if !revocation_refresh_due(has_list, fetched_at, interval_secs, now) {
        return false;
    }
    fetch_and_cache_revocation_list(
        transport,
        storage,
        revocation_cache,
        public_keys,
        pinned,
        clock_skew_ms,
    )
    .await
    .is_ok()
}

/// Verifies a freshly-fetched (still-signed) revocation-list document body
/// against the memoized key set, refetching the JWKS set once and retrying
/// on a signature-class failure — the revocation-list equivalent of
/// [`verify_attested_with_refresh`]. Never refetches when `pinned` — same
/// rule, same reason. The document itself carries no `kid` (a single
/// Ed25519 signature over the whole body, nothing JWT-shaped to read a
/// `kid` header from), so every key in the set is simply tried in order via
/// [`attest::verify_each_key`].
async fn verify_revocation_list(
    transport: &HttpTransport,
    public_keys: &Mutex<Option<Vec<JwksKey>>>,
    pinned: bool,
    body: &str,
) -> Result<RevocationList, AuthvonError> {
    let keys = resolve_public_keys(transport, public_keys, false).await?;
    let candidates: Vec<&JwksKey> = keys.iter().collect();
    let first = attest::verify_each_key(&candidates, |key_material| {
        let key = attest::key_material_to_public_key(key_material)?;
        parse_and_verify(body, &key)
    });

    match first {
        Ok(list) => Ok(list),
        Err(err) if !pinned && attest::is_signature_failure(&err) => {
            let refreshed = resolve_public_keys(transport, public_keys, true).await?;
            let refreshed_candidates: Vec<&JwksKey> = refreshed.iter().collect();
            attest::verify_each_key(&refreshed_candidates, |key_material| {
                let key = attest::key_material_to_public_key(key_material)?;
                parse_and_verify(body, &key)
            })
        }
        Err(err) => Err(err),
    }
}

/// Whether the cached device fingerprint was derived by the SDK or passed by the caller. Offline validation checks the token's audience only for a derived one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum FingerprintSource {
    Derived,
    Override,
}

impl FingerprintSource {
    fn of(explicit: bool) -> Self {
        if explicit { Self::Override } else { Self::Derived }
    }
}

/// What's cached under [`ACTIVATION_KEY`] — mirrors the object
/// the TypeScript SDK's `activate`/`transferTo` JSON-stringify into `ACTIVATION_KEY`
/// (`{id, deviceFingerprint, token?}`). `pub(crate)` (fields included) so
/// [`crate::usage_queue::resolve_source_identifier`] can read the cached
/// `device_fingerprint` as the usage-report `sourceIdentifier` — mirrors
/// the TypeScript SDK's `getSourceIdentifier()` reading the same cache.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CachedActivation {
    pub(crate) id: String,
    pub(crate) device_fingerprint: String,
    /// `default`: an entry written before this field existed is "unknown", and unknown skips the
    /// offline device check rather than rejecting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) fingerprint_source: Option<FingerprintSource>,
    /// A soft-binding accept of a changed device is remembered here; it lifts the
    /// offline audience check. Set only by a VALID `deviceChanged` result that was not
    /// re-baselined, cleared by any later VALID result and by re-activation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) device_change_accepted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) token: Option<String>,
    /// Device components sent again on every validate. `default`
    /// so caches written before this field existed still deserialize.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) device_metadata: Option<Value>,
    /// End-user reference the activation is bound to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) user_ref: Option<String>,
}

/// Input to [`AuthvonClient::activate`] — mirrors the TypeScript SDK's
/// `ActivateInput`.
#[derive(Debug, Clone, Default)]
pub struct ActivateInput {
    /// Overrides the collected fingerprint.
    pub device_fingerprint: Option<String>,
    pub device_name: Option<String>,
    /// Overrides the collected, hashed device components. Left
    /// `None`, the SDK collects them; they are cached with the activation and sent on
    /// every later validate.
    pub device_metadata: Option<Value>,
    /// End-user reference; overrides [`ClientConfig::user_ref`].
    pub user_ref: Option<String>,
}

/// Per-call options for [`AuthvonClient::validate_with`]. Every field
/// falls back to the cached activation (and `user_ref` then to
/// [`ClientConfig::user_ref`]).
#[derive(Debug, Clone, Default)]
pub struct ValidateOptions {
    /// End-user reference to send instead of the cached one.
    pub user_ref: Option<String>,
    /// Device components to send instead of the cached ones.
    pub device_metadata: Option<Value>,
    /// The device's current fingerprint, when the app computed a new one
    /// (changed hardware). If the server accepts it as a fuzzy match
    /// *and re-baselines the stored fingerprint* (`deviceRebaselined: true`) the
    /// cached fingerprint is replaced by it; a Soft accept leaves it unchanged.
    pub device_fingerprint: Option<String>,
}

/// Options for [`AuthvonClient::check_for_update`] — mirrors the TypeScript SDK's
/// `CheckUpdateOptions`. `platform` and `arch` are required (the SDK does
/// not detect the OS); `channel` defaults to `"stable"`.
#[derive(Debug, Clone, Default)]
pub struct CheckUpdateOptions {
    pub platform: String,
    pub arch: String,
    pub channel: Option<String>,
    pub current_version: Option<String>,
}

/// Options for [`AuthvonClient::transfer_to`] — mirrors the TypeScript SDK's
/// `TransferOptions`.
#[derive(Debug, Clone, Default)]
pub struct TransferOptions {
    /// Overrides the source device fingerprint instead of reading it from
    /// the cached activation.
    pub from_device_fingerprint: Option<String>,
    /// Overrides the collected fingerprint of the destination device.
    pub to_device_fingerprint: Option<String>,
    pub to_device_name: Option<String>,
    pub to_device_metadata: Option<Value>,
}

/// Options for [`AuthvonClient::acquire_seat`] — mirrors the TypeScript SDK's
/// `AcquireSeatOptions`.
#[derive(Debug, Clone, Default)]
pub struct AcquireSeatOptions {
    pub device_fingerprint: Option<String>,
    pub offline: Option<bool>,
    pub duration_seconds: Option<i64>,
}

/// An offline seat is limited per device, so the server requires a fingerprint.
/// An explicit value wins; an online seat needs none; an offline seat uses `current`, this
/// device's collected fingerprint, and without one fails locally with
/// `DEVICE_FINGERPRINT_REQUIRED` (a cached fingerprint is never used: it may have been copied
/// from another machine). An empty string counts as absent, as in the TypeScript SDK (the
/// server answers 400 to an explicit "").
pub(crate) fn resolve_acquire_fingerprint(
    explicit: Option<String>,
    offline: bool,
    current: Option<String>,
) -> Result<Option<String>, AuthvonError> {
    if let Some(fp) = explicit.filter(|s| !s.is_empty()) {
        return Ok(Some(fp));
    }
    if !offline {
        return Ok(None);
    }
    current.filter(|s| !s.is_empty()).map(Some).ok_or_else(|| AuthvonError::License {
        code: "DEVICE_FINGERPRINT_REQUIRED".to_string(),
        message: "an offline seat needs a device fingerprint: pass device_fingerprint or run on a platform that exposes a machine id".to_string(),
        details: None,
    })
}

/// The async Authvon SDK client — see the module docs for scope and design
/// notes.
///
/// Memoized state (public key, license id, measured clock skew, cached
/// revocation list) lives behind [`std::sync::Mutex`] so every method can
/// take `&self` (no `&mut self` anywhere), matching how a host application
/// typically shares one client across many call sites / tasks. Every guard
/// is scoped narrowly (never held across an `.await` point).
pub struct AuthvonClient {
    transport: Arc<HttpTransport>,
    storage: Arc<dyn StorageAdapter>,
    /// The memoized JWKS key SET (not a single key, as of the signing-key
    /// rotation feature) — `None` until the first successful
    /// [`Self::ensure_public_keys`] (or [`ClientConfig::public_key`] was
    /// set at construction).
    public_keys: Arc<Mutex<Option<Vec<JwksKey>>>>,
    /// `true` iff [`ClientConfig::public_key`] was set at construction. A
    /// pinned client never refetches JWKS on a verification failure —
    /// see [`verify_attested_with_refresh`].
    pinned: bool,
    license_id: Arc<Mutex<Option<String>>>,
    product_id: Arc<Mutex<Option<String>>>,
    device_probe: Arc<dyn HostProbe>,
    /// Memoised for the process: the host is read once.
    device_identity: tokio::sync::Mutex<Option<DeviceIdentity>>,
    /// Memoized clock skew (see [`corrected_now_unix`]/[`update_clock_skew`])
    /// — `Arc`-wrapped (not just `Mutex`) so [`UsageQueue`]'s background
    /// flush path can share this exact cache via its own clone, the same
    /// way `public_keys`/`license_id` are shared .
    clock_skew_ms: Arc<Mutex<i64>>,
    revocation_cache: Arc<Mutex<Option<RevocationList>>>,
    /// How often [`Self::start`]'s background poller re-fetches the
    /// revocation list — copied out of [`ClientConfig`] at construction.
    revocation_check_interval_seconds: u64,
    /// Guards [`Self::start`]/[`Self::stop`] idempotency — `true` while the
    /// revocation poller is running.
    revocation_poll_started: AtomicBool,
    /// `true` while a validate-triggered background revocation refresh is
    /// running, so a burst of validates starts at most one fetch.
    revocation_refresh_in_flight: Arc<AtomicBool>,
    /// [`ClientConfig::user_ref`] — the last fallback for `userRef`.
    user_ref: Option<String>,
    /// [`ClientConfig::expected_issuer`] — checked on every verified token; `None` skips the check.
    expected_issuer: Option<String>,
    /// The running revocation-poller task, if [`Self::start`] has been
    /// called and not yet [`Self::stop`]ped.
    revocation_poll_handle: Mutex<Option<JoinHandle<()>>>,
    /// The running heartbeat scheduler for the currently-held floating
    /// lease, if any (started by [`Self::acquire_seat`] for online leases,
    /// stopped by [`Self::release_seat`] / [`Self::stop`]).
    heartbeat: Mutex<Option<HeartbeatScheduler>>,
    /// The batched usage-event queue — see [`crate::usage_queue`].
    usage_queue: UsageQueue,
    /// Guards [`Self::register_exit_cleanup`] idempotency.
    exit_cleanup_registered: AtomicBool,
}

impl AuthvonClient {
    /// Builds a client from `config`. Resolves storage once (applying
    /// `encrypt_cache`, mirroring the TypeScript SDK's constructor — see
    /// `resolve_storage`) and, if `config.public_key` is set, eagerly
    /// parses and memoizes the whole key set it describes so
    /// [`Self::ensure_public_keys`] never has to fetch it — and pins
    /// `self.pinned`, so that memoized set is never refetched later.
    ///
    /// `transport`/`storage`/`license_id`/`revocation_cache` are `Arc`-wrapped
    /// (not the whole client) so background tasks spawned by [`Self::start`],
    /// [`Self::acquire_seat`]'s heartbeat scheduler, and the internal
    /// `UsageQueue` can each hold their own `Arc` clone of exactly the
    /// shared state they need — see the module docs' "Shared state, not a
    /// shared client" section.
    pub fn new(config: ClientConfig) -> Result<Self, AuthvonError> {
        // `resolve_storage` only needs to *borrow* the license key; do this
        // before `config.license_key` is moved into `HttpTransport::new`.
        let storage: Arc<dyn StorageAdapter> = Arc::from(resolve_storage(
            config.storage,
            &config.license_key,
            config.encrypt_cache,
        ));
        let revocation_check_interval_seconds = config.revocation_check_interval_seconds;
        let user_ref = config.user_ref;
        let expected_issuer = config.expected_issuer;
        let device_probe: Arc<dyn HostProbe> = config.device_probe.unwrap_or_else(|| Arc::new(SystemProbe));
        let usage_flush_interval_ms = config.usage_flush_interval_ms;
        let usage_flush_batch_size = config.usage_flush_batch_size;
        let transport = Arc::new(
            HttpTransport::new(config.base_url, config.license_key, config.timeout)?.with_max_retries(config.max_retries),
        );
        // Captured before `config.public_key` is consumed below — a caller
        // that supplied a pinned key/key-set never gets a network fallback
        // on a verification failure, regardless of how many keys parsing
        // it into ends up producing.
        let pinned = config.public_key.is_some();
        let public_key_values = match config.public_key {
            Some(raw) => Some(parse_public_key_keys(&raw)?),
            None => None,
        };
        let public_keys: Arc<Mutex<Option<Vec<JwksKey>>>> =
            Arc::new(Mutex::new(public_key_values));
        let license_id: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        // built here (not inline in the
        // struct literal below) so the SAME `Arc` clone can also be handed
        // to `UsageQueue::new` — the usage-flush path needs to read/update
        // the identical memoized skew, not a second independent cache.
        let clock_skew_ms: Arc<Mutex<i64>> = Arc::new(Mutex::new(0));

        let transport_for_usage: Arc<HttpTransport> = Arc::clone(&transport);
        let usage_sender: Arc<dyn UsageSender> = transport_for_usage;
        let usage_queue = UsageQueue::new(
            usage_sender,
            Arc::clone(&transport),
            Arc::clone(&storage),
            Arc::clone(&license_id),
            Arc::clone(&public_keys),
            pinned,
            Arc::clone(&clock_skew_ms),
            Duration::from_millis(usage_flush_interval_ms),
            usage_flush_batch_size,
            expected_issuer.clone(),
        );

        Ok(Self {
            transport,
            storage,
            public_keys,
            pinned,
            license_id,
            product_id: Arc::new(Mutex::new(None)),
            device_probe,
            device_identity: tokio::sync::Mutex::new(None),
            clock_skew_ms,
            revocation_cache: Arc::new(Mutex::new(None)),
            revocation_check_interval_seconds,
            revocation_poll_started: AtomicBool::new(false),
            revocation_refresh_in_flight: Arc::new(AtomicBool::new(false)),
            user_ref,
            expected_issuer,
            revocation_poll_handle: Mutex::new(None),
            heartbeat: Mutex::new(None),
            usage_queue,
            exit_cleanup_registered: AtomicBool::new(false),
        })
    }

    /// Returns the pinned/memoized JWKS key set, fetching
    /// `/v1/.well-known/jwks.json` and memoizing the result on first miss.
    /// Thin wrapper over the free function `resolve_public_keys` — see
    /// its docs for why this is extracted (the usage-flush attestation
    /// check needs the identical logic from a context that only holds
    /// `Arc` clones of state, not a whole client).
    ///
    /// Returns the WHOLE set, not one key — a rotation adds a key to the
    /// set; memoizing (or returning) only one key would miss it.
    ///
    /// `force` refetches even when a set is cached (the signing key may have
    /// rotated); it is ignored when `ClientConfig::public_key` pinned the
    /// key set — a pinned client never touches the network for it.
    pub async fn ensure_public_keys(&self, force: bool) -> Result<Vec<JwksKey>, AuthvonError> {
        resolve_public_keys(&self.transport, &self.public_keys, force && !self.pinned).await
    }

    /// Returns the license id for this client's license key, resolving (in
    /// order) the in-memory cache, the storage cache, then `GET
    /// /v1/licenses/me` — memoizing at each step so later calls never repeat
    /// a cheaper lookup.
    pub async fn ensure_license_id(&self) -> Result<String, AuthvonError> {
        resolve_license_id(&self.transport, &*self.storage, &self.license_id).await
    }

    /// The product id of this client's license, resolved like [`Self::ensure_license_id`]
    /// (memory, then storage, then `GET /v1/licenses/me`).
    pub async fn ensure_product_id(&self) -> Result<String, AuthvonError> {
        if let Some(id) = self.product_id.lock().expect("product_id mutex poisoned").clone() {
            return Ok(id);
        }
        if let Some(cached) = self.storage.get(PRODUCT_ID_KEY).await? {
            *self.product_id.lock().expect("product_id mutex poisoned") = Some(cached.clone());
            return Ok(cached);
        }
        let summary = fetch_license_summary(&self.transport, &*self.storage).await?;
        *self.license_id.lock().expect("license_id mutex poisoned") = Some(summary.id);
        *self.product_id.lock().expect("product_id mutex poisoned") = Some(summary.product_id.clone());
        Ok(summary.product_id)
    }

    /// The current device identity, or `None` when this platform exposes no machine id
    /// (the one outcome callers may fall back from). Every other failure — resolving
    /// the product id, the probe, container storage — is returned, so a cached
    /// fingerprint copied from another machine is never trusted by accident.
    async fn current_identity(&self) -> Result<Option<DeviceIdentity>, AuthvonError> {
        match self.device_identity().await {
            Ok(identity) => Ok(Some(identity)),
            Err(e) if is_fingerprint_required(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// This device's identity, read once per process.
    async fn device_identity(&self) -> Result<DeviceIdentity, AuthvonError> {
        let mut slot = self.device_identity.lock().await;
        if let Some(identity) = slot.as_ref() {
            return Ok(identity.clone());
        }
        let identity = resolve_identity(&self.device_probe, &*self.storage, self.ensure_product_id()).await?;
        *slot = Some(identity.clone());
        Ok(identity)
    }

    /// Activates this device against the license, caching the resulting
    /// activation (id + fingerprint + optional offline token) under
    /// `ACTIVATION_KEY`.
    ///
    /// Sends a fresh nonce and strictly verifies the server's signed
    /// response attestation via `verify_attested_with_refresh` — unlike `validate`, a verification failure here propagates
    /// as an error; there is no offline fallback for `activate`. Key
    /// resolution happens AFTER the response arrives (not before, as it
    /// did pre-rotation) so a signature failure can refetch JWKS and retry
    /// against the same response body.
    pub async fn activate(&self, input: ActivateInput) -> Result<Activation, AuthvonError> {
        let license_id = self.ensure_license_id().await?;
        let needs_identity = input.device_fingerprint.as_deref().map_or(true, str::is_empty)
            || input.device_metadata.is_none()
            || input.device_name.is_none();
        let identity = if needs_identity { self.current_identity().await? } else { None };
        let explicit_fingerprint = input.device_fingerprint.filter(|fp| !fp.is_empty());
        let fingerprint_source = FingerprintSource::of(explicit_fingerprint.is_some());
        let device_fingerprint = match explicit_fingerprint {
            Some(fp) => fp,
            None => match &identity {
                Some(identity) => identity.fingerprint.clone(),
                None => return Err(device_fingerprint_required("pass device_fingerprint")),
            },
        };
        let device_name = input.device_name.or_else(|| identity.as_ref().and_then(|i| i.name.clone()));
        let device_metadata = input.device_metadata.or_else(|| identity.as_ref().map(|i| i.metadata.clone()));
        let nonce = generate_nonce()?;
        let user_ref = input.user_ref.or_else(|| self.user_ref.clone());
        let req = ActivateRequest {
            device_fingerprint,
            device_name,
            device_metadata: device_metadata.clone(),
            user_ref: user_ref.clone(),
            nonce: Some(nonce.clone()),
        };
        let spec = request::activate(&license_id, &req);
        let response = self.transport.execute(&spec).await?;
        // verify against `now_unix()`
        // corrected by the skew memoized from a PRIOR response — never this
        // response's own `Date` header (see `corrected_now_unix`'s docs).
        let now = corrected_now_unix(&self.clock_skew_ms);
        let attested: attest::Attested<Activation> = verify_attested_with_refresh(
            &self.transport,
            &self.public_keys,
            self.pinned,
            response.status,
            &response.body,
            &nonce,
            now,
            self.expected_issuer.as_deref(),
        )
        .await?;
        // Only update the memoized skew from a response that has ITSELF
        // already passed attestation verification — ready for the next
        // attested call.
        update_clock_skew(&self.clock_skew_ms, &response);
        // a verified online exchange replaces the mark with the attestation's signed iat.
        write_clock_high_water(&*self.storage, attested.iat).await;
        let activation = attested.data;

        // The server does not send a token with `activate` (it comes with a valid `validate()` and is
        // limited per activation), so a token cached for THIS activation is kept: activating a known
        // device again must not throw it away. A token sent here wins; the token of another activation
        // (a new device) belongs to that one and is dropped.
        let previous = self.load_cached_activation_lenient().await;
        let token = sniff_sibling_string_field(&response.body, "activationToken").or_else(|| {
            previous
                .filter(|p| p.id == activation.id)
                .and_then(|p| p.token)
                .filter(|t| !t.is_empty())
        });
        let cached = CachedActivation {
            id: activation.id.clone(),
            device_fingerprint: activation.device_fingerprint.clone(),
            fingerprint_source: Some(fingerprint_source),
            device_change_accepted: false,
            token,
            device_metadata,
            // The server echoes the stored userRef; fall back to what was sent.
            user_ref: activation.user_ref.clone().or(user_ref),
        };
        self.storage.set(ACTIVATION_KEY, &to_json(&cached)?).await?;

        Ok(activation)
    }

    /// Strict cached-activation lookup: propagates storage errors and JSON
    /// parse errors via `?`. Used by every call site except
    /// [`Self::transfer_to`]'s auto-resolution fallback (see
    /// [`Self::load_cached_activation_lenient`] and the module docs).
    async fn load_cached_activation(&self) -> Result<Option<CachedActivation>, AuthvonError> {
        match self.storage.get(ACTIVATION_KEY).await? {
            Some(raw) => Ok(Some(from_json(&raw)?)),
            None => Ok(None),
        }
    }

    /// Lenient cached-activation lookup: swallows both a storage read
    /// failure and a JSON parse failure, returning `None` either way. Used
    /// by [`Self::transfer_to`] and [`Self::acquire_seat`] — see the module docs.
    async fn load_cached_activation_lenient(&self) -> Option<CachedActivation> {
        let raw = self.storage.get(ACTIVATION_KEY).await.ok().flatten()?;
        serde_json::from_str(&raw).ok()
    }

    /// The signed offline activation token this device currently holds, exactly as the server
    /// issued it and this client cached it (a compact JWS), or `None`.
    ///
    /// This is the token [`authvon_core::tokens::verify_activation_token`] verifies, so a host
    /// application can hand it, unopened, to its own verifier (a web view, a wasm module) and
    /// check the signature against a key and issuer it pins itself.
    ///
    /// Read-only and local: no network call, no new token is requested (the server limits how
    /// often one is issued per device and licence), nothing in the cache is written. `None` means
    /// there is nothing to hand over: the device is not activated, or the server has not issued an
    /// offline token yet (it does so on a successful [`Self::validate`] when the policy allows
    /// offline use, not on [`Self::activate`]). An unreadable cache entry is `None`, not an error.
    ///
    /// The token is returned as stored, including after it has expired; the verifier decides.
    pub async fn activation_token(&self) -> Option<String> {
        self.load_cached_activation_lenient().await?.token.filter(|token| !token.is_empty())
    }

    /// Validates the current activation against the server, falling back to
    /// `Self::validate_offline` on *any* error (network failure, transport
    /// error, or an error response from the server) — mirrors the TypeScript SDK's
    /// `validate()`, whose entire body is wrapped in one try/catch that
    /// falls to `validateOffline()`. The one exception is `DEVICE_FINGERPRINT_REQUIRED` (no
    /// machine id and no cached fingerprint), returned as is.
    pub async fn validate(&self) -> Result<ValidationResult, AuthvonError> {
        self.validate_with(ValidateOptions::default()).await
    }

    /// [`Self::validate`] with per-call overrides: sends
    /// `deviceMetadata` (override, else cached) and `userRef` (override,
    /// else cached, else [`ClientConfig::user_ref`]). Falls back to
    /// `Self::validate_offline` on any online error, like `validate`.
    pub async fn validate_with(
        &self,
        opts: ValidateOptions,
    ) -> Result<ValidationResult, AuthvonError> {
        let explicit = opts.device_fingerprint.clone().filter(|fp| !fp.is_empty());
        match self.validate_online(opts).await {
            Ok(result) => Ok(result),
            // No machine id and no cached fingerprint is a local error; every
            // other online failure (including a failing probe) still reaches the offline
            // path, which never reads the device identity.
            Err(e) if is_fingerprint_required(&e) => Err(e),
            Err(_) => self.validate_offline(explicit.as_deref()).await,
        }
    }

    /// Fetches the revocation list when none is held, nothing was ever
    /// fetched, or the last verified fetch is older than
    /// `revocation_check_interval_seconds`. Returns whether a
    /// verified fetch happened; never errors.
    #[doc(hidden)]
    pub async fn refresh_revocation_if_stale(&self) -> bool {
        refresh_revocation_if_stale_shared(
            &self.transport,
            &*self.storage,
            &self.revocation_cache,
            &self.public_keys,
            self.pinned,
            &self.clock_skew_ms,
            self.revocation_check_interval_seconds as i64,
        )
        .await
    }

    /// No new `start()` dependency: after a successful online
    /// validate, refresh a missing/old revocation list in the background.
    /// Fire-and-forget — never delays or fails the validate — and skipped
    /// while [`Self::start`]'s poller runs (it already covers this).
    fn spawn_background_revocation_refresh(&self) {
        if self.revocation_poll_started.load(Ordering::SeqCst) {
            return;
        }
        if self.revocation_refresh_in_flight.swap(true, Ordering::SeqCst) {
            return;
        }
        let transport = Arc::clone(&self.transport);
        let storage = Arc::clone(&self.storage);
        let revocation_cache = Arc::clone(&self.revocation_cache);
        let public_keys = Arc::clone(&self.public_keys);
        let clock_skew_ms = Arc::clone(&self.clock_skew_ms);
        let in_flight = Arc::clone(&self.revocation_refresh_in_flight);
        let pinned = self.pinned;
        let interval = self.revocation_check_interval_seconds as i64;
        tokio::spawn(async move {
            let _ = refresh_revocation_if_stale_shared(
                &transport,
                &*storage,
                &revocation_cache,
                &public_keys,
                pinned,
                &clock_skew_ms,
                interval,
            )
            .await;
            in_flight.store(false, Ordering::SeqCst);
        });
    }

    /// Sends a fresh nonce and strictly verifies the server's signed
    /// response attestation via [`verify_attested_with_refresh`]. Any failure here (network, transport, or attestation) is
    /// just another `Err` to [`Self::validate`]'s wrapper, which is what
    /// implements the validate-only offline-fallback exception —
    /// nothing extra is needed in this function itself. Key resolution
    /// happens at verify-time — see `activate`'s identical comment.
    async fn validate_online(&self, opts: ValidateOptions) -> Result<ValidationResult, AuthvonError> {
        let license_id = self.ensure_license_id().await?;
        let cached = self.load_cached_activation().await?;
        let cached_fingerprint = cached
            .as_ref()
            .map(|c| c.device_fingerprint.clone())
            .unwrap_or_default();
        let explicit_fingerprint = opts.device_fingerprint.clone().filter(|fp| !fp.is_empty());
        let identity = if explicit_fingerprint.is_none() || opts.device_metadata.is_none() {
            self.current_identity().await?
        } else {
            None
        };
        let explicit_fingerprint_used = explicit_fingerprint.is_some();
        let device_fingerprint = explicit_fingerprint
            .or_else(|| identity.as_ref().map(|i| i.fingerprint.clone()))
            .unwrap_or_else(|| cached_fingerprint.clone());
        if device_fingerprint.is_empty() {
            return Err(device_fingerprint_required("pass device_fingerprint"));
        }
        let device_metadata = opts
            .device_metadata
            .clone()
            .or_else(|| identity.as_ref().map(|i| i.metadata.clone()))
            .or_else(|| cached.as_ref().and_then(|c| c.device_metadata.clone()));
        let user_ref = opts
            .user_ref
            .clone()
            .or_else(|| cached.as_ref().and_then(|c| c.user_ref.clone()))
            .or_else(|| self.user_ref.clone());

        let nonce = generate_nonce()?;

        let req = ValidateRequest {
            device_fingerprint: device_fingerprint.clone(),
            scope: None,
            device_metadata: device_metadata.clone(),
            user_ref,
            nonce: Some(nonce.clone()),
        };
        let spec = request::validate(&license_id, &req);
        let response = self.transport.execute(&spec).await?;

        // this used to measure skew from THIS
        // response's own `Date` header and then verify THIS SAME response
        // against `now_unix()` (uncorrected, and not even using the skew it
        // just measured) — a client clock fast/slow enough would fail
        // verification outright, and updating from the very response being
        // verified would let a replayed/tampered response manipulate its
        // own effective `exp` leeway. Fixed the same way as
        // `activate`/`acquire_seat`: verify with the skew memoized from a
        // PRIOR response, then update the cache from this one only after it
        // has passed verification.
        let now = corrected_now_unix(&self.clock_skew_ms);
        let attested: attest::Attested<ValidationResult> = verify_attested_with_refresh(
            &self.transport,
            &self.public_keys,
            self.pinned,
            response.status,
            &response.body,
            &nonce,
            now,
            self.expected_issuer.as_deref(),
        )
        .await?;
        update_clock_skew(&self.clock_skew_ms, &response);
        // a verified online exchange replaces the mark with the attestation's signed iat.
        write_clock_high_water(&*self.storage, attested.iat).await;
        let result = attested.data;

        self.storage
            .set(LAST_VALIDATION_KEY, &to_json(&result)?)
            .await?;
        // Best-effort: keep the offline token a VALID validate returned, and
        // follow a server re-baseline (only when the
        // result says `deviceRebaselined`; a soft accept changes nothing stored).
        if let Ok(Some(raw)) = self.storage.get(ACTIVATION_KEY).await {
            let merged = merge_offline_token(&raw, &result);
            let base = merged.as_deref().unwrap_or(&raw);
            let rebaselined = if result.valid
                && result.device_rebaselined == Some(true)
                && device_fingerprint != cached_fingerprint
            {
                rebaseline_cached_activation(
                    base,
                    &device_fingerprint,
                    device_metadata.as_ref(),
                    FingerprintSource::of(explicit_fingerprint_used),
                )
            } else {
                None
            };
            let staged = rebaselined.or(merged);
            let flagged = with_device_change_flag(staged.as_deref().unwrap_or(&raw), &result);
            if let Some(updated) = flagged.or(staged) {
                let _ = self.storage.set(ACTIVATION_KEY, &updated).await;
            }
        }

        self.spawn_background_revocation_refresh();
        Ok(result)
    }

    /// Verifies the cached activation token locally against the memoized
    /// key set (the token's own `kid`, if any, tried first — see
    /// [`attest::verify_with_keys`]) and (if cached) revocation list —
    /// **no network access at all**. See the module docs for why this
    /// deliberately diverges from the TypeScript SDK's `validateOffline()` (which
    /// fetches the key set if it isn't cached).
    async fn validate_offline(&self, explicit_fingerprint: Option<&str>) -> Result<ValidationResult, AuthvonError> {
        let cached = self.load_cached_activation().await?;
        let derived = cached.as_ref().and_then(|c| c.fingerprint_source) == Some(FingerprintSource::Derived);
        let change_accepted = cached.as_ref().map_or(false, |c| c.device_change_accepted);
        let token = cached
            .and_then(|activation| activation.token)
            .ok_or_else(|| AuthvonError::License {
                code: "NO_OFFLINE_TOKEN".to_string(),
                message: "cannot validate offline: no cached activation token".to_string(),
                details: None,
            })?;

        let keys = {
            let maybe_keys: Option<Vec<JwksKey>> = self
                .public_keys
                .lock()
                .expect("public_keys mutex poisoned")
                .clone();
            maybe_keys
                .filter(|keys| !keys.is_empty())
                .ok_or_else(|| AuthvonError::License {
                    code: "NO_PUBLIC_KEY".to_string(),
                    message: "cannot validate offline: no public key memoized (pin one via \
                              ClientConfig::with_public_key, or call ensure_public_keys while \
                              online first)"
                        .to_string(),
                    details: None,
                })?
        };

        // Order: verify and decode the token, then the freshness
        // rule, and only then the revocation lookup. One skew-corrected clock
        // for all three — the same clock that stamped the fetch.
        let now = corrected_now_unix(&self.clock_skew_ms);
        let payload = attest::verify_with_keys(&token, &keys, |_, key_material| {
            let key = attest::key_material_to_public_key(key_material)?;
            verify_offline_activation(&token, &key, now, None, self.expected_issuer.as_deref())
        })?;

        // the clock must not sit behind the high-water mark; checked
        // before the freshness rule so a rolled-back clock is named as such.
        let high_water = read_clock_high_water(&*self.storage).await;
        check_clock_rollback(high_water, now)?;

        let fetched_at = read_revocation_fetched_at(&*self.storage).await;
        check_offline_freshness(payload.rev_max_age, payload.first_conn_by, fetched_at, now)?;

        // The token is bound to the device fingerprint the activation was made with.
        // An explicit fingerprint passed to validate is compared with `aud`; otherwise the check
        // runs only when the SDK derived the cached fingerprint, against this device's identity.
        // An override, an old cache entry without the source, or no derivable identity (no machine
        // id, a probe or product-lookup failure) skips the check, never turns it into an error.
        // A soft-binding accept of a changed device lifts the check for this cache.
        let expected = match explicit_fingerprint {
            _ if change_accepted => None,
            Some(fp) => Some(fp.to_string()),
            None if derived => self.device_identity().await.ok().map(|i| i.fingerprint),
            None => None,
        };
        if let Some(expected) = expected {
            if !payload.aud.is_empty() && payload.aud != expected {
                return Err(AuthvonError::License {
                    code: "FINGERPRINT_MISMATCH".to_string(),
                    message: "the cached activation token belongs to another device".to_string(),
                    details: None,
                });
            }
        }

        let revocation = self.load_cached_revocation_list().await;
        let payload = attest::verify_with_keys(&token, &keys, |_, key_material| {
            let key = attest::key_material_to_public_key(key_material)?;
            verify_offline_activation(&token, &key, now, revocation.as_ref(), self.expected_issuer.as_deref())
        })?;

        // an offline pass only ever moves the mark forward.
        write_clock_high_water(&*self.storage, high_water.map_or(now, |mark| mark.max(now))).await;

        Ok(ValidationResult {
            valid: true,
            code: ValidationCode::OfflineValid,
            license_id: Some(payload.sub),
            features: Some(payload.cur.current_features),
            expires_at: payload.cur.current_expires_at,
            product: None,
            meta: None,
            offline_token: None,
            offline_token_expires_at: None,
            offline_token_retry_at: None,
            in_grace: None,
            grace_ends_at: None,
            device_changed: None,
            device_rebaselined: None,
            device_match_score_bp: None,
        })
    }

    /// Deactivates a device and clears the cached activation.
    pub async fn deactivate(&self, activation_id: &str) -> Result<(), AuthvonError> {
        let spec = request::deactivate(activation_id);
        let response = self.transport.execute(&spec).await?;
        let _deactivated: DeactivateResult = parse_api_response(response.status, &response.body)?;
        self.storage.delete(ACTIVATION_KEY).await?;
        Ok(())
    }

    /// Transfers the activation to this device. The destination
    /// fingerprint, name and components come from `opts` or, left `None`, from the
    /// collected identity. The source fingerprint comes from
    /// `opts.from_device_fingerprint` if given, otherwise from the cached activation
    /// (looked up *leniently* — see the module docs); if neither resolves, errors
    /// `NO_ACTIVATION`.
    pub async fn transfer_to(&self, opts: TransferOptions) -> Result<TransferResult, AuthvonError> {
        let cached_before = self.load_cached_activation_lenient().await;
        let from_fp = match opts.from_device_fingerprint {
            Some(fingerprint) => Some(fingerprint),
            None => cached_before.as_ref().map(|cached| cached.device_fingerprint.clone()),
        }
        .ok_or_else(|| AuthvonError::License {
            code: "NO_ACTIVATION".to_string(),
            message: "no cached activation and no from_device_fingerprint provided".to_string(),
            details: None,
        })?;
        let identity = if opts.to_device_fingerprint.is_none() || opts.to_device_metadata.is_none() || opts.to_device_name.is_none() {
            self.current_identity().await?
        } else {
            None
        };
        let explicit_to = opts.to_device_fingerprint.filter(|fp| !fp.is_empty());
        let to_source = FingerprintSource::of(explicit_to.is_some());
        let to_fp = match explicit_to {
            Some(fp) => fp,
            None => match &identity {
                Some(identity) => identity.fingerprint.clone(),
                None => return Err(device_fingerprint_required("pass to_device_fingerprint")),
            },
        };
        let to_name = opts.to_device_name.or_else(|| identity.as_ref().and_then(|i| i.name.clone()));
        let to_metadata = opts.to_device_metadata.or_else(|| identity.as_ref().map(|i| i.metadata.clone()));

        let license_id = self.ensure_license_id().await?;
        let req = TransferRequest {
            from_device_fingerprint: from_fp,
            to_device_fingerprint: to_fp,
            to_device_name: to_name,
            to_device_metadata: to_metadata.clone(),
        };
        let spec = request::transfer(&license_id, &req);
        let response = self.transport.execute(&spec).await?;
        let result: TransferResult = parse_api_response(response.status, &response.body)?;

        // A transfer stays within one user — the new activation
        // inherits the userRef; it carries the new device's components.
        let cached = CachedActivation {
            id: result.to.id.clone(),
            device_fingerprint: result.to.device_fingerprint.clone(),
            fingerprint_source: Some(to_source),
            device_change_accepted: false,
            token: None,
            device_metadata: to_metadata,
            user_ref: result
                .to
                .user_ref
                .clone()
                .or_else(|| cached_before.and_then(|c| c.user_ref)),
        };
        self.storage.set(ACTIVATION_KEY, &to_json(&cached)?).await?;

        Ok(result)
    }

    /// Acquires a floating-license seat and caches the lease under
    /// `LEASE_KEY`. For an **online** lease (`!lease.is_offline`), also
    /// starts a `HeartbeatScheduler` that keeps the lease alive — mirrors
    /// the TypeScript SDK's `acquireSeat()` starting its `HeartbeatScheduler` the
    /// same way. An **offline** lease starts no scheduler (there is nothing
    /// to heartbeat against — the lease is valid until its signed
    /// `expiresAt` with no server round trip).
    ///
    /// Replacing an already-running heartbeat (calling `acquire_seat` again
    /// without releasing first) simply drops the old `HeartbeatScheduler`
    /// in place, which stops it via its `Drop` impl before the new one is
    /// stored.
    ///
    /// Sends a fresh nonce and strictly verifies the server's signed
    /// response attestation via `verify_attested_with_refresh` — like `activate`, a verification failure propagates as an
    /// error; there is no offline fallback for `acquire_seat`. Key
    /// resolution happens at verify-time — see `activate`'s identical
    /// comment.
    pub async fn acquire_seat(
        &self,
        opts: AcquireSeatOptions,
    ) -> Result<LeaseResult, AuthvonError> {
        let offline = opts.offline.unwrap_or(false);
        let explicit_missing = opts.device_fingerprint.as_deref().map_or(true, str::is_empty);
        let current = if explicit_missing && offline {
            self.current_identity().await?.map(|i| i.fingerprint)
        } else {
            None
        };
        let device_fingerprint = resolve_acquire_fingerprint(opts.device_fingerprint, offline, current)?;
        let license_id = self.ensure_license_id().await?;
        let nonce = generate_nonce()?;
        let req = AcquireSeatRequest {
            device_fingerprint,
            // Mirrors the TypeScript SDK's `offline: options.offline ?? false` —
            // always sent, never omitted.
            offline: Some(offline),
            duration_seconds: opts.duration_seconds,
            nonce: Some(nonce.clone()),
        };
        let spec = request::acquire_seat(&license_id, &req);
        let response = self.transport.execute(&spec).await?;
        // see `activate`'s identical comment.
        let now = corrected_now_unix(&self.clock_skew_ms);
        let attested: attest::Attested<LeaseResult> = verify_attested_with_refresh(
            &self.transport,
            &self.public_keys,
            self.pinned,
            response.status,
            &response.body,
            &nonce,
            now,
            self.expected_issuer.as_deref(),
        )
        .await?;
        update_clock_skew(&self.clock_skew_ms, &response);
        // a verified online exchange replaces the mark with the attestation's signed iat.
        write_clock_high_water(&*self.storage, attested.iat).await;
        let lease = attested.data;

        self.storage.set(LEASE_KEY, &to_json(&lease)?).await?;

        if !lease.is_offline {
            let transport_for_heartbeat: Arc<HttpTransport> = Arc::clone(&self.transport);
            let sender: Arc<dyn HeartbeatSender> = transport_for_heartbeat;
            let storage = Arc::clone(&self.storage);
            let interval = Duration::from_secs(lease.heartbeat_interval_seconds.max(1) as u64);
            let scheduler = HeartbeatScheduler::spawn(
                sender,
                license_id.clone(),
                lease.lease_token.clone(),
                interval,
                move || {
                    let storage = Arc::clone(&storage);
                    tokio::spawn(async move {
                        let _ = storage.delete(LEASE_KEY).await;
                    });
                },
            );
            *self.heartbeat.lock().expect("heartbeat mutex poisoned") = Some(scheduler);
        }

        Ok(lease)
    }

    /// Releases the currently held floating-license seat. A silent no-op
    /// (`Ok(())`, not an error) if there's no cached lease — mirrors
    /// the TypeScript SDK's `releaseSeat()`'s `if (!cached) return;`.
    pub async fn release_seat(&self) -> Result<(), AuthvonError> {
        // Stop (and drop) any running heartbeat first — mirrors the TypeScript SDK's
        // `releaseSeat()`, which calls `this.heartbeatScheduler?.stop()`
        // right after reading the cached lease, before the network call.
        if let Some(heartbeat) = self
            .heartbeat
            .lock()
            .expect("heartbeat mutex poisoned")
            .take()
        {
            heartbeat.stop();
        }

        let cached = match self.storage.get(LEASE_KEY).await? {
            Some(raw) => raw,
            None => return Ok(()),
        };
        let lease: LeaseResult = from_json(&cached)?;

        let license_id = self.ensure_license_id().await?;
        let req = ReleaseRequest {
            lease_token: lease.lease_token,
        };
        let spec = request::release(&license_id, &req);
        let response = self.transport.execute(&spec).await?;
        let _released: ReleaseResult = parse_api_response(response.status, &response.body)?;

        self.storage.delete(LEASE_KEY).await?;
        Ok(())
    }

    /// Synchronous check against the memoized revocation list (populated
    /// via [`Self::refresh_revocation_cache`]). Returns `false` if nothing
    /// has been cached yet.
    pub fn is_revoked(&self, license_id: &str) -> bool {
        self.revocation_cache
            .lock()
            .expect("revocation_cache mutex poisoned")
            .as_ref()
            .map(|list| list.is_revoked(license_id))
            .unwrap_or(false)
    }

    /// Re-reads and re-verifies the cached revocation list from storage
    /// (never over the network — see [`Self::load_cached_revocation_list`])
    /// and memoizes it for [`Self::is_revoked`]. A no-op if nothing is
    /// cached, no public key is memoized, or the cached list fails
    /// signature verification.
    #[doc(hidden)]
    pub async fn refresh_revocation_cache(&self) -> Result<(), AuthvonError> {
        if let Some(list) = self.load_cached_revocation_list().await {
            *self
                .revocation_cache
                .lock()
                .expect("revocation_cache mutex poisoned") = Some(list);
        }
        Ok(())
    }

    /// Storage-only (never network) read of a previously-cached,
    /// signature-verified revocation list under [`REVOCATION_LIST_KEY`].
    /// Returns `None` (never an error) if nothing is cached, the cached
    /// JSON doesn't parse, no public key is memoized yet, or signature
    /// verification fails — any of those just means [`Self::validate_offline`]
    /// proceeds without a revocation check, exactly like
    /// [`verify_offline_activation`]'s `revocation: None` case.
    async fn load_cached_revocation_list(&self) -> Option<RevocationList> {
        let raw = self.storage.get(REVOCATION_LIST_KEY).await.ok().flatten()?;
        let keys: Vec<JwksKey> = self
            .public_keys
            .lock()
            .expect("public_keys mutex poisoned")
            .clone()?;
        let candidates: Vec<&JwksKey> = keys.iter().collect();
        attest::verify_each_key(&candidates, |key_material| {
            let key = attest::key_material_to_public_key(key_material)?;
            parse_and_verify(&raw, &key)
        })
        .ok()
    }

    /// The most recently measured clock skew (local minus server clock, in
    /// milliseconds), captured from the `Date` response header of the most
    /// recent successful [`Self::validate`] call. `0` if no online
    /// validation has succeeded yet.
    pub fn get_clock_skew_ms(&self) -> i64 {
        *self
            .clock_skew_ms
            .lock()
            .expect("clock_skew_ms mutex poisoned")
    }

    /// Enqueues one usage event per `(meter_name, quantity)` pair for later
    /// batched reporting — see `crate::usage_queue`. Never blocks on
    /// network I/O; the events are flushed later, either automatically (on
    /// a timer or once the batch threshold is reached) or via
    /// [`Self::flush_usage`].
    pub fn report_usage(&self, report: HashMap<String, f64>) {
        self.usage_queue.report_usage(report);
    }

    /// Forces an immediate flush of any buffered usage events, returning the
    /// server's report result (or `None` if the buffer was empty — nothing
    /// to send).
    pub async fn flush_usage(&self) -> Result<Option<UsageReportResult>, AuthvonError> {
        self.usage_queue.flush_usage().await
    }

    /// Fetches the current per-meter usage state directly from the server
    /// (`GET /v1/licenses/:id/usage`) — bypasses the local buffer entirely.
    pub async fn get_usage(&self) -> Result<Vec<MeterState>, AuthvonError> {
        self.usage_queue.get_usage().await
    }

    /// Checks whether a newer artifact is available for
    /// `opts.platform`/`opts.arch`/`opts.channel` (default `"stable"`),
    /// optionally narrowed by `opts.current_version`. The product id comes
    /// from the authenticated license (`/v1/licenses/me`, cached), exactly
    /// as in the TypeScript SDK's `checkForUpdate` — there is no cross-product
    /// update check. Returns `Ok(None)` (not an error) when no artifact
    /// matches — see `crate::download::parse_nullable_artifact_response`
    /// for why a generic `parse_api_response` can't be used directly here.
    pub async fn check_for_update(
        &self,
        opts: CheckUpdateOptions,
    ) -> Result<Option<LatestArtifactResult>, AuthvonError> {
        let product_id = self.ensure_product_id().await?;
        let spec = request::check_for_update(
            &product_id,
            &opts.platform,
            &opts.arch,
            opts.channel.as_deref(),
            opts.current_version.as_deref(),
        );
        let response = self.transport.execute(&spec).await?;
        download::parse_nullable_artifact_response(response.status, &response.body)
    }

    /// Fetches a signed, time-limited download URL for `artifact_id`
    /// (`POST /v1/artifacts/:id/download-url`, license-key auth — no
    /// `license_id` is sent, mirroring the TypeScript SDK's `downloadArtifact`'s
    /// empty `{}` body), then streams it to `options.dest_path` with
    /// incremental SHA-256 verification and `Range`-based resume — see
    /// `crate::download::download_artifact_from_url` for the streaming
    /// implementation. That streaming GET deliberately does **not** go
    /// through `HttpTransport::execute` (which always attaches
    /// `Authorization: License <key>` — wrong for a signed URL that is
    /// already its own bearer capability); it uses
    /// `HttpTransport::download_client`, which has a connect and an idle (per-read)
    /// timeout but no total deadline. A failure mid-stream keeps the partial file for a
    /// later `resume`; only a SHA-256 mismatch deletes it.
    pub async fn download_artifact(
        &self,
        artifact_id: &str,
        options: DownloadOptions,
    ) -> Result<DownloadResult, AuthvonError> {
        let req = DownloadUrlRequest { license_id: None };
        let spec = request::download_url(artifact_id, &req);
        let response = self.transport.execute(&spec).await?;
        let meta: DownloadUrl = parse_api_response(response.status, &response.body)?;

        download::download_artifact_from_url(self.transport.download_client(), meta, options).await
    }

    /// Starts this client's background machinery: currently, the revocation
    /// list poller (re-fetches `/v1/.well-known/revocation-list.json` every
    /// `revocation_check_interval_seconds`, keeping [`Self::is_revoked`]
    /// fresh for offline validation). Idempotent — calling `start()` again
    /// while already started is a no-op.
    ///
    /// Requires a public key: resolves the key set via
    /// [`Self::ensure_public_keys`] (fetching `/v1/.well-known/jwks.json`
    /// if none is pinned) before the poller can start; propagates that
    /// failure and leaves the client in the not-started state so a caller
    /// can retry.
    ///
    /// The poller shares `self.public_keys` (an `Arc<Mutex<...>>`, not a
    /// copy) with the rest of the client for as long as it runs — a
    /// rotation-driven refresh from ANY source (this poller's own
    /// refetch-once-on-signature-failure, or an
    /// [`Self::ensure_public_keys`]/attested-call-triggered refresh
    /// elsewhere) is visible on the very next tick. A prior version of this
    /// method resolved a single `PublicKey` up front and captured it BY
    /// VALUE into the spawned task's closure — a rotation performed after
    /// `start()` had already run would then never reach the running
    /// poller at all, since the captured value never changes. Sharing the
    /// live `Arc` (plus `self.pinned`, a `Copy` `bool`) instead of a
    /// snapshot value is what fixes that.
    ///
    /// The heartbeat scheduler (for floating leases) and the usage queue's
    /// own background flush timer are **not** gated by `start()`/`stop()` —
    /// they run for the lifetime of an acquired lease / the client itself,
    /// same as the TypeScript SDK's client module (whose `start()`/`stop()` only ever touched the
    /// revocation poller).
    pub async fn start(&self) -> Result<(), AuthvonError> {
        if self.revocation_poll_started.swap(true, Ordering::SeqCst) {
            return Ok(());
        }

        if let Err(err) = self.ensure_public_keys(false).await {
            self.revocation_poll_started.store(false, Ordering::SeqCst);
            return Err(err);
        }

        // Best-effort prime: a failed first fetch (e.g. offline at startup)
        // shouldn't prevent `start()` from succeeding — the poller below
        // will keep retrying on its own schedule, same as the TS original.
        let _ = fetch_and_cache_revocation_list(
            &self.transport,
            &*self.storage,
            &self.revocation_cache,
            &self.public_keys,
            self.pinned,
            &self.clock_skew_ms,
        )
        .await;

        let transport = Arc::clone(&self.transport);
        let storage = Arc::clone(&self.storage);
        let revocation_cache = Arc::clone(&self.revocation_cache);
        let public_keys = Arc::clone(&self.public_keys);
        let clock_skew_ms = Arc::clone(&self.clock_skew_ms);
        let pinned = self.pinned;
        let interval = Duration::from_secs(self.revocation_check_interval_seconds.max(1));
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval_at(Instant::now() + interval, interval);
            loop {
                ticker.tick().await;
                let _ = fetch_and_cache_revocation_list(
                    &transport,
                    &*storage,
                    &revocation_cache,
                    &public_keys,
                    pinned,
                    &clock_skew_ms,
                )
                .await;
            }
        });

        *self
            .revocation_poll_handle
            .lock()
            .expect("revocation_poll_handle mutex poisoned") = Some(handle);
        Ok(())
    }

    /// Stops this client's background machinery: cancels the revocation
    /// poller (if [`Self::start`] was called) and any running heartbeat
    /// scheduler, then drains the usage queue with one final best-effort
    /// flush. Safe to call more than once (double-`stop` is a no-op the
    /// second time — nothing left to cancel or drain).
    pub async fn stop(&self) {
        self.revocation_poll_started.store(false, Ordering::SeqCst);

        let poll_handle = self
            .revocation_poll_handle
            .lock()
            .expect("revocation_poll_handle mutex poisoned")
            .take();
        if let Some(handle) = poll_handle {
            handle.abort();
        }

        let heartbeat = self
            .heartbeat
            .lock()
            .expect("heartbeat mutex poisoned")
            .take();
        if let Some(heartbeat) = heartbeat {
            heartbeat.stop();
        }

        self.usage_queue.stop().await;
    }

    /// Best-effort: registers a background task that drains the usage queue
    /// and releases the current floating-license seat (if any) when the
    /// process receives SIGINT (or, on unix, SIGTERM), then exits — mirrors
    /// the TypeScript SDK's `registerExitCleanup()` (`process.once("SIGINT"/
    /// "SIGTERM", ...)`). Idempotent: a second call is a no-op.
    ///
    /// Requires `Arc<Self>` (not just `&self`) since the signal-waiting task
    /// must outlive the call to this method. Purely opt-in — nothing calls
    /// this automatically.
    pub fn register_exit_cleanup(self: &Arc<Self>) {
        if self.exit_cleanup_registered.swap(true, Ordering::SeqCst) {
            return;
        }

        let client = Arc::clone(self);
        tokio::spawn(async move {
            wait_for_exit_signal().await;
            let _ = client.flush_usage().await;
            let _ = client.release_seat().await;
            std::process::exit(0);
        });
    }
}

/// Waits for a process-termination signal: SIGINT on every platform, plus
/// SIGTERM on unix (mirrors the TypeScript SDK's `process.once("SIGINT", ...)` /
/// `process.once("SIGTERM", ...)`). Best-effort — if signal registration
/// itself fails, simply never resolves (the exit-cleanup task just never
/// fires; the process can still be killed the hard way).
async fn wait_for_exit_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(sigterm) => sigterm,
                Err(_) => {
                    // Fall back to ctrl_c-only if SIGTERM registration fails.
                    let _ = tokio::signal::ctrl_c().await;
                    return;
                }
            };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::MemoryAdapter;

    const FIXTURE_LICENSE_ID: &str = "a1111111-1111-4111-8111-111111111111";
    const ACTIVATION_TOKEN_JWT: &str = include_str!("../../fixtures/activation_token.jwt");
    const JWKS_JSON: &str = include_str!("../../fixtures/jwks.json");
    const REVOCATION_LIST_JSON: &str = include_str!("../../fixtures/revocation_list.json");

    fn test_config(storage: MemoryAdapter) -> ClientConfig {
        ClientConfig::new("http://127.0.0.1:9599", "lic_test_key")
            .with_public_key(JWKS_JSON)
            .with_storage(crate::storage::Storage::Custom(Box::new(storage)))
    }

    #[test]
    fn now_unix_returns_a_sane_value() {
        // Sane lower bound: 2026-01-01T00:00:00Z (unix 1_767_225_600) — well
        // after this SDK was written, so any correct clock read is above it.
        // Sane upper bound: comfortably beyond "now" with room to spare.
        let value = now_unix();
        assert!(
            value > 1_767_225_600,
            "now_unix() looked too small: {value}"
        );
        assert!(
            value < 4_102_444_800,
            "now_unix() looked too large: {value}"
        );
    }

    #[test]
    fn parse_http_date_to_epoch_ms_parses_imf_fixdate() {
        // 2026-01-01T00:00:00Z == 1_767_225_600 (the fixtures' own iat/nbf).
        let parsed = parse_http_date_to_epoch_ms("Thu, 01 Jan 2026 00:00:00 GMT");
        assert_eq!(parsed, Some(1_767_225_600_000));

        assert_eq!(parse_http_date_to_epoch_ms("not a date"), None);
    }

    /// `AuthvonClient::new` is a plain synchronous fn, and must
    /// never panic when called with no ambient Tokio runtime — e.g. a host
    /// application constructing a client at module-init time, before its own
    /// `#[tokio::main]` body runs. Before the fix, `new` transitively called
    /// `UsageQueue::new`, which unconditionally called `tokio::spawn` for
    /// its auto-flush ticker — `tokio::spawn` panics outright with no
    /// runtime, so *this exact test* (a plain `#[test]`, deliberately not
    /// `#[tokio::test]`, so there truly is no runtime anywhere on this
    /// thread) used to abort the whole test binary.
    ///
    /// Also exercises `report_usage`'s own threshold-triggered spawn (via
    /// `.with_usage_flush_batch_size(1)`, so a single call crosses the
    /// threshold) — that spawn needed the identical guard, since it's
    /// reachable from this same off-runtime construction path.
    #[test]
    fn new_does_not_panic_outside_a_tokio_runtime() {
        let config = test_config(MemoryAdapter::new()).with_usage_flush_batch_size(1);
        let client =
            AuthvonClient::new(config).expect("construction off-runtime must not panic or fail");
        assert_eq!(client.get_clock_skew_ms(), 0);

        // Also must not panic (auto-flush is simply a no-op without a
        // runtime to spawn onto — see `UsageQueue::report_usage`'s guard).
        let mut report = HashMap::new();
        report.insert("meter-a".to_string(), 1.0);
        client.report_usage(report);
    }

    #[tokio::test]
    async fn constructs_a_client_against_a_loopback_base_url() {
        let client = AuthvonClient::new(test_config(MemoryAdapter::new()))
            .expect("client construction should succeed for a loopback base_url");
        assert_eq!(client.get_clock_skew_ms(), 0);
    }

    #[tokio::test]
    async fn validate_offline_verifies_the_cached_fixture_token() {
        let client = AuthvonClient::new(test_config(MemoryAdapter::new()))
            .expect("client construction should succeed");
        // The fixture token's `first_conn_by` is long past: record a fresh
        // fetch so the freshness rule passes. Written through the
        // client's (license-key-namespaced) storage, not the raw adapter.
        client
            .storage
            .set(REVOCATION_FETCHED_AT_KEY, &now_unix().to_string())
            .await
            .unwrap();

        let cached = CachedActivation {
            id: "activation-id-does-not-matter".to_string(),
            device_fingerprint: "fp-does-not-matter".to_string(),
            fingerprint_source: None,
            device_change_accepted: false,
            token: Some(ACTIVATION_TOKEN_JWT.trim().to_string()),
            device_metadata: None,
            user_ref: None,
        };
        client
            .storage
            .set(ACTIVATION_KEY, &to_json(&cached).unwrap())
            .await
            .unwrap();

        let result = client
            .validate_offline(None)
            .await
            .expect("offline validation of the golden fixture token should succeed");

        assert!(result.valid);
        assert_eq!(result.code, ValidationCode::OfflineValid);
        assert_eq!(result.license_id.as_deref(), Some(FIXTURE_LICENSE_ID));
        assert_eq!(
            result.features,
            Some(vec!["core".to_string(), "reporting".to_string()])
        );
        assert_eq!(result.meta, None);
    }

    /// Seeds the fixture activation token (and a fresh revocation fetch) into a
    /// client built from `config`.
    async fn client_with_cached_fixture_token(config: ClientConfig) -> AuthvonClient {
        let client = AuthvonClient::new(config).expect("client construction should succeed");
        client
            .storage
            .set(REVOCATION_FETCHED_AT_KEY, &now_unix().to_string())
            .await
            .unwrap();
        let cached = CachedActivation {
            id: "activation-id-does-not-matter".to_string(),
            device_fingerprint: "fp-does-not-matter".to_string(),
            fingerprint_source: None,
            device_change_accepted: false,
            token: Some(ACTIVATION_TOKEN_JWT.trim().to_string()),
            device_metadata: None,
            user_ref: None,
        };
        client
            .storage
            .set(ACTIVATION_KEY, &to_json(&cached).unwrap())
            .await
            .unwrap();
        client
    }

    /// `ClientConfig::expected_issuer` is checked on the cached
    /// offline token. The fixture is signed with `iss = "http://localhost:1360"`.
    #[tokio::test]
    async fn validate_offline_accepts_the_configured_issuer_with_a_trailing_slash() {
        let config = test_config(MemoryAdapter::new()).with_expected_issuer("http://localhost:1360/");
        let result = client_with_cached_fixture_token(config)
            .await
            .validate_offline(None)
            .await
            .expect("a matching issuer must validate");
        assert!(result.valid);
    }

    #[tokio::test]
    async fn validate_offline_refuses_a_token_from_another_issuer() {
        let config = test_config(MemoryAdapter::new()).with_expected_issuer("https://licenses.trexolab.com");
        let err = client_with_cached_fixture_token(config)
            .await
            .validate_offline(None)
            .await
            .expect_err("a token from another issuer must not validate");
        assert_eq!(
            err,
            AuthvonError::IssuerMismatch {
                expected: "https://licenses.trexolab.com".to_string(),
                found: "http://localhost:1360".to_string(),
            }
        );
    }

    #[tokio::test]
    async fn validate_offline_skips_the_issuer_check_for_an_empty_expected_issuer() {
        let config = test_config(MemoryAdapter::new()).with_expected_issuer("");
        let result = client_with_cached_fixture_token(config)
            .await
            .validate_offline(None)
            .await
            .expect("an empty expected issuer means not given");
        assert!(result.valid);
    }

    fn seeded_activation(token: Option<&str>) -> CachedActivation {
        CachedActivation {
            id: "activation-id".to_string(),
            device_fingerprint: "fp".to_string(),
            fingerprint_source: None,
            device_change_accepted: false,
            token: token.map(str::to_string),
            device_metadata: None,
            user_ref: None,
        }
    }

    #[tokio::test]
    async fn activation_token_returns_the_cached_token_unchanged_and_it_verifies() {
        let client = AuthvonClient::new(test_config(MemoryAdapter::new())).expect("client");
        let token = ACTIVATION_TOKEN_JWT.trim();
        client
            .storage
            .set(ACTIVATION_KEY, &to_json(&seeded_activation(Some(token))).unwrap())
            .await
            .unwrap();

        let got = client.activation_token().await;
        assert_eq!(got.as_deref(), Some(token), "the string the server signed, byte for byte");

        // It is the token `verify_activation_token` takes, with the pinned key.
        let key = authvon_core::jwks::from_jwks_json(JWKS_JSON).expect("fixture key");
        let payload = authvon_core::tokens::verify_activation_token(&got.unwrap(), &key, now_unix(), None)
            .expect("the returned token verifies as it is");
        assert_eq!(payload.sub, FIXTURE_LICENSE_ID);
    }

    #[tokio::test]
    async fn activation_token_is_none_without_an_activation_or_without_a_token() {
        let client = AuthvonClient::new(test_config(MemoryAdapter::new())).expect("client");
        // Nothing cached: not activated.
        assert_eq!(client.activation_token().await, None);
        // Activated, but no offline token cached yet (the server issues it on a valid validate()).
        client
            .storage
            .set(ACTIVATION_KEY, &to_json(&seeded_activation(None)).unwrap())
            .await
            .unwrap();
        assert_eq!(client.activation_token().await, None);
        // An empty token is no token.
        client
            .storage
            .set(ACTIVATION_KEY, &to_json(&seeded_activation(Some(""))).unwrap())
            .await
            .unwrap();
        assert_eq!(client.activation_token().await, None);
        // An unreadable entry is not an error either.
        client.storage.set(ACTIVATION_KEY, "not json").await.unwrap();
        assert_eq!(client.activation_token().await, None);
    }

    #[tokio::test]
    async fn activation_token_reads_only_and_never_writes_the_cache() {
        let client = AuthvonClient::new(test_config(MemoryAdapter::new())).expect("client");
        let stored = to_json(&seeded_activation(Some(ACTIVATION_TOKEN_JWT.trim()))).unwrap();
        client.storage.set(ACTIVATION_KEY, &stored).await.unwrap();
        for _ in 0..3 {
            let _ = client.activation_token().await;
        }
        assert_eq!(client.storage.get(ACTIVATION_KEY).await.unwrap().as_deref(), Some(stored.as_str()));
        // And it touched nothing else: no clock mark, no revocation stamp, no license id.
        for key in [REVOCATION_FETCHED_AT_KEY, "license-id", "last-validation"] {
            assert_eq!(client.storage.get(key).await.unwrap(), None, "{key} must stay unset");
        }
    }

    #[tokio::test]
    async fn validate_offline_fails_with_no_cached_token() {
        let client = AuthvonClient::new(test_config(MemoryAdapter::new()))
            .expect("client construction should succeed");

        let err = client
            .validate_offline(None)
            .await
            .expect_err("offline validation with nothing cached should fail");
        match err {
            AuthvonError::License { code, .. } => assert_eq!(code, "NO_OFFLINE_TOKEN"),
            other => panic!("expected AuthvonError::License(NO_OFFLINE_TOKEN), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn validate_offline_fails_without_a_memoized_public_key() {
        let storage = MemoryAdapter::new();
        // No `.with_public_key(...)` this time.
        let config = ClientConfig::new("http://127.0.0.1:9599", "lic_test_key")
            .with_storage(crate::storage::Storage::Custom(Box::new(storage)));
        let client = AuthvonClient::new(config).expect("client construction should succeed");

        let cached = CachedActivation {
            id: "activation-id".to_string(),
            device_fingerprint: "fp".to_string(),
            fingerprint_source: None,
            device_change_accepted: false,
            token: Some(ACTIVATION_TOKEN_JWT.trim().to_string()),
            device_metadata: None,
            user_ref: None,
        };
        client
            .storage
            .set(ACTIVATION_KEY, &to_json(&cached).unwrap())
            .await
            .unwrap();

        let err = client
            .validate_offline(None)
            .await
            .expect_err("offline validation without a memoized public key should fail");
        match err {
            AuthvonError::License { code, .. } => assert_eq!(code, "NO_PUBLIC_KEY"),
            other => panic!("expected AuthvonError::License(NO_PUBLIC_KEY), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn is_revoked_reflects_the_seeded_revocation_list_after_refresh() {
        let storage = MemoryAdapter::new();
        let client =
            AuthvonClient::new(test_config(storage)).expect("client construction should succeed");

        // Not cached/refreshed yet: no license looks revoked.
        assert!(!client.is_revoked(FIXTURE_LICENSE_ID));

        client
            .storage
            .set(REVOCATION_LIST_KEY, REVOCATION_LIST_JSON)
            .await
            .unwrap();
        client
            .refresh_revocation_cache()
            .await
            .expect("refresh_revocation_cache should succeed for a validly-signed fixture list");

        for revoked_id in [
            "e1111111-1111-4111-8111-111111111111",
            "e2222222-2222-4222-8222-222222222222",
            "e3333333-3333-4333-8333-333333333333",
        ] {
            assert!(
                client.is_revoked(revoked_id),
                "expected {revoked_id} to be revoked per the fixture list"
            );
        }
        assert!(!client.is_revoked(FIXTURE_LICENSE_ID));
        assert!(!client.is_revoked("some-unknown-license-id"));
    }

    // ── pure helpers (their tests moved here from tests/ when the helpers left the public API) ──

    /// The offline-seat device rule: an explicit fingerprint wins, an online seat needs
    /// none, an offline seat falls back to the cached activation and otherwise fails locally.
    #[test]
    fn resolve_acquire_fingerprint_rules() {
            assert_eq!(resolve_acquire_fingerprint(Some("x".into()), true, Some("c".into())).unwrap(), Some("x".to_string()));
        assert_eq!(resolve_acquire_fingerprint(None, false, None).unwrap(), None);
        assert_eq!(resolve_acquire_fingerprint(None, true, Some("c".into())).unwrap(), Some("c".to_string()));
        match resolve_acquire_fingerprint(None, true, None) {
            Err(AuthvonError::License { code, .. }) => assert_eq!(code, "DEVICE_FINGERPRINT_REQUIRED"),
            other => panic!("expected DEVICE_FINGERPRINT_REQUIRED, got {other:?}"),
        }
    }

    /// An empty fingerprint is treated like a missing one, as the TypeScript SDK does: an offline
    /// seat falls back to the cached activation (the server would answer 400 to an explicit ""),
    /// an online seat sends none, and an empty cached value does not count either.
    #[test]
    fn resolve_acquire_fingerprint_treats_empty_as_absent() {
            assert_eq!(resolve_acquire_fingerprint(Some("".into()), true, Some("fp".into())).unwrap(), Some("fp".to_string()));
        assert_eq!(resolve_acquire_fingerprint(Some("".into()), false, Some("fp".into())).unwrap(), None);
        match resolve_acquire_fingerprint(Some("".into()), true, None) {
            Err(AuthvonError::License { code, .. }) => assert_eq!(code, "DEVICE_FINGERPRINT_REQUIRED"),
            other => panic!("expected DEVICE_FINGERPRINT_REQUIRED, got {other:?}"),
        }
        match resolve_acquire_fingerprint(None, true, Some("".into())) {
            Err(AuthvonError::License { code, .. }) => assert_eq!(code, "DEVICE_FINGERPRINT_REQUIRED"),
            other => panic!("expected DEVICE_FINGERPRINT_REQUIRED, got {other:?}"),
        }
    }

    fn merge_result(valid: bool, token: Option<&str>) -> ValidationResult {
        serde_json::from_value(serde_json::json!({
            "valid": valid,
            "code": if valid { "VALID" } else { "EXPIRED" },
            "offlineToken": token,
        }))
        .expect("result should deserialize")
    }

    #[test]
    fn merge_offline_token_replaces_the_cached_token_on_a_valid_result() {
        let out = merge_offline_token(
            r#"{"id":"a1","deviceFingerprint":"fp","token":"old"}"#,
            &merge_result(true, Some("new")),
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["token"], "new");
        assert_eq!(v["deviceFingerprint"], "fp");
    }

    #[test]
    fn merge_offline_token_is_a_noop_without_a_token() {
        assert!(merge_offline_token(
            r#"{"id":"a1","deviceFingerprint":"fp","token":"old"}"#,
            &merge_result(true, None)
        )
        .is_none());
    }

    #[test]
    fn merge_offline_token_is_a_noop_for_a_non_valid_result() {
        assert!(merge_offline_token(
            r#"{"id":"a1","deviceFingerprint":"fp"}"#,
            &merge_result(false, Some("x"))
        )
        .is_none());
    }

    #[test]
    fn revocation_refresh_due_rules() {
        assert!(revocation_refresh_due(false, Some(1_000), 3600, 1_001), "no list => due");
        assert!(revocation_refresh_due(true, None, 3600, 1_000), "list but no fetched_at => due");
        assert!(revocation_refresh_due(true, Some(1_000), 3600, 1_000 + 3601), "older than interval => due");
        assert!(!revocation_refresh_due(true, Some(1_000), 3600, 1_000 + 3600), "exactly interval => not due");
        assert!(!revocation_refresh_due(true, Some(1_000), 3600, 1_010), "younger => not due");
    }

    #[test]
    fn refresh_due_does_not_overflow_on_a_garbled_stamp() {
        assert!(revocation_refresh_due(true, Some(i64::MIN), 3600, 1_800_000_000));
    }
}
