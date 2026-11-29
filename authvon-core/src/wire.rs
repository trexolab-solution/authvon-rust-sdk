//! `/v1` wire DTOs (serde) for every server operation — activate, validate,
//! acquire-seat/heartbeat/release, usage report/meters, checkForUpdate,
//! download-url, transfer, deactivate, `/licenses/me` — plus the
//! validation-code enum, request builders, and response parsers.
//!
//! **Casing rule (the one gotcha this module exists to get right):** every
//! shape here is `camelCase` on the wire — reproduced via
//! `#[serde(rename_all = "camelCase")]` on idiomatic snake_case Rust field
//! names — **except [`DownloadUrl`]**, the response body of
//! `POST /v1/artifacts/:id/download-url`, which the server emits in
//! `snake_case` (see the Authvon server's artifact module,
//! the `getDownloadUrl` return value: `download_url`/`expires_at`/
//! `size_bytes`/`content_type`/etc.) — confirmed against both the server
//! source and the TypeScript SDK's `DownloadUrlResult` (which is
//! *also* declared snake_case, matching runtime exactly). `DownloadUrl`
//! therefore has no `rename_all` attribute — its Rust field names already
//! are the wire field names.
//!
//! Field names, optionality, and shapes are copied from
//! the TypeScript SDK's types module (the SDK's own request/response DTOs —
//! the primary source of truth), cross-checked
//! against the actual server route handlers in
//! the Authvon server's SDK routes and
//! the Authvon server's artifact download-URL route
//! wherever a shape wasn't fully pinned down by the SDK types alone (e.g.
//! `UsageReportResult`'s wire shape is `{accepted, duplicates, blocked,
//! meters}`, the same as the TS SDK's).
//!
//! Every optional field is `Option<T>` with no `#[serde(default)]`
//! attribute needed — `serde_derive` special-cases fields whose type is
//! textually `Option<...>` to default to `None` when the JSON key is
//! entirely absent (in addition to the normal handling of an explicit
//! `null`). Request DTOs additionally use
//! `#[serde(skip_serializing_if = "Option::is_none")]` on their `Option`
//! fields so a builder that never sets an optional field serializes it as a
//! genuinely absent key, mirroring how `JSON.stringify` drops `undefined`
//! properties in the TS SDK.

use serde::{Deserialize, Serialize};
use serde_json::Value;

// ─────────────────────────────────────────────────────────────────────────
// Envelope — `apiSuccess`/`apiError` from
// the Authvon server's api-response module.
// ─────────────────────────────────────────────────────────────────────────

/// The `apiSuccess`/`apiError` envelope every `/v1` response is wrapped in:
/// `{success: true, data: T}` or `{success: false, error: {code, message,
/// details?}}`. Modeled as one struct (rather than an untagged enum) so a
/// caller can always parse the envelope first and then decide how to handle
/// `data`/`error` — both fields are `Option` because only one of them is
/// ever present for a given `success` value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiResponse<T> {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
}

/// The `error` object of a failed `apiError()` envelope. `details` is kept
/// as a permissive `serde_json::Value` rather than a strict struct — server
/// error `details` shapes vary per error code (validation issue arrays,
/// scope-mismatch `{expected, actual}` blobs, etc.) and this crate has no
/// stake in enumerating all of them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiError {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

// ─────────────────────────────────────────────────────────────────────────
// Validation-code enum — the Authvon server's validation-codes module.
// ─────────────────────────────────────────────────────────────────────────

/// Granular license-validation result code, always returned alongside HTTP
/// 200 from `POST /v1/licenses/:id/validate`. Mirrors
/// the Authvon server's `VALIDATION_CODES`
/// map exactly — one variant per `SCREAMING_SNAKE_CASE` string value.
///
/// `Unknown(String)` is the catch-all for any code string not in the list
/// above: deserializing preserves the exact literal the server sent
/// (instead of discarding it), so a client build never breaks outright if
/// the server adds a new code before the crate is updated, *and* a caller
/// inspecting an unrecognized code (e.g. for logging/telemetry, or a cached
/// [`ValidationResult`] round-tripped back through [`Serialize`]) still sees
/// what it actually was. `#[serde(other)]`'s built-in "unknown variant"
/// fallback can only ever produce a unit variant — it has no mechanism to
/// thread the original string through — so this can't use the derive
/// machinery for the fallback case and instead hand-rolls both directions
/// below.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationCode {
    Valid,
    NotFound,
    Suspended,
    Expired,
    Revoked,
    NoDevice,
    FingerprintMismatch,
    EntitlementsMissing,
    ProductScopeMismatch,
    UserScopeMismatch,
    /// A floating license has no live seat lease; floating policies are gated
    /// on a current lease instead of a device activation.
    NoActiveLease,
    /// The device's hardware components no longer match the activation
    /// closely enough (fuzzy device binding).
    DeviceBindingMismatch,
    /// The license's policy uses the `user` activation model and the
    /// request carried no `userRef`.
    UserRefRequired,
    /// The device's activation is bound to a different `userRef`.
    UserMismatch,
    /// Set by the SDK, never by the server: the result came from the cached offline
    /// activation token, verified locally, not from the server. The
    /// TypeScript SDK returns the same string.
    OfflineValid,
    /// Any code string not recognized above (forward-compat fallback) —
    /// carries the original literal string so it survives a
    /// deserialize → serialize round trip unchanged.
    Unknown(String),
}

impl ValidationCode {
    /// The exact `SCREAMING_SNAKE_CASE` wire string for a known variant, or
    /// the preserved literal for [`ValidationCode::Unknown`]. Backs the
    /// [`Serialize`] impl below; also handy for callers that want the raw
    /// wire value without a full `match`.
    pub fn as_wire_str(&self) -> &str {
        match self {
            ValidationCode::Valid => "VALID",
            ValidationCode::NotFound => "NOT_FOUND",
            ValidationCode::Suspended => "SUSPENDED",
            ValidationCode::Expired => "EXPIRED",
            ValidationCode::Revoked => "REVOKED",
            ValidationCode::NoDevice => "NO_DEVICE",
            ValidationCode::FingerprintMismatch => "FINGERPRINT_MISMATCH",
            ValidationCode::EntitlementsMissing => "ENTITLEMENTS_MISSING",
            ValidationCode::ProductScopeMismatch => "PRODUCT_SCOPE_MISMATCH",
            ValidationCode::UserScopeMismatch => "USER_SCOPE_MISMATCH",
            ValidationCode::NoActiveLease => "NO_ACTIVE_LEASE",
            ValidationCode::DeviceBindingMismatch => "DEVICE_BINDING_MISMATCH",
            ValidationCode::UserRefRequired => "USER_REF_REQUIRED",
            ValidationCode::UserMismatch => "USER_MISMATCH",
            ValidationCode::OfflineValid => "OFFLINE_VALID",
            ValidationCode::Unknown(raw) => raw,
        }
    }
}

impl<'de> Deserialize<'de> for ValidationCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(match raw.as_str() {
            "VALID" => ValidationCode::Valid,
            "NOT_FOUND" => ValidationCode::NotFound,
            "SUSPENDED" => ValidationCode::Suspended,
            "EXPIRED" => ValidationCode::Expired,
            "REVOKED" => ValidationCode::Revoked,
            "NO_DEVICE" => ValidationCode::NoDevice,
            "FINGERPRINT_MISMATCH" => ValidationCode::FingerprintMismatch,
            "ENTITLEMENTS_MISSING" => ValidationCode::EntitlementsMissing,
            "PRODUCT_SCOPE_MISMATCH" => ValidationCode::ProductScopeMismatch,
            "USER_SCOPE_MISMATCH" => ValidationCode::UserScopeMismatch,
            "NO_ACTIVE_LEASE" => ValidationCode::NoActiveLease,
            "DEVICE_BINDING_MISMATCH" => ValidationCode::DeviceBindingMismatch,
            "USER_REF_REQUIRED" => ValidationCode::UserRefRequired,
            "USER_MISMATCH" => ValidationCode::UserMismatch,
            "OFFLINE_VALID" => ValidationCode::OfflineValid,
            _ => ValidationCode::Unknown(raw),
        })
    }
}

impl Serialize for ValidationCode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_wire_str())
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Shared sub-shapes
// ─────────────────────────────────────────────────────────────────────────

/// The minimal product projection embedded in [`ValidationResult::product`]
/// — `{id, name}`, matching the `license.product` relation the server's
/// `/v1/licenses/:id/validate` handler selects (`columns: { id: true, name:
/// true }` in the Authvon server's SDK routes).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Product {
    pub id: String,
    pub name: String,
}

// ─────────────────────────────────────────────────────────────────────────
// Request bodies
// ─────────────────────────────────────────────────────────────────────────

/// Body of `POST /v1/licenses/:id/activate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivateRequest {
    pub device_fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    /// Arbitrary hardware-component map (`Record<string, unknown>` on the
    /// TS side) — kept as `serde_json::Value` since the crate has no
    /// opinion on its shape.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_metadata: Option<Value>,
    /// Stable identifier of the end user on this device.
    /// Required by the server when the license's policy uses the `user`
    /// activation model; stored but not enforced otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_ref: Option<String>,
    /// Anti-replay nonce (see [`crate::nonce`]). `#[serde(skip_serializing_if)]` so a request
    /// built without one serializes **byte-identical** to before this field
    /// existed — an older server doesn't look for `nonce` at all, and a
    /// transport that hasn't opted into anti-replay yet must not change the
    /// wire shape it sends. Nothing in this crate attaches one
    /// automatically; that's a transport's choice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

/// The optional `scope` block of [`ValidateRequest`] — narrows validation
/// to a specific product / entitlement set / customer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidateScope {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entitlements: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

/// Body of `POST /v1/licenses/:id/validate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidateRequest {
    pub device_fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<ValidateScope>,
    /// Current hardware-component map, same shape as
    /// [`ActivateRequest::device_metadata`] — lets the server accept a
    /// changed fingerprint by fuzzy component matching.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_metadata: Option<Value>,
    /// End-user reference — see [`ActivateRequest::user_ref`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_ref: Option<String>,
    /// Anti-replay nonce — see [`ActivateRequest::nonce`]'s doc comment for
    /// the non-breaking rationale (identical here).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

/// Body of `POST /v1/licenses/:id/acquire-seat`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcquireSeatRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<i64>,
    /// Anti-replay nonce — see [`ActivateRequest::nonce`]'s doc comment for
    /// the non-breaking rationale (identical here).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

/// Body of `POST /v1/licenses/:id/heartbeat` (extend a floating lease).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeartbeatRequest {
    pub lease_token: String,
}

/// Body of `POST /v1/licenses/:id/release` (free a floating seat).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseRequest {
    pub lease_token: String,
}

/// One metered-usage event, as sent in [`UsageReportRequest::events`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageEvent {
    pub meter_name: String,
    pub quantity: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reported_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

/// Body of `POST /v1/licenses/:id/usage` (report metered usage events).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageReportRequest {
    pub events: Vec<UsageEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_identifier: Option<String>,
}

/// Body of `POST /v1/licenses/:id/transfer`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferRequest {
    pub from_device_fingerprint: String,
    pub to_device_fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_device_metadata: Option<Value>,
}

/// Body of `POST /v1/artifacts/:id/download-url`. `license_id` is required
/// only when authenticating with `X-API-Key` (a vendor backend acting on
/// behalf of a license); it must be omitted when authenticating with
/// `Authorization: License <key>` (the license is then implicit). This
/// request body is (unlike the response) camelCase on the wire — see
/// the Authvon server's
/// `t.Object({ licenseId: t.Optional(t.String(...)) })`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadUrlRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license_id: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────
// Response bodies
// ─────────────────────────────────────────────────────────────────────────

/// An activation record, as returned by activate/transfer (and embedded in
/// [`TransferResult`]). Mirrors the TypeScript SDK's
/// `Activation` interface field-for-field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Activation {
    pub id: String,
    pub license_id: String,
    pub device_fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    /// One of `"active"`, `"deactivated"`, `"transferred"`, `"stale"`,
    /// `"revoked"` — kept as a plain `String` (not an enum) so this crate
    /// stays forward-compatible with a new status value landing on the
    /// server before the crate is updated.
    pub status: String,
    pub activated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<String>,
    /// End-user reference the activation is bound to; `null`
    /// / absent when none was sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_ref: Option<String>,
}

/// Response of `POST /v1/licenses/:id/validate`. Every licence outcome is HTTP
/// 200 — callers branch on `valid`/`code`; other statuses are request or transport failures. Mirrors the TypeScript SDK's
/// `ValidationResult`, with `code` upgraded from a bare `string` to the
/// typed [`ValidationCode`] enum and `meta` (present on scope-mismatch
/// outcomes, e.g. `{missing, available}` or `{expected, actual}` — shape
/// varies per mismatch type) kept as a permissive `serde_json::Value`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidationResult {
    pub valid: bool,
    pub code: ValidationCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub features: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<Product>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<Value>,
    /// Fresh offline activation token the server attaches to a VALID validate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_token_expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_token_retry_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_grace: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_ends_at: Option<String>,
    /// Present on a VALID result of a non-floating license: `true` when the
    /// device was accepted by fuzzy component matching rather than an exact
    /// fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_changed: Option<bool>,
    /// Present on a VALID result of a non-floating license: `true` only when
    /// this call replaced the server's stored fingerprint. The
    /// client updates its cached fingerprint only on this flag; absent means
    /// `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_rebaselined: Option<bool>,
    /// Component match score in basis points (10000 = every stored
    /// component matches) — on a fuzzy accept, and on
    /// `DEVICE_BINDING_MISMATCH` as the best score seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_match_score_bp: Option<i64>,
}

/// Response of `POST /v1/licenses/:id/acquire-seat`. Mirrors
/// the TypeScript SDK's `LeaseResult`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaseResult {
    pub lease_token: String,
    /// ISO timestamp on the *server's* clock — do not compare against a
    /// locally-read clock without accounting for skew (see
    /// [`crate::clock_skew`]).
    pub expires_at: String,
    pub is_offline: bool,
    /// Present only when `is_offline` is `true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_token: Option<String>,
    pub heartbeat_interval_seconds: i64,
}

/// Response of `POST /v1/licenses/:id/heartbeat`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeartbeatResult {
    pub lease_token: String,
    pub expires_at: String,
}

/// Response of `POST /v1/licenses/:id/release`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseResult {
    pub lease_token: String,
    /// Always `"released"` at the time of writing — kept as `String` (not
    /// a single-variant enum) for forward-compat.
    pub status: String,
}

/// Response of `POST /v1/licenses/:id/usage` (`sdkUsageReportSchema` in
/// the Authvon server's SDK routes, the server's
/// usage-report passthrough). Same fields as the TypeScript SDK's
/// `UsageReportResult`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageReportResult {
    /// Events applied to meter counters in this batch.
    pub accepted: i64,
    /// Events skipped because their idempotency key was already recorded.
    pub duplicates: i64,
    /// Events rejected by an overflow `block` policy or a hard cap.
    pub blocked: i64,
    /// Meter snapshots after the batch.
    pub meters: Vec<MeterState>,
}

/// Live counter state for one meter on a license's policy, as returned by
/// `GET /v1/licenses/:id/usage` (one entry per meter). Mirrors
/// the TypeScript SDK's `MeterState` field for field:
/// `last_reset_at` / `next_reset_at` are `Option` in both SDKs because the
/// server route's `meterSnapshotSchema` declares them `t.Optional(...)`;
/// an older server always sends both (9999-12-31 for a meter that never resets).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeterState {
    pub meter_name: String,
    pub usage_count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_limit: Option<i64>,
    pub overflow_count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining: Option<i64>,
    /// One of `"ok"`, `"limit_reached"`, `"overflow_billed"`,
    /// `"hard_cap_reached"` — kept as `String` for forward-compat.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_reset_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_reset_at: Option<String>,
}

/// Software artifact metadata, as embedded in [`LatestArtifactResult`].
/// Mirrors the TypeScript SDK's `Artifact` interface
/// field-for-field (itself mirroring
/// the Authvon server's artifact-schema module).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Artifact {
    pub id: String,
    pub product_id: String,
    pub version: String,
    pub version_sortable: String,
    pub platform: String,
    pub arch: String,
    pub channel: String,
    pub status: String,
    pub yanked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub yanked_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_notes_url: Option<String>,
    pub published_at: String,
    pub is_security_update: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_supported_from: Option<String>,
    pub sha256: String,
    pub size_bytes: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_filename: Option<String>,
}

/// Response of `GET /v1/products/:id/artifacts/latest` (update check).
/// The route itself returns `null` (not this shape) when no artifact
/// matches the platform/arch/channel combination — represented at the
/// envelope level as `ApiResponse<LatestArtifactResult>::data == None`,
/// so this struct only ever describes the "there is a match" case. Mirrors
/// the TypeScript SDK's `LatestArtifactResult`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatestArtifactResult {
    pub artifact: Artifact,
    pub update_available: bool,
}

/// Response of `POST /v1/artifacts/:id/download-url`.
///
/// **The one snake_case exception in this module.** The server's
/// `artifactService.getDownloadUrl` (the Authvon server's artifact module)
/// literally constructs `{download_url, expires_at, size_bytes, sha256,
/// filename, content_type, yanked}` and the server route forwards it
/// verbatim via `apiSuccess(result.data)` — no camelCase re-keying happens
/// anywhere in between, despite the route's own (docs-only) TypeBox
/// response schema being declared camelCase. the TypeScript SDK's
/// `DownloadUrlResult` independently confirms the runtime shape is
/// snake_case. No `#[serde(rename_all = "camelCase")]` here — the Rust
/// field names already match the wire field names one-for-one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DownloadUrl {
    pub download_url: String,
    pub expires_at: String,
    pub size_bytes: i64,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub yanked: bool,
}

/// Response of `POST /v1/licenses/:id/transfer`. Mirrors
/// the TypeScript SDK's `TransferResult`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferResult {
    pub from: Activation,
    pub to: Activation,
    /// `None` when the license's frozen transfer period is `unlimited` (the server sends `null`).
    pub transfers_remaining: Option<i64>,
}

/// Response of `DELETE /v1/activations/:id` (deactivate a device).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeactivateResult {
    pub id: String,
    /// Always `"deactivated"` at the time of writing — kept as `String`
    /// (not a single-variant enum) for forward-compat.
    pub status: String,
}

/// Response of `GET /v1/licenses/me` — resolves the authenticated license
/// key to a license id + summary. SDKs call this once on first use, then
/// cache the id for subsequent `:id`-based calls. Mirrors
/// the TypeScript SDK's `LicenseSummary` field-for-field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseSummary {
    pub id: String,
    pub license_key: String,
    pub product_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    pub policy_id: String,
    pub customer_external_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_email: Option<String>,
    /// One of `"active"`, `"suspended"`, `"revoked"`, `"expired"` — kept as
    /// `String` (not an enum) for forward-compat.
    pub status: String,
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<String>,
}
