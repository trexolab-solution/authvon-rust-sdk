//! Token payload DTOs (`ActivationTokenPayload`, `DomainTokenPayload`,
//! `FloatingLeaseTokenPayload`) and claim validation (`exp`/`nbf`/`iat`/
//! `scope`/`jti`) matching the server's real field names.
//!
//!
//! Field names/shapes are copied verbatim from the server's own TypeScript
//! interfaces in the Authvon server's license-signer module
//! (`ActivationTokenPayload`, `DomainTokenPayload`,
//! `FloatingLeaseTokenPayload`) — every field name here matches those
//! interfaces exactly (serde `rename` only where `type` collides with the
//! Rust keyword).

use serde::{Deserialize, Serialize};

use crate::error::AuthvonError;
use crate::jwks::PublicKey;
use crate::jwt::{check_issuer, verify_and_decode};

/// Immutable license-origin snapshot embedded in activation/domain
/// tokens — captured once at license creation and never mutated
/// afterward. Shared by [`ActivationTokenPayload`] and
/// [`DomainTokenPayload`] (`immut`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Immut {
    pub id: String,
    pub product_id: String,
    pub policy_id_at_creation: String,
    pub customer_external_id: String,
    pub created_at: String,
    pub initial_features: Vec<String>,
    pub initial_expires_at: Option<String>,
    pub initial_max_activations: i64,
}

/// Current (mutable, as-of-token-mint) license status snapshot. Shared by
/// [`ActivationTokenPayload`] and [`DomainTokenPayload`] (`cur`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cur {
    pub status: String,
    pub current_expires_at: Option<String>,
    pub current_features: Vec<String>,
}

/// Policy snapshot embedded in activation/domain tokens (`pol`). Distinct
/// from [`PolFloating`] — floating-lease tokens embed a different shape
/// under the same `pol` key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolActivation {
    #[serde(rename = "type")]
    pub type_: String,
    pub expires_at: Option<String>,
    pub features: Vec<String>,
}

/// Policy snapshot embedded in floating-lease tokens (`pol`). Distinct from
/// [`PolActivation`] — activation/domain tokens embed a different shape
/// under the same `pol` key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolFloating {
    pub max_concurrent: i64,
    pub heartbeat_interval: i64,
    pub offline_enabled: bool,
}

/// Domain (Layer-5) host-binding block embedded in domain tokens (`bind`).
/// `enforcement` is kept as a plain `String` here (`"degraded"` |
/// `"hard_block"`) — the domain verification layer interprets and enforces it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bind {
    #[serde(rename = "type")]
    pub type_: String,
    pub hosts: Vec<String>,
    pub allow_localhost: bool,
    pub enforcement: String,
}

/// Offline activation token payload (scope `activation_offline`). Mirrors
/// `ActivationTokenPayload` in the Authvon server's license-signer.service module field-for-field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActivationTokenPayload {
    pub iss: String,
    pub sub: String,
    pub jti: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    pub nbf: i64,
    pub cid: String,
    /// Watermark — per-customer traceable identity (`= customer_external_id`,
    /// same value as `cid`), for leak-tracing a shared/leaked token back to
    /// its originating customer.
    /// `Option` + `#[serde(default)]` so tokens minted before this field
    /// existed still parse (backward-compat: absent -> `None`).
    #[serde(default)]
    pub wmk: Option<String>,
    pub pid: String,
    pub fpr: String,
    pub immut: Immut,
    pub cur: Cur,
    pub pol: PolActivation,
    pub scope: String,
    /// Revocation-list staleness window in seconds (policy
    /// `revocationCheckMaxStalenessSeconds`): offline validation
    /// fails with `REVOCATION_LIST_STALE` once the newest fetched list is
    /// older than this. `Option` + `#[serde(default)]` so tokens minted
    /// without the claim (pre-P2, or a policy with no window) still parse
    /// (absent -> `None` -> no check).
    #[serde(default)]
    pub rev_max_age: Option<i64>,
    /// First-connection deadline, unix seconds (`activatedAt +
    /// firstConnectionGraceSeconds`): a device that never
    /// completed a revocation-list fetch fails offline validation with
    /// `FIRST_CONNECTION_REQUIRED` after this instant. Absent -> `None` ->
    /// no check.
    #[serde(default)]
    pub first_conn_by: Option<i64>,
}

/// Domain (Layer-5) token payload (scope `activation_domain`). Mirrors
/// `DomainTokenPayload` in the Authvon server's license-signer.service module field-for-field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainTokenPayload {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    /// Watermark — per-customer traceable identity (`= customer_external_id`,
    /// same value as `aud`), for leak-tracing a shared/leaked token back to
    /// its originating customer.
    /// `Option` + `#[serde(default)]` so tokens minted before this field
    /// existed still parse (backward-compat: absent -> `None`).
    #[serde(default)]
    pub wmk: Option<String>,
    pub jti: String,
    pub exp: i64,
    pub iat: i64,
    pub nbf: i64,
    pub pid: String,
    pub fpr: String,
    pub immut: Immut,
    pub cur: Cur,
    pub pol: PolActivation,
    pub bind: Bind,
    pub scope: String,
}

/// Floating-lease offline token payload (scope `floating_offline`). Mirrors
/// `FloatingLeaseTokenPayload` in the Authvon server's license-signer.service module field-for-field
/// — notably this token has **no `nbf`** claim (unlike the other two).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FloatingLeaseTokenPayload {
    pub iss: String,
    pub sub: String,
    pub jti: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    pub cid: String,
    /// Watermark — per-customer traceable identity (`= customer_external_id`,
    /// same value as `cid`), for leak-tracing a shared/leaked token back to
    /// its originating customer.
    /// `Option` + `#[serde(default)]` so tokens minted before this field
    /// existed still parse (backward-compat: absent -> `None`).
    #[serde(default)]
    pub wmk: Option<String>,
    pub pid: String,
    pub pol: PolFloating,
    pub feat: Vec<String>,
    pub scope: String,
}

/// Verifies and decodes an offline activation token (compact JWS, scope
/// `activation_offline`): signature, `exp`/`iat`/`nbf`, scope, and then — only
/// when `expected_issuer` is given — `iss` (see [`check_issuer`]).
pub fn verify_activation_token(
    token: &str,
    key: &PublicKey,
    now_unix: i64,
    expected_issuer: Option<&str>,
) -> Result<ActivationTokenPayload, AuthvonError> {
    let payload: ActivationTokenPayload = verify_and_decode(token, key, now_unix, "activation_offline", 0)?;
    check_issuer(&payload.iss, expected_issuer)?;
    Ok(payload)
}

/// Verifies and decodes a floating-lease offline token (compact JWS, scope
/// `floating_offline`): signature, `exp`/`iat` (no `nbf` on this token
/// type), scope, and then — only when `expected_issuer` is given — `iss`
/// (see [`check_issuer`]).
pub fn verify_floating_lease_token(
    token: &str,
    key: &PublicKey,
    now_unix: i64,
    expected_issuer: Option<&str>,
) -> Result<FloatingLeaseTokenPayload, AuthvonError> {
    let payload: FloatingLeaseTokenPayload = verify_and_decode(token, key, now_unix, "floating_offline", 0)?;
    check_issuer(&payload.iss, expected_issuer)?;
    Ok(payload)
}

/// Verifies and decodes a domain (Layer-5) token (compact JWS, scope
/// `activation_domain`): signature, `exp`/`iat`/`nbf`, scope, and then — only
/// when `expected_issuer` is given — `iss` (see [`check_issuer`]); but
/// **not** `bind.hosts` host-matching or enforcement-mode handling, which
/// is the richer `verify_domain_token` entry point.
pub fn verify_domain_token_raw(
    token: &str,
    key: &PublicKey,
    now_unix: i64,
    expected_issuer: Option<&str>,
) -> Result<DomainTokenPayload, AuthvonError> {
    let payload: DomainTokenPayload = verify_and_decode(token, key, now_unix, "activation_domain", 0)?;
    check_issuer(&payload.iss, expected_issuer)?;
    Ok(payload)
}
