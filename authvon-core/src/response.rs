//! `/v1` response-envelope parsing + server error-code classification.
//!
//!
//! [`parse_api_response`] unwraps the `apiSuccess`/`apiError` envelope
//! (the Authvon server's api-response module, modeled here as
//! [`crate::wire::ApiResponse`]) into either a typed `T` or an
//! [`AuthvonError`]. This is pure: the caller already fetched the HTTP
//! status code and response body text (via whatever transport it uses —
//! `authvon-core` performs no networking of its own) and hands both in.
//!
//! The error-code classification mirrors
//! the TypeScript SDK's `mapApiError` exactly:
//! a fixed set of license/validation-shaped codes become
//! [`AuthvonError::License`]; every other code (including one this crate has
//! never seen before — forward-compat) becomes [`AuthvonError::Api`].

use serde::de::DeserializeOwned;

use crate::error::AuthvonError;
use crate::wire::{ApiError, ApiResponse};

/// The exact server error `code`s that classify as [`AuthvonError::License`]
/// rather than [`AuthvonError::Api`] — copied verbatim from
/// `LICENSE_ERROR_CODES` in the TypeScript SDK's error-mapper module.
/// Every other code, known or unknown, falls through to
/// [`AuthvonError::Api`].
const LICENSE_ERROR_CODES: &[&str] = &[
    "LICENSE_REVOKED",
    "LICENSE_SUSPENDED",
    "LICENSE_EXPIRED",
    "LICENSE_NOT_FOUND",
    "ACTIVATION_LIMIT_REACHED",
    "USER_SCOPE_MISMATCH",
    "FINGERPRINT_MISMATCH",
    "STALE_REVOCATION_LIST",
    "USER_REF_REQUIRED",
    "DEVICE_BOUND_TO_OTHER_USER",
    "USER_LIMIT_REACHED",
    "DEVICE_LIMIT_PER_USER_REACHED",
];

/// The code substituted when a failed envelope's `error` object is itself
/// absent — mirrors the TypeScript SDK's `body?.error?.code ?? "UNKNOWN_ERROR"`
/// fallback.
const UNKNOWN_ERROR_CODE: &str = "UNKNOWN_ERROR";

/// Classifies a failed (`success: false`) envelope's `error` object into an
/// [`AuthvonError`], mirroring the TypeScript SDK's `mapApiError`'s
/// `LICENSE_ERROR_CODES.has(code)` branch exactly. `status` is only
/// threaded into the [`AuthvonError::Api`] arm — `AuthvonError::License`
/// never carries one, matching `AuthvonLicenseError`'s constructor in
/// the TypeScript SDK's errors module (which never takes a status either).
fn map_api_error(status: u16, error: Option<ApiError>) -> AuthvonError {
    let code = error
        .as_ref()
        .map(|e| e.code.clone())
        .unwrap_or_else(|| UNKNOWN_ERROR_CODE.to_string());
    let message = error
        .as_ref()
        .map(|e| e.message.clone())
        .unwrap_or_else(|| format!("HTTP {status}"));
    let details = error.and_then(|e| e.details);

    if LICENSE_ERROR_CODES.contains(&code.as_str()) {
        AuthvonError::License {
            code,
            message,
            details,
        }
    } else {
        AuthvonError::Api {
            code,
            message,
            status,
            details,
        }
    }
}

/// Parses a raw HTTP `status` + response `body` string as an
/// `ApiResponse<T>` envelope.
///
/// - `success: true` → returns the deserialized `data`. A success envelope
///   with `data` entirely absent (which the server never actually emits, but
///   this crate doesn't assume) is treated as an `AuthvonError::Api` with
///   `UNKNOWN_ERROR`, rather than panicking.
/// - `success: false` → maps `error.code` to `AuthvonError::License` or
///   `AuthvonError::Api` via [`map_api_error`] (mirrors
///   the TypeScript SDK's `mapApiError`).
/// - `body` doesn't even parse as the envelope shape at all (e.g. a non-2xx
///   response from a proxy/load balancer serving an HTML error page, or a
///   truncated/corrupt body) → `AuthvonError::Api` carrying the raw `status`
///   and the (truncated) body text as the message — the "unparseable body"
///   fallback. This also covers the case where `data`
///   parses to the envelope but not to the caller's requested `T` (a shape
///   mismatch): `serde_json::from_str::<ApiResponse<T>>` fails as a whole in
///   that case too, so it falls into the same branch.
pub fn parse_api_response<T: DeserializeOwned>(status: u16, body: &str) -> Result<T, AuthvonError> {
    let envelope: ApiResponse<T> = match serde_json::from_str(body) {
        Ok(envelope) => envelope,
        Err(_) => {
            const MAX_BODY_PREVIEW: usize = 500;
            let preview: String = body.chars().take(MAX_BODY_PREVIEW).collect();
            return Err(AuthvonError::Api {
                code: UNKNOWN_ERROR_CODE.to_string(),
                message: format!("HTTP {status}: unparseable response body: {preview}"),
                status,
                details: None,
            });
        }
    };

    if envelope.success {
        envelope.data.ok_or_else(|| AuthvonError::Api {
            code: UNKNOWN_ERROR_CODE.to_string(),
            message: "success response envelope had no data".to_string(),
            status,
            details: None,
        })
    } else {
        Err(map_api_error(status, envelope.error))
    }
}
