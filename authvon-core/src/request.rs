//! Pure HTTP request builders for every `/v1` op.
//!
//!
//! Each `build_*`-style function below takes the already-validated wire DTOs
//! from [`crate::wire`] plus any path parameters and returns a
//! [`RequestSpec`] — a pure *description* of one HTTP call (method + path +
//! optional JSON body + query pairs). **No networking happens here.**
//! `authvon-core` has no `reqwest`/`tokio` dependency at all; the `authvon`
//! Rust SDK is the layer that turns a `RequestSpec` into a real
//! request, attaches the `Authorization: License <key>` header, retries,
//! etc. — mirroring the TypeScript SDK's `HttpClient`.
//!
//! Every method + path here is copied verbatim from the call sites in
//! the TypeScript SDK's client module (`AuthvonClient`'s methods) — that file is
//! the canonical source of truth for the `/v1` surface a client is expected
//! to call. Where the TypeScript SDK's client module doesn't yet exercise a field the wire DTO
//! supports (e.g. `ValidateRequest.scope` — the TypeScript SDK's `validate()` only
//! ever sends `deviceFingerprint`, but the server route also accepts a
//! `scope` narrowing block, see the Authvon server's SDK routes
//! and `USER_SCOPE_MISMATCH` in the Authvon server's validation-codes module),
//! the builder here serializes the *whole* DTO so a caller that does want to
//! pass `scope` isn't blocked by this crate.

use serde_json::Value;

use crate::wire::{
    AcquireSeatRequest, ActivateRequest, DownloadUrlRequest, HeartbeatRequest, ReleaseRequest,
    TransferRequest, UsageReportRequest, ValidateRequest,
};

/// HTTP method for a [`RequestSpec`] — only the three methods the `/v1`
/// surface actually uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Delete,
}

/// A pure description of one HTTP call against the server's `/v1` surface:
/// method, path (path params already interpolated), an optional JSON body,
/// and query-string pairs (in the exact order they should be appended —
/// mirroring `URLSearchParams` insertion order in the TypeScript SDK's client module). Building a
/// `RequestSpec` performs no I/O; a transport layer turns it into a real
/// request.
#[derive(Debug, Clone, PartialEq)]
pub struct RequestSpec {
    pub method: HttpMethod,
    pub path: String,
    pub body: Option<Value>,
    pub query: Vec<(String, String)>,
}

impl RequestSpec {
    fn get(path: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Get,
            path: path.into(),
            body: None,
            query: Vec::new(),
        }
    }

    fn get_with_query(path: impl Into<String>, query: Vec<(String, String)>) -> Self {
        Self {
            method: HttpMethod::Get,
            path: path.into(),
            body: None,
            query,
        }
    }

    fn post(path: impl Into<String>, body: Value) -> Self {
        Self {
            method: HttpMethod::Post,
            path: path.into(),
            body: Some(body),
            query: Vec::new(),
        }
    }

    fn delete(path: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Delete,
            path: path.into(),
            body: None,
            query: Vec::new(),
        }
    }
}

/// Every wire DTO in [`crate::wire`] is a plain data struct (strings, bools,
/// numbers, nested plain structs, and permissive `serde_json::Value`
/// sub-fields) with no custom `Serialize` impl that can fail — serializing
/// one to a `Value` is infallible in practice. Centralizing the `.expect()`
/// here (rather than repeating the same justification at every call site)
/// keeps each builder below a one-liner.
fn to_value<T: serde::Serialize>(dto: &T) -> Value {
    serde_json::to_value(dto).expect("wire DTOs are plain data and always serialize")
}

/// `POST /v1/licenses/:id/activate` — see `AuthvonClient.activate` in
/// the TypeScript SDK's client module.
pub fn activate(license_id: &str, req: &ActivateRequest) -> RequestSpec {
    RequestSpec::post(format!("/v1/licenses/{license_id}/activate"), to_value(req))
}

/// `POST /v1/licenses/:id/validate` — see `AuthvonClient.validate` in
/// the TypeScript SDK's client module.
pub fn validate(license_id: &str, req: &ValidateRequest) -> RequestSpec {
    RequestSpec::post(format!("/v1/licenses/{license_id}/validate"), to_value(req))
}

/// `POST /v1/licenses/:id/acquire-seat` — see `AuthvonClient.acquireSeat` in
/// the TypeScript SDK's client module.
pub fn acquire_seat(license_id: &str, req: &AcquireSeatRequest) -> RequestSpec {
    RequestSpec::post(
        format!("/v1/licenses/{license_id}/acquire-seat"),
        to_value(req),
    )
}

/// `POST /v1/licenses/:id/heartbeat` — extends a floating lease. See the
/// `HeartbeatScheduler` in the TypeScript SDK's heartbeat module.
pub fn heartbeat(license_id: &str, req: &HeartbeatRequest) -> RequestSpec {
    RequestSpec::post(
        format!("/v1/licenses/{license_id}/heartbeat"),
        to_value(req),
    )
}

/// `POST /v1/licenses/:id/release` — see `AuthvonClient.releaseSeat` in
/// the TypeScript SDK's client module.
pub fn release(license_id: &str, req: &ReleaseRequest) -> RequestSpec {
    RequestSpec::post(format!("/v1/licenses/{license_id}/release"), to_value(req))
}

/// `POST /v1/licenses/:id/usage` — report metered usage events. See
/// `UsageQueue.flush` in the TypeScript SDK's usage-queue module.
pub fn report_usage(license_id: &str, req: &UsageReportRequest) -> RequestSpec {
    RequestSpec::post(format!("/v1/licenses/{license_id}/usage"), to_value(req))
}

/// `GET /v1/licenses/:id/usage` — fetch live meter snapshots. See
/// `AuthvonClient.getUsage` in the TypeScript SDK's client module.
pub fn get_usage(license_id: &str) -> RequestSpec {
    RequestSpec::get(format!("/v1/licenses/{license_id}/usage"))
}

/// `GET /v1/products/:id/artifacts/latest?platform=..&arch=..&channel=..[&current=..]`
/// — update check. See `AuthvonClient.checkForUpdate` in
/// the TypeScript SDK's client module, which builds the query string as
/// `new URLSearchParams({ platform, arch, channel: channel ?? "stable" })`
/// and only sets `current` when `currentVersion` was provided. `channel`
/// mirrors that same `"stable"` default when `None` is passed here so a
/// caller that omits it still gets the same request the TypeScript SDK's client module would send.
pub fn check_for_update(
    product_id: &str,
    platform: &str,
    arch: &str,
    channel: Option<&str>,
    current: Option<&str>,
) -> RequestSpec {
    let mut query = vec![
        ("platform".to_string(), platform.to_string()),
        ("arch".to_string(), arch.to_string()),
        (
            "channel".to_string(),
            channel.unwrap_or("stable").to_string(),
        ),
    ];
    if let Some(current) = current {
        query.push(("current".to_string(), current.to_string()));
    }
    RequestSpec::get_with_query(format!("/v1/products/{product_id}/artifacts/latest"), query)
}

/// `POST /v1/artifacts/:id/download-url` — see `AuthvonClient.downloadArtifact`
/// in the TypeScript SDK's client module. The request body is camelCase (unlike
/// the snake_case response, [`crate::wire::DownloadUrl`]) and is empty
/// (`{}`) when `req.license_id` is `None` — i.e. license-key auth, where the
/// license is already implicit from the `Authorization` header.
pub fn download_url(artifact_id: &str, req: &DownloadUrlRequest) -> RequestSpec {
    RequestSpec::post(
        format!("/v1/artifacts/{artifact_id}/download-url"),
        to_value(req),
    )
}

/// `POST /v1/licenses/:id/transfer` — see `AuthvonClient.transferTo` in
/// the TypeScript SDK's client module.
pub fn transfer(license_id: &str, req: &TransferRequest) -> RequestSpec {
    RequestSpec::post(format!("/v1/licenses/{license_id}/transfer"), to_value(req))
}

/// `DELETE /v1/activations/:id` — see `AuthvonClient.deactivate` in
/// the TypeScript SDK's client module.
pub fn deactivate(activation_id: &str) -> RequestSpec {
    RequestSpec::delete(format!("/v1/activations/{activation_id}"))
}

/// `GET /v1/licenses/me` — resolves the authenticated license key to a
/// license id + summary. See `AuthvonClient.ensureLicenseId` in
/// the TypeScript SDK's client module.
pub fn license_summary() -> RequestSpec {
    RequestSpec::get("/v1/licenses/me")
}
