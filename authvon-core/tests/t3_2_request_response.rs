//! Tests for request builders + response parsers + typed
//! error model.
//!
//! Two things under test:
//! 1. `authvon_core::request`'s `build_*`-equivalent functions produce the
//!    exact method + path (+ body/query) the TypeScript SDK's client module
//!    sends for the same operation — spot-checked across a POST-with-body
//!    op (activate), a GET-with-query op (checkForUpdate), a DELETE op
//!    (deactivate), and a bare GET op (`/v1/licenses/me`).
//! 2. `authvon_core::response::parse_api_response` unwraps a successful
//!    envelope into the typed struct, and classifies a failed envelope's
//!    error `code` into `AuthvonError::License` or `AuthvonError::Api`
//!    exactly like the TypeScript SDK's
//!    `mapApiError`.

use authvon_core::error::AuthvonError;
use authvon_core::request::{self, HttpMethod};
use authvon_core::response::parse_api_response;
use authvon_core::wire::{
    AcquireSeatRequest, ActivateRequest, DownloadUrlRequest, HeartbeatRequest, ReleaseRequest,
    TransferRequest, UsageEvent, UsageReportRequest, ValidateRequest, ValidationCode,
    ValidationResult,
};
use serde_json::json;

// ─────────────────────────────────────────────────────────────────────────
// Request builders
// ─────────────────────────────────────────────────────────────────────────

#[test]
fn activate_builds_post_with_the_exact_body() {
    let req = ActivateRequest {
        device_fingerprint: "fp-123".to_string(),
        device_name: Some("John's MacBook Pro".to_string()),
        device_metadata: None,
        user_ref: None,
        nonce: None,
    };
    let spec = request::activate("lic_1", &req);
    assert_eq!(spec.method, HttpMethod::Post);
    assert_eq!(spec.path, "/v1/licenses/lic_1/activate");
    assert_eq!(
        spec.body,
        Some(json!({
            "deviceFingerprint": "fp-123",
            "deviceName": "John's MacBook Pro",
        }))
    );
    assert!(spec.query.is_empty());
}

#[test]
fn validate_builds_post_with_device_fingerprint_and_optional_scope() {
    let req = ValidateRequest {
        device_fingerprint: "fp-123".to_string(),
        scope: None,
        device_metadata: None,
        user_ref: None,
        nonce: None,
    };
    let spec = request::validate("lic_1", &req);
    assert_eq!(spec.method, HttpMethod::Post);
    assert_eq!(spec.path, "/v1/licenses/lic_1/validate");
    assert_eq!(spec.body, Some(json!({ "deviceFingerprint": "fp-123" })));
}

#[test]
fn acquire_seat_builds_post_with_the_exact_body() {
    let req = AcquireSeatRequest {
        device_fingerprint: Some("fp-123".to_string()),
        offline: Some(false),
        duration_seconds: None,
        nonce: None,
    };
    let spec = request::acquire_seat("lic_1", &req);
    assert_eq!(spec.method, HttpMethod::Post);
    assert_eq!(spec.path, "/v1/licenses/lic_1/acquire-seat");
    assert_eq!(
        spec.body,
        Some(json!({ "deviceFingerprint": "fp-123", "offline": false }))
    );
}

#[test]
fn heartbeat_and_release_build_post_with_lease_token_body() {
    let hb = request::heartbeat(
        "lic_1",
        &HeartbeatRequest {
            lease_token: "lt_abc".to_string(),
        },
    );
    assert_eq!(hb.method, HttpMethod::Post);
    assert_eq!(hb.path, "/v1/licenses/lic_1/heartbeat");
    assert_eq!(hb.body, Some(json!({ "leaseToken": "lt_abc" })));

    let rel = request::release(
        "lic_1",
        &ReleaseRequest {
            lease_token: "lt_abc".to_string(),
        },
    );
    assert_eq!(rel.method, HttpMethod::Post);
    assert_eq!(rel.path, "/v1/licenses/lic_1/release");
    assert_eq!(rel.body, Some(json!({ "leaseToken": "lt_abc" })));
}

#[test]
fn report_usage_and_get_usage_build_the_right_method_and_path() {
    let report = request::report_usage(
        "lic_1",
        &UsageReportRequest {
            events: vec![UsageEvent {
                meter_name: "api_calls".to_string(),
                quantity: 1.0,
                reported_at: None,
                idempotency_key: Some("evt_1".to_string()),
                metadata: None,
            }],
            source: None,
            source_identifier: None,
        },
    );
    assert_eq!(report.method, HttpMethod::Post);
    assert_eq!(report.path, "/v1/licenses/lic_1/usage");
    assert_eq!(
        report.body,
        Some(json!({
            "events": [
                { "meterName": "api_calls", "quantity": 1.0, "idempotencyKey": "evt_1" }
            ],
        }))
    );

    let usage = request::get_usage("lic_1");
    assert_eq!(usage.method, HttpMethod::Get);
    assert_eq!(usage.path, "/v1/licenses/lic_1/usage");
    assert_eq!(usage.body, None);
    assert!(usage.query.is_empty());
}

#[test]
fn check_for_update_builds_get_with_the_exact_query_params_in_order() {
    let spec = request::check_for_update("prod_1", "darwin", "arm64", Some("beta"), Some("1.2.3"));
    assert_eq!(spec.method, HttpMethod::Get);
    assert_eq!(spec.path, "/v1/products/prod_1/artifacts/latest");
    assert_eq!(spec.body, None);
    assert_eq!(
        spec.query,
        vec![
            ("platform".to_string(), "darwin".to_string()),
            ("arch".to_string(), "arm64".to_string()),
            ("channel".to_string(), "beta".to_string()),
            ("current".to_string(), "1.2.3".to_string()),
        ]
    );
}

#[test]
fn check_for_update_defaults_channel_to_stable_and_omits_current_when_absent() {
    let spec = request::check_for_update("prod_1", "linux", "x64", None, None);
    assert_eq!(
        spec.query,
        vec![
            ("platform".to_string(), "linux".to_string()),
            ("arch".to_string(), "x64".to_string()),
            ("channel".to_string(), "stable".to_string()),
        ]
    );
}

#[test]
fn download_url_builds_post_and_omits_license_id_when_absent() {
    let spec = request::download_url("art_1", &DownloadUrlRequest { license_id: None });
    assert_eq!(spec.method, HttpMethod::Post);
    assert_eq!(spec.path, "/v1/artifacts/art_1/download-url");
    assert_eq!(spec.body, Some(json!({})));

    let spec_with_id = request::download_url(
        "art_1",
        &DownloadUrlRequest {
            license_id: Some("lic_1".to_string()),
        },
    );
    assert_eq!(spec_with_id.body, Some(json!({ "licenseId": "lic_1" })));
}

#[test]
fn transfer_builds_post_with_the_exact_body() {
    let spec = request::transfer(
        "lic_1",
        &TransferRequest {
            from_device_fingerprint: "fp-old".to_string(),
            to_device_fingerprint: "fp-new".to_string(),
            to_device_name: None,
            to_device_metadata: None,
        },
    );
    assert_eq!(spec.method, HttpMethod::Post);
    assert_eq!(spec.path, "/v1/licenses/lic_1/transfer");
    assert_eq!(
        spec.body,
        Some(json!({ "fromDeviceFingerprint": "fp-old", "toDeviceFingerprint": "fp-new" }))
    );
}

#[test]
fn deactivate_builds_delete_with_no_body() {
    let spec = request::deactivate("act_1");
    assert_eq!(spec.method, HttpMethod::Delete);
    assert_eq!(spec.path, "/v1/activations/act_1");
    assert_eq!(spec.body, None);
    assert!(spec.query.is_empty());
}

#[test]
fn license_summary_builds_a_bare_get() {
    let spec = request::license_summary();
    assert_eq!(spec.method, HttpMethod::Get);
    assert_eq!(spec.path, "/v1/licenses/me");
    assert_eq!(spec.body, None);
    assert!(spec.query.is_empty());
}

#[test]
fn request_spec_is_plain_data_and_comparable() {
    // Sanity-check RequestSpec itself is a plain, comparable value type (no
    // hidden non-determinism), since every test above relies on `==`.
    let a = request::license_summary();
    let b = request::license_summary();
    assert_eq!(a, b);
}

// ─────────────────────────────────────────────────────────────────────────
// Response parsing + error classification
// ─────────────────────────────────────────────────────────────────────────

#[test]
fn parse_api_response_unwraps_a_successful_envelope_into_the_typed_struct() {
    let body = json!({
        "success": true,
        "data": {
            "valid": true,
            "code": "VALID",
            "licenseId": "lic_1",
            "features": ["api-access"],
            "expiresAt": null,
        },
    })
    .to_string();

    let result: ValidationResult = parse_api_response(200, &body).expect("must parse");
    assert!(result.valid);
    assert_eq!(result.code, ValidationCode::Valid);
    assert_eq!(result.license_id.as_deref(), Some("lic_1"));
}

#[test]
fn parse_api_response_classifies_a_known_license_code_as_license_error() {
    let body = json!({
        "success": false,
        "error": {
            "code": "LICENSE_SUSPENDED",
            "message": "This license has been suspended",
        },
    })
    .to_string();

    let err: AuthvonError = parse_api_response::<ValidationResult>(200, &body).unwrap_err();
    match err {
        AuthvonError::License {
            code,
            message,
            details,
        } => {
            assert_eq!(code, "LICENSE_SUSPENDED");
            assert_eq!(message, "This license has been suspended");
            assert_eq!(details, None);
        }
        other => panic!("expected AuthvonError::License, got {other:?}"),
    }
}

#[test]
fn parse_api_response_classifies_every_license_error_code_from_error_mapper_ts() {
    // Mirrors LICENSE_ERROR_CODES in
    // the TypeScript SDK's error-mapper module exactly.
    let license_codes = [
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
    for code in license_codes {
        let body = json!({
            "success": false,
            "error": { "code": code, "message": "boom" },
        })
        .to_string();
        let err = parse_api_response::<ValidationResult>(400, &body).unwrap_err();
        assert!(
            matches!(err, AuthvonError::License { .. }),
            "expected {code} to classify as AuthvonError::License, got {err:?}"
        );
    }
}

#[test]
fn parse_api_response_classifies_an_unknown_or_generic_code_as_api_error() {
    let body = json!({
        "success": false,
        "error": {
            "code": "VALIDATION_ERROR",
            "message": "Invalid request body",
            "details": [{ "field": "deviceFingerprint", "message": "Required" }],
        },
    })
    .to_string();

    let err: AuthvonError = parse_api_response::<ValidationResult>(400, &body).unwrap_err();
    match err {
        AuthvonError::Api {
            code,
            message,
            status,
            details,
        } => {
            assert_eq!(code, "VALIDATION_ERROR");
            assert_eq!(message, "Invalid request body");
            assert_eq!(status, 400);
            assert_eq!(
                details,
                Some(json!([{ "field": "deviceFingerprint", "message": "Required" }]))
            );
        }
        other => panic!("expected AuthvonError::Api, got {other:?}"),
    }
}

#[test]
fn parse_api_response_treats_a_never_before_seen_code_as_api_error_too() {
    // Forward-compat: a code this crate has never heard of must NOT panic
    // or become License — it falls through to Api, exactly like
    // the TypeScript SDK's error mapper's Set.has() check would for any code not in its list.
    let body = json!({
        "success": false,
        "error": { "code": "SOME_BRAND_NEW_CODE_FROM_THE_FUTURE", "message": "??" },
    })
    .to_string();
    let err = parse_api_response::<ValidationResult>(500, &body).unwrap_err();
    assert!(matches!(err, AuthvonError::Api { .. }));
}

#[test]
fn parse_api_response_on_unparseable_body_returns_api_error_with_the_status() {
    let err = parse_api_response::<ValidationResult>(502, "<html>Bad Gateway</html>").unwrap_err();
    match err {
        AuthvonError::Api { status, code, .. } => {
            assert_eq!(status, 502);
            assert_eq!(code, "UNKNOWN_ERROR");
        }
        other => panic!("expected AuthvonError::Api, got {other:?}"),
    }
}

#[test]
fn parse_api_response_on_missing_error_object_falls_back_to_unknown_error() {
    // success: false with no `error` key at all — mirrors the TypeScript SDK's error mapper's
    // `body?.error?.code ?? "UNKNOWN_ERROR"` optional-chaining fallback.
    let body = json!({ "success": false }).to_string();
    let err = parse_api_response::<ValidationResult>(500, &body).unwrap_err();
    match err {
        AuthvonError::Api { code, status, .. } => {
            assert_eq!(code, "UNKNOWN_ERROR");
            assert_eq!(status, 500);
        }
        other => panic!("expected AuthvonError::Api, got {other:?}"),
    }
}
