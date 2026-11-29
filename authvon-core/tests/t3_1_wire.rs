//! Golden-shape tests for `/v1` wire DTOs + validation-code
//! enum.
//!
//! These aren't crypto golden-vectors (there's no server-signer fixture for
//! plain JSON request/response bodies) — instead each test hand-builds a
//! representative wire JSON string (the exact casing the server actually
//! emits — see the Authvon server's SDK routes and
//! the Authvon server's artifact download-URL route)
//! and asserts `authvon_core::wire`'s structs deserialize it correctly, and
//! that request DTOs serialize back to the matching camelCase shape. The
//! one deliberate exception, asserted explicitly, is
//! [`authvon_core::wire::DownloadUrl`] — snake_case on the wire.

use authvon_core::wire::{
    AcquireSeatRequest, ActivateRequest, Activation, ApiError, ApiResponse, Artifact,
    DeactivateResult, DownloadUrl, DownloadUrlRequest, HeartbeatRequest, HeartbeatResult,
    LatestArtifactResult, LeaseResult, LicenseSummary, MeterState, Product, ReleaseRequest,
    ReleaseResult, TransferRequest, TransferResult, UsageEvent, UsageReportRequest,
    UsageReportResult, ValidateRequest, ValidateScope, ValidationCode, ValidationResult,
};
use serde_json::json;

// ─────────────────────────────────────────────────────────────────────────
// ValidationCode enum
// ─────────────────────────────────────────────────────────────────────────

#[test]
fn validation_code_parses_every_known_value() {
    let cases: &[(&str, ValidationCode)] = &[
        ("VALID", ValidationCode::Valid),
        ("NOT_FOUND", ValidationCode::NotFound),
        ("SUSPENDED", ValidationCode::Suspended),
        ("EXPIRED", ValidationCode::Expired),
        ("REVOKED", ValidationCode::Revoked),
        ("NO_DEVICE", ValidationCode::NoDevice),
        ("FINGERPRINT_MISMATCH", ValidationCode::FingerprintMismatch),
        ("ENTITLEMENTS_MISSING", ValidationCode::EntitlementsMissing),
        (
            "PRODUCT_SCOPE_MISMATCH",
            ValidationCode::ProductScopeMismatch,
        ),
        ("USER_SCOPE_MISMATCH", ValidationCode::UserScopeMismatch),
        ("NO_ACTIVE_LEASE", ValidationCode::NoActiveLease),
        (
            "DEVICE_BINDING_MISMATCH",
            ValidationCode::DeviceBindingMismatch,
        ),
        ("USER_REF_REQUIRED", ValidationCode::UserRefRequired),
        ("USER_MISMATCH", ValidationCode::UserMismatch),
    ];
    for (wire, expected) in cases {
        let json_str = format!("\"{wire}\"");
        let parsed: ValidationCode = serde_json::from_str(&json_str)
            .unwrap_or_else(|e| panic!("failed to parse {wire}: {e}"));
        assert_eq!(parsed, *expected, "mismatch parsing {wire}");
    }
}

#[test]
fn validation_code_unknown_value_preserves_the_raw_string() {
    let parsed: ValidationCode = serde_json::from_str("\"SOME_FUTURE_CODE\"").unwrap();
    assert_eq!(
        parsed,
        ValidationCode::Unknown("SOME_FUTURE_CODE".to_string())
    );

    // Round-trips back out as the exact literal the server sent — not a
    // generic "UNKNOWN" placeholder — so a caller (or a cached
    // `ValidationResult` re-serialized to storage) never loses the original
    // code string.
    let serialized = serde_json::to_string(&parsed).unwrap();
    assert_eq!(serialized, "\"SOME_FUTURE_CODE\"");
}

// ─────────────────────────────────────────────────────────────────────────
// Request bodies — serialize to the exact camelCase JSON the server
// expects.
// ─────────────────────────────────────────────────────────────────────────

#[test]
fn activate_request_serializes_camel_case_and_omits_absent_optionals() {
    let req = ActivateRequest {
        device_fingerprint: "fp-123".to_string(),
        device_name: None,
        device_metadata: None,
        user_ref: None,
        nonce: None,
    };
    let value = serde_json::to_value(&req).unwrap();
    assert_eq!(value, json!({ "deviceFingerprint": "fp-123" }));

    let req_full = ActivateRequest {
        device_fingerprint: "fp-123".to_string(),
        device_name: Some("John's MacBook Pro".to_string()),
        device_metadata: Some(json!({ "motherboardUuid": "564d1b2a-7c3f-4d8e-9a1b-2c3d4e5f6a7b" })),
        user_ref: None,
        nonce: None,
    };
    let value_full = serde_json::to_value(&req_full).unwrap();
    assert_eq!(
        value_full,
        json!({
            "deviceFingerprint": "fp-123",
            "deviceName": "John's MacBook Pro",
            "deviceMetadata": { "motherboardUuid": "564d1b2a-7c3f-4d8e-9a1b-2c3d4e5f6a7b" },
        })
    );
}

#[test]
fn validate_request_serializes_camel_case_with_nested_scope() {
    let req = ValidateRequest {
        device_fingerprint: "fp-123".to_string(),
        scope: Some(ValidateScope {
            product: None,
            entitlements: Some(vec![
                "api-access".to_string(),
                "premium-support".to_string(),
            ]),
            user: None,
        }),
        device_metadata: None,
        user_ref: None,
        nonce: None,
    };
    let value = serde_json::to_value(&req).unwrap();
    assert_eq!(
        value,
        json!({
            "deviceFingerprint": "fp-123",
            "scope": { "entitlements": ["api-access", "premium-support"] },
        })
    );
}

#[test]
fn acquire_seat_request_serializes_camel_case() {
    let req = AcquireSeatRequest {
        device_fingerprint: Some("fp-123".to_string()),
        offline: Some(true),
        duration_seconds: Some(86400),
        nonce: None,
    };
    let value = serde_json::to_value(&req).unwrap();
    assert_eq!(
        value,
        json!({
            "deviceFingerprint": "fp-123",
            "offline": true,
            "durationSeconds": 86400,
        })
    );
}

#[test]
fn heartbeat_and_release_requests_serialize_camel_case() {
    let hb = HeartbeatRequest {
        lease_token: "lt_01J5K8E9X7M3N2P4Q6R8S0T2V4".to_string(),
    };
    assert_eq!(
        serde_json::to_value(&hb).unwrap(),
        json!({ "leaseToken": "lt_01J5K8E9X7M3N2P4Q6R8S0T2V4" })
    );

    let rel = ReleaseRequest {
        lease_token: "lt_01J5K8E9X7M3N2P4Q6R8S0T2V4".to_string(),
    };
    assert_eq!(
        serde_json::to_value(&rel).unwrap(),
        json!({ "leaseToken": "lt_01J5K8E9X7M3N2P4Q6R8S0T2V4" })
    );
}

#[test]
fn usage_report_request_serializes_camel_case_events() {
    let req = UsageReportRequest {
        events: vec![
            UsageEvent {
                meter_name: "api_calls".to_string(),
                quantity: 1.0,
                reported_at: None,
                idempotency_key: Some("evt_2026-05-12T00:00:00Z_001".to_string()),
                metadata: None,
            },
            UsageEvent {
                meter_name: "tokens".to_string(),
                quantity: 1234.0,
                reported_at: None,
                idempotency_key: Some("evt_2026-05-12T00:00:00Z_002".to_string()),
                metadata: Some(json!({ "model": "gpt-4" })),
            },
        ],
        source: None,
        source_identifier: None,
    };
    let value = serde_json::to_value(&req).unwrap();
    assert_eq!(
        value,
        json!({
            "events": [
                {
                    "meterName": "api_calls",
                    "quantity": 1.0,
                    "idempotencyKey": "evt_2026-05-12T00:00:00Z_001",
                },
                {
                    "meterName": "tokens",
                    "quantity": 1234.0,
                    "idempotencyKey": "evt_2026-05-12T00:00:00Z_002",
                    "metadata": { "model": "gpt-4" },
                },
            ],
        })
    );
}

#[test]
fn transfer_request_serializes_camel_case() {
    let req = TransferRequest {
        from_device_fingerprint: "fp-old".to_string(),
        to_device_fingerprint: "fp-new".to_string(),
        to_device_name: Some("John's new MacBook Pro".to_string()),
        to_device_metadata: None,
    };
    let value = serde_json::to_value(&req).unwrap();
    assert_eq!(
        value,
        json!({
            "fromDeviceFingerprint": "fp-old",
            "toDeviceFingerprint": "fp-new",
            "toDeviceName": "John's new MacBook Pro",
        })
    );
}

#[test]
fn download_url_request_body_is_camel_case_even_though_the_response_is_snake_case() {
    let req = DownloadUrlRequest {
        license_id: Some("01J5K8E9X7M3N2P4Q6R8S0T2V4".to_string()),
    };
    let value = serde_json::to_value(&req).unwrap();
    assert_eq!(value, json!({ "licenseId": "01J5K8E9X7M3N2P4Q6R8S0T2V4" }));

    // Omitted entirely for license-key auth (no key -> no field at all).
    let req_empty = DownloadUrlRequest { license_id: None };
    assert_eq!(serde_json::to_value(&req_empty).unwrap(), json!({}));
}

// ─────────────────────────────────────────────────────────────────────────
// Response bodies — deserialize from representative server JSON.
// ─────────────────────────────────────────────────────────────────────────

#[test]
fn activation_response_deserializes_camel_case() {
    let raw = json!({
        "id": "act_1",
        "licenseId": "lic_1",
        "deviceFingerprint": "fp-123",
        "deviceName": "John's MacBook Pro",
        "status": "active",
        "activatedAt": "2026-01-01T00:00:00.000Z",
        "lastSeenAt": "2026-01-02T00:00:00.000Z",
    });
    let activation: Activation = serde_json::from_value(raw).unwrap();
    assert_eq!(activation.id, "act_1");
    assert_eq!(activation.license_id, "lic_1");
    assert_eq!(activation.device_fingerprint, "fp-123");
    assert_eq!(
        activation.device_name.as_deref(),
        Some("John's MacBook Pro")
    );
    assert_eq!(activation.status, "active");
    assert_eq!(activation.activated_at, "2026-01-01T00:00:00.000Z");
    assert_eq!(
        activation.last_seen_at.as_deref(),
        Some("2026-01-02T00:00:00.000Z")
    );
}

#[test]
fn activation_response_tolerates_missing_optional_fields() {
    let raw = json!({
        "id": "act_1",
        "licenseId": "lic_1",
        "deviceFingerprint": "fp-123",
        "status": "active",
        "activatedAt": "2026-01-01T00:00:00.000Z",
    });
    let activation: Activation = serde_json::from_value(raw).unwrap();
    assert_eq!(activation.device_name, None);
    assert_eq!(activation.last_seen_at, None);
}

#[test]
fn validation_result_deserializes_the_valid_outcome() {
    let raw = json!({
        "valid": true,
        "code": "VALID",
        "licenseId": "lic_1",
        "features": ["api-access", "premium-support"],
        "expiresAt": "2027-01-01T00:00:00.000Z",
        "product": { "id": "prod_1", "name": "Acme Suite" },
    });
    let result: ValidationResult = serde_json::from_value(raw).unwrap();
    assert!(result.valid);
    assert_eq!(result.code, ValidationCode::Valid);
    assert_eq!(result.license_id.as_deref(), Some("lic_1"));
    assert_eq!(
        result.features,
        Some(vec![
            "api-access".to_string(),
            "premium-support".to_string()
        ])
    );
    assert_eq!(
        result.product,
        Some(Product {
            id: "prod_1".to_string(),
            name: "Acme Suite".to_string()
        })
    );
}

#[test]
fn validation_result_deserializes_a_scope_mismatch_with_meta() {
    let raw = json!({
        "valid": false,
        "code": "FINGERPRINT_MISMATCH",
        "licenseId": "lic_1",
        "features": [],
        "expiresAt": null,
        "product": { "id": "prod_1", "name": "Acme Suite" },
        "meta": { "missing": ["premium-support"], "available": ["api-access"] },
    });
    let result: ValidationResult = serde_json::from_value(raw).unwrap();
    assert!(!result.valid);
    assert_eq!(result.code, ValidationCode::FingerprintMismatch);
    assert_eq!(
        result.meta,
        Some(json!({ "missing": ["premium-support"], "available": ["api-access"] }))
    );
}

#[test]
fn validation_result_deserializes_the_not_found_outcome_with_no_license_fields() {
    let raw = json!({ "valid": false, "code": "NOT_FOUND" });
    let result: ValidationResult = serde_json::from_value(raw).unwrap();
    assert!(!result.valid);
    assert_eq!(result.code, ValidationCode::NotFound);
    assert_eq!(result.license_id, None);
    assert_eq!(result.product, None);
}

#[test]
fn lease_result_deserializes_camel_case() {
    let raw = json!({
        "leaseToken": "lt_01J5K8E9X7M3N2P4Q6R8S0T2V4",
        "expiresAt": "2026-01-01T01:00:00.000Z",
        "isOffline": true,
        "offlineToken": "eyJh.eyJh.sig",
        "heartbeatIntervalSeconds": 30,
    });
    let lease: LeaseResult = serde_json::from_value(raw).unwrap();
    assert_eq!(lease.lease_token, "lt_01J5K8E9X7M3N2P4Q6R8S0T2V4");
    assert!(lease.is_offline);
    assert_eq!(lease.offline_token.as_deref(), Some("eyJh.eyJh.sig"));
    assert_eq!(lease.heartbeat_interval_seconds, 30);
}

#[test]
fn lease_result_online_lease_has_no_offline_token() {
    let raw = json!({
        "leaseToken": "lt_01J5K8E9X7M3N2P4Q6R8S0T2V4",
        "expiresAt": "2026-01-01T01:00:00.000Z",
        "isOffline": false,
        "heartbeatIntervalSeconds": 30,
    });
    let lease: LeaseResult = serde_json::from_value(raw).unwrap();
    assert!(!lease.is_offline);
    assert_eq!(lease.offline_token, None);
}

#[test]
fn heartbeat_and_release_results_deserialize_camel_case() {
    let hb_raw = json!({
        "leaseToken": "lt_01J5K8E9X7M3N2P4Q6R8S0T2V4",
        "expiresAt": "2026-01-01T02:00:00.000Z",
    });
    let hb: HeartbeatResult = serde_json::from_value(hb_raw).unwrap();
    assert_eq!(hb.expires_at, "2026-01-01T02:00:00.000Z");

    let rel_raw = json!({
        "leaseToken": "lt_01J5K8E9X7M3N2P4Q6R8S0T2V4",
        "status": "released",
    });
    let rel: ReleaseResult = serde_json::from_value(rel_raw).unwrap();
    assert_eq!(rel.status, "released");
}

#[test]
fn usage_report_result_deserializes_the_real_wrapper_wire_shape() {
    // {accepted, duplicates, blocked, meters} — sdkUsageReportSchema.
    let raw = json!({
        "accepted": 2, "duplicates": 1, "blocked": 0,
        "meters": [{
            "meterName": "api_calls", "usageCount": 2, "overflowCount": 0,
            "status": "ok"
        }]
    });
    let result: UsageReportResult = serde_json::from_value(raw).unwrap();
    assert_eq!(result.accepted, 2);
    assert_eq!(result.duplicates, 1);
    assert_eq!(result.blocked, 0);
    assert_eq!(result.meters.len(), 1);
    assert_eq!(result.meters[0].meter_name, "api_calls");
}

#[test]
fn meter_state_deserializes_with_all_optionals_present() {
    let raw = json!({
        "meterName": "api_calls",
        "usageCount": 42,
        "usageLimit": 1000,
        "overflowCount": 0,
        "remaining": 958,
        "status": "ok",
        "lastResetAt": "2026-06-01T00:00:00.000Z",
        "nextResetAt": "2026-07-01T00:00:00.000Z",
    });
    let meter: MeterState = serde_json::from_value(raw).unwrap();
    assert_eq!(meter.meter_name, "api_calls");
    assert_eq!(meter.usage_limit, Some(1000));
    assert_eq!(meter.remaining, Some(958));
    assert_eq!(meter.status, "ok");
}

#[test]
fn meter_state_tolerates_missing_optional_reset_and_limit_fields() {
    // Matches the server's own meterSnapshotSchema, which declares
    // lastResetAt/nextResetAt/usageLimit/remaining as t.Optional(...).
    let raw = json!({
        "meterName": "api_calls",
        "usageCount": 42,
        "overflowCount": 0,
        "status": "ok",
    });
    let meter: MeterState = serde_json::from_value(raw).unwrap();
    assert_eq!(meter.usage_limit, None);
    assert_eq!(meter.remaining, None);
    assert_eq!(meter.last_reset_at, None);
    assert_eq!(meter.next_reset_at, None);
}

#[test]
fn meter_state_accepts_null_reset_times() {
    // A meter with no reset times reads them as None, whether null or absent — the same
    // as the TypeScript SDK's `lastResetAt?: string | null`.
    let raw = json!({
        "meterName": "seats",
        "usageCount": 3,
        "usageLimit": null,
        "overflowCount": 0,
        "remaining": null,
        "status": "ok",
        "lastResetAt": null,
        "nextResetAt": null,
    });
    let meter: MeterState = serde_json::from_value(raw).unwrap();
    assert_eq!(meter.last_reset_at, None);
    assert_eq!(meter.next_reset_at, None);
    assert_eq!(meter.usage_limit, None);
}

#[test]
fn meter_state_keeps_the_never_reset_sentinel() {
    // The server's `never` period: nextResetAt is 9999-12-31, passed through as-is.
    let raw = json!({
        "meterName": "lifetime",
        "usageCount": 1,
        "overflowCount": 0,
        "status": "ok",
        "lastResetAt": "2026-10-12T00:00:00.000Z",
        "nextResetAt": "9999-12-31T23:59:59.000Z",
    });
    let meter: MeterState = serde_json::from_value(raw).unwrap();
    assert_eq!(meter.next_reset_at.as_deref(), Some("9999-12-31T23:59:59.000Z"));
}

fn sample_artifact_json() -> serde_json::Value {
    json!({
        "id": "art_1",
        "productId": "prod_1",
        "version": "1.2.3",
        "versionSortable": "000001.000002.000003",
        "platform": "darwin",
        "arch": "arm64",
        "channel": "stable",
        "status": "published",
        "yanked": false,
        "publishedAt": "2026-05-01T00:00:00.000Z",
        "isSecurityUpdate": false,
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "sizeBytes": 104857600,
    })
}

#[test]
fn artifact_deserializes_camel_case_with_minimal_optionals() {
    let artifact: Artifact = serde_json::from_value(sample_artifact_json()).unwrap();
    assert_eq!(artifact.id, "art_1");
    assert_eq!(artifact.version_sortable, "000001.000002.000003");
    assert!(!artifact.yanked);
    assert_eq!(artifact.yanked_reason, None);
    assert_eq!(artifact.content_type, None);
    assert_eq!(artifact.original_filename, None);
}

#[test]
fn latest_artifact_result_deserializes_camel_case() {
    let raw = json!({
        "artifact": sample_artifact_json(),
        "updateAvailable": true,
    });
    let result: LatestArtifactResult = serde_json::from_value(raw).unwrap();
    assert!(result.update_available);
    assert_eq!(result.artifact.id, "art_1");
}

#[test]
fn download_url_deserializes_snake_case_not_camel_case() {
    // The one gotcha: this is what artifactService.getDownloadUrl actually
    // returns and what the server forwards verbatim — snake_case, despite
    // most of the rest of the /v1 surface being camelCase.
    let raw = json!({
        "download_url": "https://cdn.example.com/artifacts/signed/abc123",
        "expires_at": "2026-01-01T00:15:00.000Z",
        "size_bytes": 104857600,
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "filename": "acme-suite-1.2.3-darwin-arm64.dmg",
        "content_type": "application/octet-stream",
        "yanked": false,
    });
    let result: DownloadUrl = serde_json::from_value(raw).unwrap();
    assert_eq!(
        result.download_url,
        "https://cdn.example.com/artifacts/signed/abc123"
    );
    assert_eq!(result.size_bytes, 104_857_600);
    assert_eq!(
        result.filename.as_deref(),
        Some("acme-suite-1.2.3-darwin-arm64.dmg")
    );
    assert_eq!(
        result.content_type.as_deref(),
        Some("application/octet-stream")
    );
    assert!(!result.yanked);
}

#[test]
fn download_url_camel_case_keys_are_not_recognized() {
    // Sanity-check the negative: if the wire ever were camelCase, these
    // fields would silently fail to populate (all become None/default and
    // `size_bytes`/`yanked` are required, so this must fail to parse).
    let raw = json!({
        "downloadUrl": "https://cdn.example.com/artifacts/signed/abc123",
        "expiresAt": "2026-01-01T00:15:00.000Z",
        "sizeBytes": 104857600,
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "yanked": false,
    });
    let result: Result<DownloadUrl, _> = serde_json::from_value(raw);
    assert!(
        result.is_err(),
        "camelCase keys must NOT satisfy DownloadUrl — it is the snake_case exception"
    );
}

#[test]
fn transfer_result_deserializes_camel_case_nested_activations() {
    let raw = json!({
        "from": {
            "id": "act_old",
            "licenseId": "lic_1",
            "deviceFingerprint": "fp-old",
            "status": "transferred",
            "activatedAt": "2026-01-01T00:00:00.000Z",
        },
        "to": {
            "id": "act_new",
            "licenseId": "lic_1",
            "deviceFingerprint": "fp-new",
            "status": "active",
            "activatedAt": "2026-02-01T00:00:00.000Z",
        },
        "transfersRemaining": 2,
    });
    let result: TransferResult = serde_json::from_value(raw).unwrap();
    assert_eq!(result.from.status, "transferred");
    assert_eq!(result.to.status, "active");
    assert_eq!(result.transfers_remaining, Some(2));

    let unlimited: TransferResult = serde_json::from_value(serde_json::json!({
        "from": serde_json::to_value(&result.from).unwrap(),
        "to": serde_json::to_value(&result.to).unwrap(),
        "transfersRemaining": null,
    }))
    .unwrap();
    assert_eq!(unlimited.transfers_remaining, None);
}

#[test]
fn deactivate_result_deserializes_camel_case() {
    let raw = json!({ "id": "act_1", "status": "deactivated" });
    let result: DeactivateResult = serde_json::from_value(raw).unwrap();
    assert_eq!(result.id, "act_1");
    assert_eq!(result.status, "deactivated");
}

#[test]
fn license_summary_deserializes_camel_case_with_nullable_fields() {
    let raw = json!({
        "id": "lic_1",
        "licenseKey": "LIC-ABCD-1234",
        "productId": "prod_1",
        "productName": "Acme Suite",
        "policyId": "pol_1",
        "customerExternalId": "cust_1",
        "customerEmail": null,
        "status": "active",
        "fingerprint": "sha256:abcdef",
        "expiresAt": null,
        "lastSeenAt": "2026-01-01T00:00:00.000Z",
    });
    let summary: LicenseSummary = serde_json::from_value(raw).unwrap();
    assert_eq!(summary.license_key, "LIC-ABCD-1234");
    assert_eq!(summary.product_name.as_deref(), Some("Acme Suite"));
    assert_eq!(summary.customer_email, None);
    assert_eq!(summary.expires_at, None);
    assert_eq!(
        summary.last_seen_at.as_deref(),
        Some("2026-01-01T00:00:00.000Z")
    );
}

// ─────────────────────────────────────────────────────────────────────────
// Envelope — `apiSuccess`/`apiError`.
// ─────────────────────────────────────────────────────────────────────────

#[test]
fn envelope_wraps_a_validation_result_success_response() {
    let raw = json!({
        "success": true,
        "data": {
            "valid": true,
            "code": "VALID",
            "licenseId": "lic_1",
            "features": [],
            "expiresAt": null,
        },
    });
    let envelope: ApiResponse<ValidationResult> = serde_json::from_value(raw).unwrap();
    assert!(envelope.success);
    let data = envelope.data.expect("data must be present on success");
    assert!(data.valid);
    assert_eq!(data.code, ValidationCode::Valid);
    assert_eq!(envelope.error, None);
}

#[test]
fn envelope_wraps_a_download_url_success_response_snake_case() {
    let raw = json!({
        "success": true,
        "data": {
            "download_url": "https://cdn.example.com/artifacts/signed/abc123",
            "expires_at": "2026-01-01T00:15:00.000Z",
            "size_bytes": 2048,
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "filename": null,
            "content_type": null,
            "yanked": true,
        },
    });
    let envelope: ApiResponse<DownloadUrl> = serde_json::from_value(raw).unwrap();
    let data = envelope.data.expect("data must be present on success");
    assert_eq!(data.size_bytes, 2048);
    assert!(data.yanked);
    assert_eq!(data.filename, None);
}

#[test]
fn envelope_deserializes_an_error_response() {
    let raw = json!({
        "success": false,
        "error": {
            "code": "NOT_FOUND",
            "message": "Activation not found or already inactive",
        },
    });
    let envelope: ApiResponse<Activation> = serde_json::from_value(raw).unwrap();
    assert!(!envelope.success);
    assert_eq!(envelope.data, None);
    let error = envelope.error.expect("error must be present on failure");
    assert_eq!(error.code, "NOT_FOUND");
    assert_eq!(error.message, "Activation not found or already inactive");
    assert_eq!(error.details, None);
}

#[test]
fn envelope_deserializes_an_error_response_with_details() {
    let raw = json!({
        "success": false,
        "error": {
            "code": "VALIDATION_ERROR",
            "message": "Invalid request body",
            "details": [{ "field": "deviceFingerprint", "message": "Required" }],
        },
    });
    let envelope: ApiResponse<Activation> = serde_json::from_value(raw).unwrap();
    let error = envelope.error.expect("error must be present on failure");
    assert_eq!(
        error.details,
        Some(json!([{ "field": "deviceFingerprint", "message": "Required" }]))
    );
}

#[test]
fn api_error_struct_round_trips_through_serialize_and_deserialize() {
    let error = ApiError {
        code: "IP_NOT_ALLOWED".to_string(),
        message: "Request IP is not in the allowlist".to_string(),
        details: None,
    };
    let value = serde_json::to_value(&error).unwrap();
    assert_eq!(
        value,
        json!({ "code": "IP_NOT_ALLOWED", "message": "Request IP is not in the allowlist" })
    );
    let round_tripped: ApiError = serde_json::from_value(value).unwrap();
    assert_eq!(round_tripped, error);
}

// ─────────────────────────────────────────────────────────────────────────
// Project 2 — device binding, user binding, offline
// freshness claims.
// ─────────────────────────────────────────────────────────────────────────

#[test]
fn p2_validation_codes_round_trip_and_unknown_still_falls_back() {
    for (wire, code) in [
        ("DEVICE_BINDING_MISMATCH", ValidationCode::DeviceBindingMismatch),
        ("USER_REF_REQUIRED", ValidationCode::UserRefRequired),
        ("USER_MISMATCH", ValidationCode::UserMismatch),
    ] {
        let parsed: ValidationCode = serde_json::from_value(json!(wire)).unwrap();
        assert_eq!(parsed, code);
        assert_eq!(code.as_wire_str(), wire);
        assert_eq!(serde_json::to_value(&code).unwrap(), json!(wire));
    }
    let unknown: ValidationCode = serde_json::from_value(json!("USER_MISMATCH_V2")).unwrap();
    assert_eq!(unknown, ValidationCode::Unknown("USER_MISMATCH_V2".to_string()));
    assert_eq!(serde_json::to_value(&unknown).unwrap(), json!("USER_MISMATCH_V2"));
}

#[test]
fn validate_request_round_trips_device_metadata_and_user_ref() {
    let req = ValidateRequest {
        device_fingerprint: "fp-123".to_string(),
        scope: None,
        device_metadata: Some(json!({ "motherboardUuid": "564d1b2a-7c3f-4d8e-9a1b-2c3d4e5f6a7b", "diskSerial": "S3Z9NB0K" })),
        user_ref: Some("user-42".to_string()),
        nonce: None,
    };
    let value = serde_json::to_value(&req).unwrap();
    assert_eq!(
        value,
        json!({
            "deviceFingerprint": "fp-123",
            "deviceMetadata": { "motherboardUuid": "564d1b2a-7c3f-4d8e-9a1b-2c3d4e5f6a7b", "diskSerial": "S3Z9NB0K" },
            "userRef": "user-42",
        })
    );
    let back: ValidateRequest = serde_json::from_value(value).unwrap();
    assert_eq!(back, req);

    // Absent ⇒ omitted, so a pre-P2 request body is byte-identical.
    let bare = ValidateRequest {
        device_fingerprint: "fp-123".to_string(),
        scope: None,
        device_metadata: None,
        user_ref: None,
        nonce: None,
    };
    assert_eq!(serde_json::to_value(&bare).unwrap(), json!({ "deviceFingerprint": "fp-123" }));
}

#[test]
fn activate_request_serializes_user_ref() {
    let req = ActivateRequest {
        device_fingerprint: "fp-123".to_string(),
        device_name: None,
        device_metadata: None,
        user_ref: Some("user-42".to_string()),
        nonce: None,
    };
    assert_eq!(
        serde_json::to_value(&req).unwrap(),
        json!({ "deviceFingerprint": "fp-123", "userRef": "user-42" })
    );
}

#[test]
fn activation_response_reads_user_ref_null_or_present() {
    let base = json!({
        "id": "act_1",
        "licenseId": "lic_1",
        "deviceFingerprint": "fp-123",
        "status": "active",
        "activatedAt": "2026-10-10T00:00:00.000Z",
    });
    let mut with = base.clone();
    with["userRef"] = json!("user-42");
    let a: Activation = serde_json::from_value(with).unwrap();
    assert_eq!(a.user_ref.as_deref(), Some("user-42"));
    let mut null = base.clone();
    null["userRef"] = json!(null);
    let a: Activation = serde_json::from_value(null).unwrap();
    assert_eq!(a.user_ref, None);
    let a: Activation = serde_json::from_value(base).unwrap();
    assert_eq!(a.user_ref, None);
}

#[test]
fn validation_result_round_trips_device_changed_score_and_offline_token() {
    let wire = json!({
        "valid": true,
        "code": "VALID",
        "licenseId": "lic_1",
        "deviceChanged": true,
        "deviceRebaselined": true,
        "deviceMatchScoreBp": 8000,
        "offlineToken": "eyJh.eyJh.sig",
        "offlineTokenExpiresAt": "2026-10-17T00:00:00.000Z",
    });
    let r: ValidationResult = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(r.device_changed, Some(true));
    assert_eq!(r.device_rebaselined, Some(true));
    assert_eq!(r.device_match_score_bp, Some(8000));
    assert_eq!(r.offline_token.as_deref(), Some("eyJh.eyJh.sig"));
    // The response structs carry no `nonce`: the echoed nonce is checked inside the signed
    // attestation, never read from `data`, so the result round-trips to exactly the wire body.
    let back = serde_json::to_value(&r).unwrap();
    assert_eq!(back, wire);

    let mismatch: ValidationResult = serde_json::from_value(json!({
        "valid": false,
        "code": "DEVICE_BINDING_MISMATCH",
        "deviceMatchScoreBp": 4000,
    }))
    .unwrap();
    assert_eq!(mismatch.code, ValidationCode::DeviceBindingMismatch);
    assert_eq!(mismatch.device_changed, None);
    assert_eq!(mismatch.device_rebaselined, None);
    assert_eq!(mismatch.device_match_score_bp, Some(4000));
}

#[test]
fn activation_token_payload_reads_freshness_claims_absent_or_present() {
    use authvon_core::tokens::ActivationTokenPayload;
    let mut payload: serde_json::Value =
        serde_json::from_str(include_str!("../../fixtures/activation_token.payload.json")).unwrap();
    let obj = payload.as_object_mut().unwrap();
    obj.remove("rev_max_age");
    obj.remove("first_conn_by");

    let absent: ActivationTokenPayload = serde_json::from_value(payload.clone()).unwrap();
    assert_eq!(absent.rev_max_age, None);
    assert_eq!(absent.first_conn_by, None);

    payload["rev_max_age"] = json!(604800);
    payload["first_conn_by"] = json!(1767312000);
    let present: ActivationTokenPayload = serde_json::from_value(payload).unwrap();
    assert_eq!(present.rev_max_age, Some(604800));
    assert_eq!(present.first_conn_by, Some(1767312000));
}

#[test]
fn offline_valid_is_a_known_validation_code() {
    let code: ValidationCode = serde_json::from_value(json!("OFFLINE_VALID")).unwrap();
    assert_eq!(code, ValidationCode::OfflineValid);
    assert_eq!(code.as_wire_str(), "OFFLINE_VALID");
    assert_eq!(serde_json::to_value(&code).unwrap(), json!("OFFLINE_VALID"));
}

#[test]
fn activation_and_lease_results_serialize_without_a_nonce_key() {
    let a: Activation = serde_json::from_value(json!({
        "id": "act_1", "licenseId": "lic_1", "deviceFingerprint": "fp",
        "status": "active", "activatedAt": "2026-10-10T00:00:00.000Z", "nonce": "ignored",
    }))
    .unwrap();
    assert!(serde_json::to_value(&a).unwrap().get("nonce").is_none());
    let l: LeaseResult = serde_json::from_value(json!({
        "leaseToken": "t", "expiresAt": "2026-10-10T00:00:00.000Z", "isOffline": false,
        "heartbeatIntervalSeconds": 120, "nonce": "ignored",
    }))
    .unwrap();
    assert!(serde_json::to_value(&l).unwrap().get("nonce").is_none());
}
