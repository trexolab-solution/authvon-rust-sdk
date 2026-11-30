//! Integration test for the offline-validation fallback,
//! exercised through the *public* `AuthvonClient::validate()` method (not
//! the private `validate_offline` helper — that's covered by fast inline
//! unit tests in `authvon/src/client.rs`).
//!
//! Points `base_url` at `http://127.0.0.1:1` — a reserved, never-listened-on
//! loopback port (loopback plain-HTTP is allowed by
//! the SDK's transport host check specifically for local
//! dev/test use) — so every request gets an immediate `ECONNREFUSED`
//! rather than hanging for a connect timeout. `validate()` retries network
//! errors 3 times with exponential backoff (~1s+2s+4s ≈ 7s) before falling
//! back to the cached offline token, so this test takes a few seconds by
//! design — that's the accepted cost of one genuine end-to-end proof that
//! offline fallback works when the network is truly unreachable.

use authvon::{AcquireSeatOptions, AuthvonClient, ClientConfig, MemoryAdapter, StorageAdapter};

fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

struct EmptyProbe;
impl authvon::HostProbe for EmptyProbe {
    fn read(&self) -> authvon::HostFacts {
        authvon::HostFacts::default()
    }
}


const JWKS_JSON: &str = include_str!("../../fixtures/jwks.json");
const ACTIVATION_TOKEN_JWT: &str = include_str!("../../fixtures/activation_token.jwt");
const FIXTURE_LICENSE_ID: &str = "a1111111-1111-4111-8111-111111111111";

#[tokio::test]
async fn validate_falls_back_to_the_cached_offline_token_when_unreachable() {
    let storage = MemoryAdapter::new();
    let cached_activation = serde_json::json!({
        "id": "some-activation-id",
        "deviceFingerprint": "some-fingerprint",
        "token": ACTIVATION_TOKEN_JWT.trim(),
    });
    storage
        .set("activation", &cached_activation.to_string())
        .await
        .expect("seeding the in-memory storage should not fail");
    // The fixture token's `first_conn_by` is long past: without a recorded
    // revocation fetch the offline path would (correctly) refuse it.
    storage
        .set("revocation-fetched-at", &now_unix().to_string())
        .await
        .expect("seeding the in-memory storage should not fail");

    // `encrypt_cache` defaults to `true`, which would wrap `storage` in
    // `EncryptedAdapter` inside `AuthvonClient::new` — but we've just seeded
    // the raw adapter with plaintext JSON directly (there's no way to reach
    // the wrapped adapter from outside the crate to seed it *after*
    // wrapping, since `AuthvonClient::storage` is private). Disable
    // encryption so the plaintext we seeded round-trips as-is.
    let config = ClientConfig::new("http://127.0.0.1:1", "lic_test_key")
        .with_device_probe(std::sync::Arc::new(EmptyProbe))
        .with_public_key(JWKS_JSON)
        .with_encrypt_cache(false)
        .with_storage(authvon::Storage::Custom(Box::new(storage)));
    let client = AuthvonClient::new(config).expect("client construction should succeed");

    let result = client.validate().await.expect(
        "validate() should fall back to the cached offline token when the network is unreachable",
    );

    assert!(result.valid);
    assert_eq!(result.license_id.as_deref(), Some(FIXTURE_LICENSE_ID));
    // Same code as the TypeScript SDK; no `meta`.
    assert_eq!(result.code, authvon::ValidationCode::OfflineValid);
    assert_eq!(result.meta, None);
}

/// `activation_token()` for a host application that verifies the token itself: the cached token
/// comes back as it was stored, with no network involved. The address never listens and a network
/// attempt retries for about seven seconds, so an immediate answer proves none was made.
#[tokio::test]
async fn activation_token_comes_from_the_cache_and_never_touches_the_network() {
    let storage = MemoryAdapter::new();
    storage
        .set(
            "activation",
            &serde_json::json!({
                "id": "some-activation-id",
                "deviceFingerprint": "some-fingerprint",
                "token": ACTIVATION_TOKEN_JWT.trim(),
            })
            .to_string(),
        )
        .await
        .expect("seeding the in-memory storage should not fail");
    let config = ClientConfig::new("http://127.0.0.1:1", "lic_test_key")
        .with_device_probe(std::sync::Arc::new(EmptyProbe))
        .with_public_key(JWKS_JSON)
        .with_encrypt_cache(false)
        .with_storage(authvon::Storage::Custom(Box::new(storage)));
    let client = AuthvonClient::new(config).expect("client construction should succeed");

    let started = std::time::Instant::now();
    let token = client.activation_token().await;
    assert_eq!(token.as_deref(), Some(ACTIVATION_TOKEN_JWT.trim()));
    assert!(started.elapsed() < std::time::Duration::from_millis(500), "it must not wait on the network");

    // The same client, asked again, still holds the same token: nothing was consumed.
    assert_eq!(client.activation_token().await.as_deref(), Some(ACTIVATION_TOKEN_JWT.trim()));
}

#[tokio::test]
async fn activation_token_is_none_for_a_client_that_never_activated() {
    let config = ClientConfig::new("http://127.0.0.1:1", "lic_test_key")
        .with_device_probe(std::sync::Arc::new(EmptyProbe))
        .with_public_key(JWKS_JSON)
        .with_storage(authvon::Storage::Custom(Box::new(MemoryAdapter::new())));
    let client = AuthvonClient::new(config).expect("client construction should succeed");
    assert_eq!(client.activation_token().await, None);
}

/// `127.0.0.1:1` never listens: a network attempt would surface as a transport error, so a
/// License error proves the check ran before any request.
#[tokio::test]
async fn offline_acquire_without_any_fingerprint_fails_before_sending() {
    let config = ClientConfig::new("http://127.0.0.1:1", "lic_test_key")
        .with_device_probe(std::sync::Arc::new(EmptyProbe))
        .with_public_key(JWKS_JSON)
        .with_encrypt_cache(false)
        .with_storage(authvon::Storage::Custom(Box::new(MemoryAdapter::new())));
    let client = AuthvonClient::new(config).expect("client construction should succeed");
    let err = client
        .acquire_seat(AcquireSeatOptions { offline: Some(true), ..Default::default() })
        .await
        .expect_err("an offline acquire without a fingerprint must fail");
    match err {
        authvon::AuthvonError::License { code, .. } => assert_eq!(code, "DEVICE_FINGERPRINT_REQUIRED"),
        other => panic!("expected a License error, got {other:?}"),
    }
}

/// The client applies the same rule: an explicit "" on an offline acquire with nothing cached
/// fails locally, before any request (the old code sent the "" and got a server 400).
#[tokio::test]
async fn offline_acquire_with_an_empty_fingerprint_and_no_cache_fails_before_sending() {
    let config = ClientConfig::new("http://127.0.0.1:1", "lic_test_key")
        .with_device_probe(std::sync::Arc::new(EmptyProbe))
        .with_public_key(JWKS_JSON)
        .with_encrypt_cache(false)
        .with_storage(authvon::Storage::Custom(Box::new(MemoryAdapter::new())));
    let client = AuthvonClient::new(config).expect("client construction should succeed");
    let err = client
        .acquire_seat(AcquireSeatOptions { offline: Some(true), device_fingerprint: Some(String::new()), ..Default::default() })
        .await
        .expect_err("an offline acquire with an empty fingerprint and no cache must fail");
    match err {
        authvon::AuthvonError::License { code, .. } => assert_eq!(code, "DEVICE_FINGERPRINT_REQUIRED"),
        other => panic!("expected a License error, got {other:?}"),
    }
}

// ── offline freshness ─────────────────────────────────────────
//
// The fixture activation token carries `rev_max_age: 604800` and
// `first_conn_by: 1767312000` (January 2026, long past) and `exp` in 2099.
// `127.0.0.1:1` never listens, so `validate()` falls back to the offline path.

async fn offline_validate_with_fetched_at(fetched_at: Option<i64>) -> Result<authvon::ValidationResult, authvon::AuthvonError> {
    let storage = MemoryAdapter::new();
    let cached_activation = serde_json::json!({
        "id": "some-activation-id",
        "deviceFingerprint": "some-fingerprint",
        "token": ACTIVATION_TOKEN_JWT.trim(),
    });
    storage.set("activation", &cached_activation.to_string()).await.unwrap();
    if let Some(at) = fetched_at {
        storage.set("revocation-fetched-at", &at.to_string()).await.unwrap();
    }
    let config = ClientConfig::new("http://127.0.0.1:1", "lic_test_key")
        .with_device_probe(std::sync::Arc::new(EmptyProbe))
        .with_public_key(JWKS_JSON)
        .with_encrypt_cache(false)
        .with_storage(authvon::Storage::Custom(Box::new(storage)));
    AuthvonClient::new(config).expect("client construction should succeed").validate().await
}

fn license_code(result: Result<authvon::ValidationResult, authvon::AuthvonError>) -> String {
    match result {
        Err(authvon::AuthvonError::License { code, .. }) => code,
        other => panic!("expected a License error, got {other:?}"),
    }
}

/// [enforces:firstConnectionGraceSeconds]
#[tokio::test]
async fn validate_offline_after_first_conn_by_with_no_recorded_fetch_is_first_connection_required() {
    assert_eq!(license_code(offline_validate_with_fetched_at(None).await), "FIRST_CONNECTION_REQUIRED");
}

/// [enforces:firstConnectionGraceSeconds]
/// [enforces:revocationCheckMaxStalenessSeconds]
#[tokio::test]
async fn validate_offline_with_a_fresh_recorded_fetch_passes() {
    let result = offline_validate_with_fetched_at(Some(now_unix()))
        .await
        .expect("a fresh fetch satisfies both freshness rules");
    assert!(result.valid);
    assert_eq!(result.license_id.as_deref(), Some(FIXTURE_LICENSE_ID));
}

/// [enforces:revocationCheckMaxStalenessSeconds]
#[tokio::test]
async fn validate_offline_with_a_fetch_older_than_rev_max_age_is_revocation_list_stale() {
    let old = now_unix() - 604_800 - 60;
    assert_eq!(license_code(offline_validate_with_fetched_at(Some(old)).await), "REVOCATION_LIST_STALE");
}

/// A garbled stamp counts as "never fetched".
/// [enforces:firstConnectionGraceSeconds]
#[tokio::test]
async fn validate_offline_with_a_garbled_fetched_at_counts_as_never_fetched() {
    let storage = MemoryAdapter::new();
    let cached_activation = serde_json::json!({
        "id": "some-activation-id",
        "deviceFingerprint": "some-fingerprint",
        "token": ACTIVATION_TOKEN_JWT.trim(),
    });
    storage.set("activation", &cached_activation.to_string()).await.unwrap();
    storage.set("revocation-fetched-at", "not-a-number").await.unwrap();
    let config = ClientConfig::new("http://127.0.0.1:1", "lic_test_key")
        .with_device_probe(std::sync::Arc::new(EmptyProbe))
        .with_public_key(JWKS_JSON)
        .with_encrypt_cache(false)
        .with_storage(authvon::Storage::Custom(Box::new(storage)));
    let result = AuthvonClient::new(config).unwrap().validate().await;
    assert_eq!(license_code(result), "FIRST_CONNECTION_REQUIRED");
}
