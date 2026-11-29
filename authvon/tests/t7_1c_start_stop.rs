//! Integration tests for `AuthvonClient::start`/`stop` —
//! idempotent start, clean cancellation of background machinery (revocation
//! poller + heartbeat + usage queue), and double-`stop`/`stop`-without-
//! `start` safety.
//!
//! Uses a reserved, never-listened-on loopback port (`http://127.0.0.1:1`)
//! so `start()`'s one-time revocation-list priming fetch (zero retries —
//! see `fetch_and_cache_revocation_list`'s doc comment in `client.rs`)
//! fails fast (`ECONNREFUSED`) instead of hanging on a connect timeout;
//! `start()` swallows that failure and still succeeds (best-effort prime),
//! exactly as it would for a host app calling `start()` while offline. A
//! large `revocation_check_interval_seconds` keeps the background poller
//! from ever ticking during these short-lived tests.

use authvon::{AuthvonClient, ClientConfig, MemoryAdapter};

struct EmptyProbe;
impl authvon::HostProbe for EmptyProbe {
    fn read(&self) -> authvon::HostFacts {
        authvon::HostFacts::default()
    }
}


const JWKS_JSON: &str = include_str!("../../fixtures/jwks.json");

fn test_client() -> AuthvonClient {
    let config = ClientConfig::new("http://127.0.0.1:1", "lic_test_key")
        .with_device_probe(std::sync::Arc::new(EmptyProbe))
        .with_public_key(JWKS_JSON)
        .with_storage(authvon::Storage::Custom(Box::new(MemoryAdapter::new())))
        .with_revocation_check_interval_seconds(3600);
    AuthvonClient::new(config).expect("client construction should succeed")
}

#[tokio::test]
async fn start_is_idempotent_and_stop_cancels_cleanly() {
    let client = test_client();

    client
        .start()
        .await
        .expect("start() should succeed with a pinned public key");
    // Calling start() again while already started must be a no-op — not an
    // error, and not a second spawned poller task.
    client
        .start()
        .await
        .expect("a second start() call should be a no-op, not an error");

    client.stop().await;
}

#[tokio::test]
async fn double_stop_is_safe() {
    let client = test_client();

    client
        .start()
        .await
        .expect("start() should succeed with a pinned public key");
    client.stop().await;
    // Nothing left to cancel or drain the second time — must not panic.
    client.stop().await;
}

#[tokio::test]
async fn stop_without_start_is_safe() {
    let client = test_client();
    // stop() before start() was ever called: no poll handle, no heartbeat,
    // and an empty usage queue — must not panic.
    client.stop().await;
}
