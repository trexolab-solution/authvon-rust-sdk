//! Live end-to-end smoke test — Rust SDK (`authvon`) against a REAL, running
//! Authvon server (not a mock, not an unreachable loopback like the crate's
//! integration tests use to exercise the offline fallback).
//!
//! Unlike `domain_verify.rs` (fully offline, no network), this example
//! drives the online HTTP path: `activate()` then `validate()`, both of
//! which send a fresh anti-replay nonce and STRICTLY verify the
//! server's signed response attestation (Ed25519 signature + rdg digest +
//! echoed nonce + `exp`) via `authvon_core`'s `parse_attested` — there is no
//! offline fallback for `activate`, so a successful run here is proof the
//! whole signed-response-attestation contract works end-to-end
//! against a live deployment, not just in-process fixtures.
//!
//! Run (from the repository root of this crate):
//! ```sh
//! AUTHVON_ENDPOINT=http://127.0.0.1:9599 \
//! AUTHVON_LICENSE_KEY=<key from admin API> \
//! cargo run -p authvon --example live_smoke
//! ```
//!
//! `AUTHVON_ENDPOINT` defaults to `http://127.0.0.1:9599` (a local
//! test server) if unset. `http://127.0.0.1:...` is accepted
//! by `HttpTransport::new`'s HTTPS-or-loopback check even though it's plain
//! HTTP, since 127.0.0.1 is loopback (see `transport.rs`).

use authvon::ActivateInput;
use authvon::{AuthvonClient, ClientConfig};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let endpoint = std::env::var("AUTHVON_ENDPOINT")
        .unwrap_or_else(|_| "http://127.0.0.1:9599".to_string());
    let license_key = std::env::var("AUTHVON_LICENSE_KEY")
        .expect("AUTHVON_LICENSE_KEY env var must be set to a real license key");

    println!("== Authvon Rust SDK — LIVE smoke test ==");
    println!("endpoint: {endpoint}");

    let config = ClientConfig::new(endpoint, license_key);
    let client = AuthvonClient::new(config)?;

    client.start().await?;
    println!("client.start() ok (revocation-list poller primed)");

    println!("\n-- activate() --");
    let activation = client
        .activate(ActivateInput {
            // The SDK collects the identity itself; to override:
            // device_fingerprint: Some("my-fingerprint".to_string()),
            device_name: Some("Rust Smoke Device".to_string()),
            ..Default::default()
        })
        .await?;
    println!("activation.id: {}", activation.id);
    println!("activation (full): {activation:?}");

    println!("\n-- validate() --");
    let validation = client.validate().await?;
    println!("validation (full): {validation:?}");

    let skew_ms = client.get_clock_skew_ms();
    println!("\nclock_skew_ms: {skew_ms}");

    client.stop().await;

    if validation.valid {
        println!(
            "\nSUCCESS: activate + validate both succeeded against the live engine — \
             Ed25519 signed response attestation (nonce + rdg digest + exp) verified \
             end-to-end."
        );
        Ok(())
    } else {
        Err(format!("validate() returned valid=false: {validation:?}").into())
    }
}
