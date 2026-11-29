//! Every Rust snippet this repository publishes, kept here so they are compiled
//! on every `cargo test --workspace` rather than trusted. Four documents now
//! print the same handful of calls:
//!
//! - `docs/API-INTEGRATION-GUIDE.md`
//! - this crate's `README.md`
//! - `docs/getting-started.md`
//! - `docs/portal/getting-started.md` and `docs/portal/errors.md` — the public
//!   documentation portal, which is the copy a customer reads first
//!
//! Markdown code blocks are not doctests unless the file is pulled in with
//! `include_str!`, and this crate's `lib.rs` carries its own module docs — so
//! without this example nothing would notice any of them going stale. If this
//! stops compiling, those documents are wrong; fix them together.
//!
//! **What this does and does not guarantee.** It proves the spellings below
//! compile. It does NOT tie any document's text to this file: nothing checks
//! that a page still contains what a function here contains, so the two can
//! drift and only a reader would notice. Compile errors reached published
//! pages before this file covered them — `{}` on `ValidationCode`, which has
//! no `Display`; and `e.is_network()`, which is not a method `AuthvonError` has.
//! Changing a snippet in a document means changing it here in the same commit.

use authvon::AuthvonError;
use authvon::{ActivateInput, AuthvonClient};
use authvon::ClientConfig;

#[allow(dead_code)]
async fn from_the_guide() -> Result<(), Box<dyn std::error::Error>> {
    let config = ClientConfig::new(
        "https://licensing.example.com",
        "AFP5-DGLX-478S-UZU2",
    );
    let client = AuthvonClient::new(config)?;

    client.start().await?;
    match client
        .activate(ActivateInput {
            // The SDK collects the fingerprint, name and components itself.
            // To override: device_fingerprint: Some("sha256-of-machine-id".into()),
            ..Default::default()
        })
        .await
    {
        Ok(_) => {}
        Err(AuthvonError::Network(_)) => {}
        Err(e) => return Err(e.into()),
    }

    let _result = client.validate().await?;
    Ok(())
}

/// The startup sequence from this crate's `README.md`. It differs from
/// `from_the_guide()` — it checks `result.valid` and bails — so it is compiled
/// separately. The README writes the bail as `anyhow::bail!`; `anyhow` is not a
/// dependency here, so the equivalent `Err(format!(..).into())` stands in.
#[allow(dead_code)]
async fn startup_from_the_readme() -> Result<(), Box<dyn std::error::Error>> {
    let config = ClientConfig::new("https://licensing.example.com", "AFP5-DGLX-478S-UZU2");
    let client = AuthvonClient::new(config)?;

    client.start().await?;
    match client
        .activate(ActivateInput {
            // The SDK collects the fingerprint, name and components itself.
            // To override: device_fingerprint: Some("sha256-of-machine-id".into()),
            ..Default::default()
        })
        .await
    {
        Ok(_) => {}
        Err(AuthvonError::Network(_)) => {}
        Err(e) => return Err(e.into()),
    }

    let result = client.validate().await?;
    if !result.valid {
        return Err(format!("licence {:?}", result.code).into());
    }
    Ok(())
}

/// The configuration block from `README.md`.
#[allow(dead_code)]
fn config_from_the_readme() -> ClientConfig {
    ClientConfig::new("https://licensing.example.com", "AFP5-DGLX-478S-UZU2")
        .with_timeout(std::time::Duration::from_secs(30))
        .with_revocation_check_interval_seconds(900)
        .with_encrypt_cache(true)
        .with_expected_issuer("https://licensing.example.com")
}

/// `stop()` returns `()`, not a `Result` — the README must not apply `?` to it.
#[allow(dead_code)]
async fn shutdown(client: &AuthvonClient) {
    client.stop().await;
}

/// The whole program printed on the portal's landing page
/// (`docs/portal/getting-started.md`, the "Rust" section).
///
/// Two spellings here are load-bearing and were wrong on that page
/// until a review caught them: `ValidationCode` derives
/// `Debug` but not `Display`, so the code formats with `{:?}`; and `activate`
/// has NO offline fallback, so `?` on it ended the program on every start
/// without a network — before `validate`, which does have one, could answer
/// from the cached token. A `Network` error from `activate` is not a verdict on
/// the licence and must not propagate; anything else is and does.
#[allow(dead_code)]
async fn from_the_portal_landing_page() -> Result<(), Box<dyn std::error::Error>> {
    let config = ClientConfig::new("https://licensing.example.com", "XXXX-XXXX-XXXX-XXXX");
    let client = AuthvonClient::new(config)?;

    client.start().await?;

    match client
        .activate(ActivateInput {
            // To override the collected identity: device_fingerprint: Some(stable_device_id()),
            ..Default::default()
        })
        .await
    {
        Ok(_) => {}
        Err(AuthvonError::Network(_)) => {}
        Err(e) => return Err(e.into()),
    }

    let result = client.validate().await?;
    if !result.valid {
        eprintln!("licence {:?}", result.code);
        std::process::exit(1);
    }

    client.stop().await;
    Ok(())
}

/// The portal page leaves this to the reader — what counts as "the same machine"
/// differs per product — so it stands in for whatever they write.
#[allow(dead_code)]
fn stable_device_id() -> String {
    "sha256-of-something-stable".to_string()
}

/// The three outcomes the documents tell a reader to collapse to.
#[allow(dead_code)]
enum Status {
    Ok,
    Denied,
    Unknown,
}

/// The denied/unknown triage printed in `docs/getting-started.md`
/// and in `docs/portal/errors.md`.
///
/// This is the snippet that carried `e.is_network()` — a method `AuthvonError`
/// does not have, since it is a plain `thiserror` enum with no `impl` block — so
/// the published version had never compiled. The arms are also ORDERED: because
/// `validate()` falls back to the offline check on any failure, a pure
/// connectivity problem usually surfaces as `AuthvonError::License` with
/// `NO_OFFLINE_TOKEN`, and putting the catch-all first turns "nobody answered"
/// into "the licence says no" — locking out a paying customer who has simply
/// never been online. Reordering these arms compiles fine and is still wrong.
#[allow(dead_code)]
async fn triage(client: &AuthvonClient) -> Result<Status, Box<dyn std::error::Error>> {
    Ok(match client.validate().await {
        Ok(r) if r.valid => Status::Ok,
        Ok(_) => Status::Denied,
        Err(AuthvonError::License { ref code, .. })
            if code == "NO_OFFLINE_TOKEN" || code == "NO_PUBLIC_KEY" => Status::Unknown,
        Err(AuthvonError::Network(_)) => Status::Unknown,
        Err(e)                        => return Err(e.into()),
    })
}

fn main() {}
