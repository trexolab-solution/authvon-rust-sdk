# authvon

Official Rust SDK for the [Authvon](https://trexolab.com/products/authvon)
licensing engine — activation, validation, floating seats, metered usage, update
checks and signed artifact downloads.

**This is the crate to depend on** for a Rust application. It is the async client:
HTTP transport, local cache and background workers. Every cryptographic decision it
makes is delegated to `authvon-core`, which has no networking, no filesystem and no
clock of its own. If you only need to *verify* a token you already hold (in a WASM
bundle, on an air-gapped box), depend on `authvon-core` alone and skip this crate.

## Install

```toml
[dependencies]
authvon = "0.7"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

Needs a stable Rust toolchain and an Authvon server version 0.5.0 or later.

## Quickstart

```rust,no_run
use authvon::{ActivateInput, AuthvonClient, ClientConfig};

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let client = AuthvonClient::new(ClientConfig::new(
    "https://licensing.example.com",
    "AFP5-DGLX-478S-UZU2",
))?;

// Background workers: revocation polling, heartbeats, usage flushing.
client.start().await?;

// The SDK reads the machine itself; set a field of ActivateInput only to override it.
client.activate(ActivateInput::default()).await?;

let result = client.validate().await?;

client.stop().await;
# Ok(())
# }
```

The licence key travels as `Authorization: License <key>` on every request. It is
the credential that ships inside your application — never an Authvon API key, which
can revoke every licence you have ever issued and belongs only on your own servers.

## Configuration

`ClientConfig::new(base_url, license_key)` carries working defaults: a 10-second
timeout, at-rest cache encryption on, and storage chosen for the platform. Override
with the `with_*` builders:

```rust,no_run
use authvon::ClientConfig;
use std::time::Duration;

let config = ClientConfig::new("https://licensing.example.com", "AFP5-DGLX-478S-UZU2")
    .with_timeout(Duration::from_secs(30))
    .with_revocation_check_interval_seconds(900)
    .with_encrypt_cache(true);
```

| Builder | Default | Notes |
|---|---|---|
| `with_public_key` | unset | Pin an Ed25519 key (raw base64url, SPKI PEM, or JWKS JSON). Unset means the key set is fetched from `/v1/.well-known/jwks.json`. |
| `with_timeout` | 10s | Per-request. |
| `with_max_retries` | 3 | Retries after a network error or a 5xx answer, with a pause that doubles each time (1 s, 2 s, 4 s, ...). 0 to 10; `0` is one attempt and no retry. See [Starting offline without the wait](https://github.com/trexolab-solution/authvon-rust-sdk/blob/main/docs/offline.md#starting-offline-without-the-wait). |
| `with_encrypt_cache` | `true` | AES-256-GCM at rest, keyed from the licence key. |
| `with_storage` | `Storage::Auto` | `Storage::File` (`~/.authvon`), `Storage::Memory`, or `Storage::Custom` with your own `StorageAdapter` — the TypeScript `storage` union. |
| `with_revocation_check_interval_seconds` | 3600 | Background revocation-list refresh. |
| `with_user_ref` | unset | End-user reference for user-bound licences. |
| `with_expected_issuer` | unset | Your deployment's public origin; every signed token must carry it as its issuer, or the call fails with `ISSUER_MISMATCH`. |
| `with_device_probe` | platform probe | Replaces how the machine is read (tests, unusual platforms). |
| `with_usage_flush_interval_ms` / `with_usage_flush_batch_size` | 10 000 / 100 | Metered usage batching. |

HTTPS is enforced by the transport; plain `http://` is accepted only for loopback,
so a dev instance on `127.0.0.1` works without weakening anything shipped.

## What the client does

| Area | Methods |
|---|---|
| Lifecycle | `start`, `stop` |
| Devices | `activate`, `deactivate`, `transfer_to` |
| Validation | `validate`, `validate_with`, `is_revoked`, `ensure_public_keys` |
| Signed token for your own verifier | `activation_token` (the cached offline token as `Option<String>`; local, read-only) |
| Floating seats | `acquire_seat`, `release_seat` |
| Metered usage | `flush_usage`, `get_usage` |
| Distribution | `check_for_update`, `download_artifact` |
| Domain tokens (no client) | `verify_domain_token`, `report_domain_usage` |

`validate()` tries the network first and falls back to verifying a signed token it
already holds — so a machine that loses connectivity keeps working, and a machine
that never had any can still be licensed through an offline activation token.

## Errors

Everything returns `Result<_, AuthvonError>` (`authvon::AuthvonError`, defined in `authvon-core`). One
error type spans both crates deliberately: a signature that fails to verify reports
the same way whether it was fetched over HTTP a moment ago or read off disk in a
vault with no network.

## Key rotation

Tokens carry a `kid` naming the key that signed them, and the SDK refetches the JWKS
key set once when it meets a `kid` it does not know — so a server-side rotation does
not strand running clients.

That recovery is unavailable to a **pinned** key, by construction. If you pin with
`with_public_key`, ship the client update carrying the new key *before* rotating on
the server, not after.

## Documentation

The guides live in the [`docs/`](https://github.com/trexolab-solution/authvon-rust-sdk/tree/main/docs) directory of the source repository:

| Page | What it answers |
|---|---|
| `getting-started.md` | A first integration, and what each step is for |
| `api.md` | Every method: parameters, returns, errors |
| `offline.md` | The cache, the signed token, revocation, clocks |
| `core.md` | Verifying without the SDK (`authvon-core`) |

## License

Apache-2.0.
