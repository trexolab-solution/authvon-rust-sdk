# Getting started

A first integration, and what each step is for.

## Depend on it

The crates are not yet published to crates.io. Until they are, depend on a local
checkout by path:

```toml
[dependencies]
authvon = { path = "../sdk-rust/authvon" }
tokio = { version = "1", features = ["full"] }   # the SDK is async
```

Needs a stable Rust toolchain.

## The four calls

```rust
use authvon::{ActivateInput, AuthvonClient, AuthvonError, ClientConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ClientConfig::new("https://licensing.example.com", "AFP5-DGLX-478S-UZU2");
    let client = AuthvonClient::new(config)?;

    client.start().await?;                                    // 1
    match client.activate(ActivateInput::default()).await     // 2
    {
        Ok(_) => {}
        // No network is not a verdict on the licence: step 3 can still verify
        // the token a previous run cached. A `?` here would end `main` first.
        Err(AuthvonError::Network(_)) => {}
        Err(e) => return Err(e.into()),
    }

    let result = client.validate().await?;                    // 3
    if !result.valid {
        eprintln!("licence {:?}", result.code);
        std::process::exit(1);
    }

    client.stop().await;                                      // 4
    Ok(())
}
```

`ActivateInput` is all optional and derives `Default`, so `ActivateInput::default()`
is the whole call; set a field (`..Default::default()`) only to override what the
SDK collects. `ValidationCode` derives `Debug` but not `Display`, so it formats with
`{:?}`.

### 1. `start()` — background work

Caches the revocation list and schedules its refresh.

Skippable if you are always online, and not skippable if you are not: a revoked
licence's cached token keeps a valid signature and expiry, so the revocation
list is the only thing that catches it offline. See [offline.md](offline.md).

### 2. `activate()` — bind to this device

Claims an activation slot and caches a signed token for offline use.

**This call needs a network, and the two around it do not.** `start()` swallows a
failed refresh and `validate()` verifies the cached token; `activate` resolves the
licence id, fetches the signing keys unless they are pinned, and posts, with no
offline path for any of it. So `?` on it, as the sequence above spells it, ends
the program on every start with no network — before step 3's fallback can answer.
Match on `AuthvonError::Network(_)` and let `validate` decide, as in the code above.

The SDK reads the machine itself. You can still pass `device_fingerprint` — for
example inside a container — and it wins. `device_name`, `device_metadata` and
`user_ref` are optional too.

#### What the SDK collects

`activate` (and every later `validate`) sends:

- **The fingerprint** — the operating system's machine id and your product id,
  hashed together with SHA-256. The raw machine id never leaves the device, and the
  same machine gets a different fingerprint under each product.
- **Three hashed components** — `motherboardUuid`, `diskSerial` and
  `macAddress`, each salted with the product id and hashed before sending; the
  server never receives a raw serial or MAC address. They feed fuzzy device binding.
  There is no CPU component (a CPU model is shared by every machine of that model),
  and firmware placeholder values are skipped.
- **The host name**, as `device_name`, unless you pass one.
- **Two flags**, `isContainer` and `isVirtualMachine`, recorded but outside the
  match score.

Nothing unreadable is invented: a component the platform will not give up is left
out. With no readable machine id at all, `activate` fails with
`DEVICE_FINGERPRINT_REQUIRED` — pass `device_fingerprint`. To replace how the
machine is read (tests, an unusual platform), implement `HostProbe` (it returns `HostFacts`, the same fields as the
TypeScript SDK's) and give it to `ClientConfig::with_device_probe`; without one the
SDK reads the platform itself.

#### Containers and virtual machines

The SDK detects a container and ignores the image's machine id (every container
from one image would share it). It uses a random id instead, kept under the key
`device-id` in its storage folder. **Mount that folder as a volume.** Without one,
every new container is a new device and consumes an activation. There is no
environment variable; the only override is `device_fingerprint` in code.

In a container the SDK sends no hardware component (they belong to the host and
would let sibling containers on one host score 100 %); the container is identified
by its random id alone, so a sibling container never matches another's
activation. For Kubernetes pods, auto-scaling and any other ephemeral container, use a
**floating licence with a short lease** (`acquire_seat`) rather than device
activations.

### 3. `validate()` — may this copy run

Asks the server, falling back to verifying the cached token locally if the
network path fails.

**Activate before validating.** Without an activation there is no cached token,
and a validate that cannot reach the server fails with `AuthvonError::License` code `NO_OFFLINE_TOKEN` — which
reads like an offline problem and means this step was skipped.

### 4. `stop()` — on shutdown

Cancels the revocation poller, stops the heartbeat scheduler, and drains the
usage queue with a final flush.

**It does not release a floating seat.** `release_seat()` does that, and nothing
calls it for you: `register_exit_cleanup()` on an `Arc<AuthvonClient>` is what
attaches a flush-and-release to SIGINT/SIGTERM, and its own documentation calls
it "purely opt-in". A floating client that only calls `stop()` leaves its seat
held until the lease expires.

## Errors

Everything returns `Result<_, AuthvonError>`. The distinction that matters is
between *denied* and *unknown*:

```rust
use authvon::AuthvonError;

match client.validate().await {
    Ok(r) if r.valid => Status::Ok,
    Ok(_)            => Status::Denied,       // the server answered: no

    // FIRST. `validate()` falls back to the offline check on any failure, so
    // the error that escapes is usually the offline check's own — and
    // "offline with nothing cached" is a License error even though no licence
    // refused anything.
    Err(AuthvonError::License { ref code, .. })
        if code == "NO_OFFLINE_TOKEN" || code == "NO_PUBLIC_KEY" => Status::Unknown,

    Err(AuthvonError::Network(_)) => Status::Unknown,   // it never answered
    Err(e)                        => return Err(e.into()),
}
```

`AuthvonError` is a plain enum with no helper methods — match its variants.

A revoked licence is an answer. An unreachable server is not, and treating the
second like the first locks out paying customers whose network dropped — which
is exactly what the `NO_OFFLINE_TOKEN` arm above prevents, since without it that
error falls through to the catch-all and ends the process.

## Next

- [api.md](api.md) — every method and what it returns
- [offline.md](offline.md) — what happens without a network
- [core.md](core.md) — verifying without the SDK, including from other languages
