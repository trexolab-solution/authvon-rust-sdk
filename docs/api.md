# API reference

`AuthvonClient` mirrors the [TypeScript SDK](../../sdk-ts/docs/api.md) method for
method — same server, same core, same answers, same result fields and error codes.
Names are snake_case, everything fallible returns `Result<_, AuthvonError>`, and
everything that touches the network is `async`. Every public type is at the crate
root (`use authvon::{AuthvonClient, ClientConfig, ...}`); the modules are private.

## Construction

```rust
let config = ClientConfig::new(endpoint, license_key);
let client = AuthvonClient::new(config)?;
```

`new` does no I/O. The first call that needs the server does the work.

`ClientConfig` carries the endpoint, the licence key, and the optional settings
the TypeScript reference lists: pinned public keys, storage location, timeout,
revocation refresh interval, usage flush interval and batch size, user reference,
device probe and expected issuer.

`with_expected_issuer(origin)` takes your deployment's public origin,
the server's public URL setting (e.g. `https://licensing.example.com`). When set, every
signed token the client verifies — the response attestations on `activate`,
`validate`, `acquire_seat` and usage reports, and the cached offline token — must
carry that `iss`, or the call fails with `AuthvonError::IssuerMismatch { expected,
found }` (code `ISSUER_MISMATCH`, the same as TypeScript). The compare ignores
case (scheme and host are case-insensitive) and one trailing slash on either side;
nothing else is normalised. Unset or empty, the issuer is not checked. A mismatch on an online
exchange falls back to the cached token like any other attestation failure, and that
token is checked against the same issuer. The fix is the server's public URL setting
or this setting; retrying does not help.

`with_storage(Storage)` picks where the cache lives: `Storage::Auto` (the default:
`~/.authvon` when there is a home directory, memory otherwise), `Storage::File`,
`Storage::Memory`, or `Storage::Custom(Box<dyn StorageAdapter>)` — the TypeScript
`storage` union. The cache is encrypted at rest unless `with_encrypt_cache(false)`.

`with_device_probe(Arc<dyn HostProbe>)` replaces how the machine is read. A probe
returns `HostFacts` — `machine_id`, `host_name`, `motherboard_uuid`, `disk_serial`,
`mac_address`, `is_container`, `is_virtual_machine`, the same fields as the
TypeScript `HostFacts`. A probe that panics fails the call with
`DEVICE_PROBE_FAILED`.

## Lifecycle

| Method | Does |
|---|---|
| `start()` | Caches the revocation list, schedules its refresh. Idempotent. |
| `stop()` | Cancels the revocation poller and heartbeat scheduler, drains buffered usage. Does **not** release a held seat — `release_seat()` does. |
| `register_exit_cleanup()` | On an `Arc<AuthvonClient>`: on SIGINT/SIGTERM, flushes usage, releases the seat, exits. Opt-in — nothing calls it for you, and it is the only thing that releases a seat automatically. |

## Activation

| Method | Returns |
|---|---|
| `activate(ActivateInput)` | `Activation` — claims a seat, caches a signed token. Every field is optional and `ActivateInput` is `Default`: the SDK collects the fingerprint, hashed components and host name (see [getting-started](getting-started.md#what-the-sdk-collects)). A `device_fingerprint` you pass wins. |
| `deactivate(&str)` | `()` — frees the seat this device holds |
| `transfer_to(TransferOptions)` | `TransferResult` — moves the activation, throttled by the policy. `to_device_fingerprint` defaults to this device; `from_device_fingerprint` is the cached activation's unless you set it. The SDK never picks the device to remove: let the customer choose from the device list (the customer portal shows it). |
| `ensure_license_id()` | `String` — resolves the key to its id, then caches it |
| `ensure_product_id()` | `String` — resolves the product id from the licence, then caches it; `check_for_update` and the device identity use it, so there is no product id to configure |
| `ensure_public_keys(force)` | `Vec<JwksKey>` — the pinned keys or the fetched JWKS; `force` refetches (ignored for a pinned client, which never touches the network for it) |

## Validation

| Method | Returns |
|---|---|
| `validate()` | `ValidationResult` — server first, cached token if the network path fails |
| `validate_with(ValidateOptions)` | `ValidationResult` — as `validate()`, with per-call `user_ref`, `device_metadata` and `device_fingerprint` (each falls back to the cached activation; `user_ref` then to `ClientConfig::with_user_ref`) |
| `is_revoked(&str)` | `bool` — reads the cached list; `false` when no list was ever fetched, which is *not checked* rather than *checked and clean* |
| `get_clock_skew_ms()` | `i64` — measured difference against the server's clock |
| `activation_token()` | `Option<String>` — the signed offline activation token this device holds, exactly as cached (the one `verify_activation_token` takes), for an application that verifies it itself; read-only, no network, no new token. `None` when not activated or no token has been issued yet (it comes with a successful `validate()`, not `activate()`) |

`offline_token`, `offline_token_expires_at` and `offline_token_retry_at`. When the policy
allows offline use, a successful `validate()` carries `offline_token` (a signed token for
this activation) and `offline_token_expires_at`, and the client caches the token. The server
limits how often it signs one for an activation: the policy's **Offline passes per
device**, written `count/window` (default `1/24h`, a window of up to 30 days; renewing the
licence starts a fresh window). When that limit is already used up, the answer is still
`valid: true` but has **no** `offline_token`, and `offline_token_retry_at` (an ISO time)
says when a new one can be issued. Nothing is wrong: the client keeps the token it already
holds, and asking sooner returns the same answer. No token and no `offline_token_retry_at`
means none was due: the policy does not allow offline use, the licence ends within the
minute, or the server could not sign one (the next `validate()` tries again).

**Is this machine activated?** A device the server does not know answers `valid: false`, not
an error. The codes that mean "not activated, or not as the licence expects" are:
`NO_DEVICE` (nobody activated the licence), `FINGERPRINT_MISMATCH` (activated, but for
another machine, or this machine's fingerprint changed), `DEVICE_BINDING_MISMATCH` (the
policy's Hard binding and too few hardware parts match), `USER_REF_REQUIRED` and
`USER_MISMATCH` (a user-bound licence) and `NO_ACTIVE_LEASE` (a floating licence with no
live seat). For the first two, call `activate()` on this machine (the licence needs a free
seat, so a licence for two machines activates each of them); for the floating one, acquire a
seat. Offline there is no server to ask: with nothing cached the check fails with
`NO_OFFLINE_TOKEN`, and with a token cached for another device with `FINGERPRINT_MISMATCH`.

An offline answer has `code: ValidationCode::OfflineValid` (`"OFFLINE_VALID"`, as in
TypeScript). A successful online validate refreshes a missing or old revocation
list in the background.

`validate()` falls back to local verification when the request fails, when
`ensure_license_id()` fails, or when response attestation fails — the last one
deliberately, because an exchange that cannot be trusted is no better than one
that did not happen. [offline.md](offline.md) has the detail, including the
`FIRST_CONNECTION_REQUIRED` and `REVOCATION_LIST_STALE` outcomes of the offline
fallback. Without `start()`, a revoked licence is caught offline once any online
`validate()` has fetched the list; before that, the first-connection deadline in
the token is what stops a never-connected device.

A successful online result carries `device_changed`, `device_rebaselined` and
`device_match_score_bp` when the policy uses device binding. The client replaces its
cached fingerprint only when `device_rebaselined` is `Some(true)`. User-bound licenses need `user_ref`
(`ClientConfig::with_user_ref`, `ActivateInput.user_ref` or `ValidateOptions`);
the server's `USER_REF_REQUIRED`, `DEVICE_BOUND_TO_OTHER_USER`, `USER_LIMIT_REACHED`
and `DEVICE_LIMIT_PER_USER_REACHED` surface as `AuthvonError::License`.

## Floating seats

| Method | Returns |
|---|---|
| `acquire_seat(options)` | `LeaseResult` — online leases start a heartbeat; `offline: true` returns a token that verifies locally for its duration and needs a device fingerprint (defaults to the cached activation's when absent or empty; `DEVICE_FINGERPRINT_REQUIRED` otherwise) |
| `release_seat()` | `()` — gives the seat back, stops the heartbeat |

An offline lease is spent for its whole duration. It cannot be reclaimed early,
because the client holding it cannot be asked.

`duration_seconds` is whole seconds, clamped to the policy's maximum offline lease; for an offline lease it must be at least 60, otherwise the server answers 400 `VALIDATION_ERROR`. An online lease ignores the value, though it must still be a whole number of at least 1.

Do not rely on the error's `details` here: a value below 1 is refused by the server's request schema, with no `details`; a value from 1 to 59 on an offline request is refused by the engine, with `details: [{ field: "durationSeconds", … }]`. The code is `VALIDATION_ERROR` in both cases.

## Metered usage

| Method | Returns |
|---|---|
| `report_usage(HashMap<String, f64>)` | `()` — buffers; not a network call |
| `flush_usage()` | `Option<UsageReportResult>` — sends what is buffered; `None` if nothing was |
| `get_usage()` | `Vec<MeterState>` — live meter state from the server, no offline fallback |

`MeterState` has `meter_name`, `usage_count`, `usage_limit` and `remaining`
(`None` for an unlimited meter), `overflow_count`, `status`, and `last_reset_at` /
`next_reset_at` as `Option<String>` (ISO): the server sends both today, and a meter that
never resets has `next_reset_at` `9999-12-31T23:59:59Z`. Same shape as the TypeScript SDK.

Buffered events carry idempotency keys, so a retried flush does not double-count.
`report_usage` is not async: it only touches the buffer.

## Updates and downloads

| Method | Returns |
|---|---|
| `check_for_update(CheckUpdateOptions)` | `Option<LatestArtifactResult>` — `None` when nothing matches the platform/arch/channel |
| `download_artifact(id, DownloadOptions)` | `DownloadResult` — streams to disk, verifies SHA-256 before returning |

`DownloadOptions::new(dest_path)` downloads afresh; set `resume = true` to continue a
partial file with a `Range` request (a server that answers `200` instead of `206`
restarts it), and `on_progress = Some(Arc::new(|downloaded, total| ...))` to follow
it, per received chunk: `downloaded` is the size of the file on disk so far, a resumed
prefix included, and the last call reports `(total, total)`. The destination folder
is created. There is no total deadline: the configured timeout bounds connecting and
each read, so a slow but live download completes, and a stall fails with
`AuthvonError::Network`. A failure mid-stream keeps the partial file for a later
`resume = true` call.

`DownloadResult` has `dest_path`, `bytes_written` (bytes written by this call — after
a resume, the prefix already on disk is not counted), `sha256`, `resumed` (whether
the server honoured the range) and `artifact` (the download-url record:
`download_url`, `expires_at`, `size_bytes`, `sha256`, `filename`, `content_type`,
`yanked`). Failures are `AuthvonError::Download` with `INVALID_DOWNLOAD_URL`,
`HTTP_ERROR`, `IO_ERROR`, `RESUME_READ_FAILED` or `SHA256_MISMATCH`, or
`AuthvonError::Network`.

The URL check is the `http(s)` scheme only: the artifact is verified by its signed
SHA-256, so a signed URL may legitimately be plain `http` inside a private network.

`platform` and `arch` are required. The SDK does not guess the current target,
because the caller knows and a wrong guess downloads the wrong binary.

A SHA-256 mismatch is an error, not a warning: the bytes that arrived are not the
bytes the server said it was sending. The file is deleted, so a retry cannot resume
from it.

## Domain tokens, without a client

For verifying a domain token where there is no licence key and no network:

```rust
use authvon::{verify_domain_token, DomainVerifyOptions};

let r = verify_domain_token(&token, &DomainVerifyOptions {
    public_key: jwks_or_key.to_string(), // raw base64url key, PEM SPKI, or a JWKS document
    host: "app.customer.com".to_string(),
    enforcement: None,                   // the token's mode; "hard_block" turns a failure into an error
    now_unix: None,                      // the local clock
    expected_issuer: None,               // or Some("https://licenses.acme.com".into()): another iss -> ISSUER_MISMATCH
})?;
if !r.licensed {
    eprintln!("unlicensed: {:?}", r.reason);
}
```

The result is `DomainVerifyResult { licensed, reason, host, hosts, enforcement,
features, expires_at, status }`, the same fields as in TypeScript. When `licensed`
is false, `features` is empty and `status` and `expires_at` are `None`, whatever the
reason; only `reason`, `host`, `hosts` and `enforcement` describe the
outcome. Test `licensed` first. With `expected_issuer` set, a token whose `iss`
differs (case and one trailing slash ignored) is `licensed: false` with reason
`ISSUER_MISMATCH`, or `AuthvonError::DomainBlocked("ISSUER_MISMATCH")` under
`hard_block`, whether `hard_block` comes from your `enforcement` or from the token's
own policy (the signature has verified by then, as for a host mismatch); a bad
signature or expiry is still reported first. A JWKS document
with several keys is tried key by key, so a token signed before a key rotation
still verifies.

`report_domain_usage(endpoint, token, host)` is the opt-in usage report: it posts `{ token, host }` to `{endpoint}/v1/domains/report` in the
background and never fails or blocks. `verify_domain_token` does not call it for
you.

See [core.md](core.md) — for verification alone, `authvon-core` is usually the
better dependency, since it pulls in no HTTP stack.

## Errors

`AuthvonError` is one enum. Its `License`, `Api` and `Download` variants carry a
`code`, and the codes are the TypeScript SDK's: besides the licence and server codes
in [the TypeScript error reference](../../sdk-ts/docs/errors.md), the SDK's own are
`DEVICE_FINGERPRINT_REQUIRED`, `DEVICE_PROBE_FAILED`, `NO_ACTIVATION`,
`NO_OFFLINE_TOKEN`, `NO_PUBLIC_KEY`, `FINGERPRINT_MISMATCH`, `UNEXPECTED_RESPONSE`
(a `/v1/licenses/me` body of the wrong shape) and the download codes above. Where
TypeScript has a code and Rust a variant, the variant stands for it: `Network`
(`NETWORK_ERROR`), `Storage` (`STORAGE_ERROR`), `NonceMissing` (`NONCE_MISSING`),
`RevocationSignature` (`REVOCATION_LIST_INVALID`), `Jwks` / `KeyLength`
(`INVALID_KEY_MATERIAL`).

### Configuration

`ClientConfig` with a base URL that is not `https://` is refused when the client is
constructed, with `AuthvonError::License { code: "INSECURE_ENDPOINT", .. }`. The only
exception is a local development host, which may use plain `http://`.
