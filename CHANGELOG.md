# Changelog

This crate follows [semantic versioning](https://semver.org). From 1.0.0 a breaking change to the
public API comes only with a new major version. Versions before 1.0.0 could break an API in any release.

## 1.0.0 — 2026-12-01

The first stable release, for `authvon` and `authvon-core`. It is 0.7.2 with the public API frozen:
nothing in the API changed, and from here a breaking change needs a new major version. Requires Authvon
server 0.5.0 or later.

- The API this release freezes: in `authvon`, `AuthvonClient` (`activate`, `validate`, `validate_with`,
  `activation_token`, `transfer_to`, `deactivate`, seats, usage, updates and downloads), `ClientConfig` and its
  builders (including `with_max_retries`), the storage and device-probe traits, `AuthvonError` and its codes;
  in `authvon-core`, the verification functions and wire types listed in its documentation.
- Comments and docs carry no internal project references; the code is unchanged.

## 0.7.2 — 2026-11-30

`authvon-core` moves to 0.7.2 with the workspace, with no code change.

### authvon

- **Fixed: `activate()` on a known device no longer discards the cached offline token.** The server never
  sends a token with `activate`; the offline activation token arrives with a successful `validate()`, and the
  server limits how often it signs one per activation (default 1 per 24 h). `activate()` rewrote the cached
  entry without a token, so activating again on the same device lost it, and the next `validate()` could not
  bring it back until the limit allowed a new one. The token cached for the same activation is now kept;
  a token the server sends with `activate` still replaces it; the token of a different activation (a new
  device) is dropped.
- **New: `ClientConfig::with_max_retries(u32)`** (field `max_retries`, default 3, at most 10). How many
  times a request is retried after a network error or a 5xx answer, with a 1 s, 2 s, 4 s ... pause.
  `0` is one attempt and no retry. With the default, a device with no network waited about 14 s before
  `validate()` fell back to its cached token (two requests, each retried three times); `0` makes the
  fallback immediate. It applies to every request the client makes.
- Docs: the offline token limit and `offline_token_retry_at`, the codes that mean "this machine is not
  activated", and starting offline without the wait (including that the public key must be pinned, or an
  offline check fails with `NO_PUBLIC_KEY`).

## 0.7.1 — 2026-11-30

Additive; no change to `activate()`, `validate()` or any existing behaviour. `authvon-core` moves to 0.7.1 with
the workspace, with no code change.

### authvon

- **New: `AuthvonClient::activation_token()`**, `async fn(&self) -> Option<String>`. Returns the signed offline
  activation token this device holds, exactly as the server issued it and the client cached it, for an
  application that verifies it with its own verifier (the token `authvon_core::verify_activation_token`
  takes). Read-only and local: no network request, no new token asked for (the server limits how often
  one is issued), nothing written to the cache. `None` when the device is not activated, when no offline
  token has been issued yet (the server issues it on a successful `validate()` when the policy allows
  offline use, not on `activate()`), or when the cache entry is unreadable. An expired token is returned
  as stored.
- Docs: the cache description now says the token arrives with the first successful `validate()`, not with
  `activate()`.

## 0.7.0 — 2026-10-22

Requires Authvon server 0.5.0 or later for the issuer value (the server public URL setting). This release also carries the 0.5.0 and
0.6.0 workspace changes listed below, which were never released on their own. `authvon-core` moves to 0.7.0 with the
workspace, and the TypeScript SDK's `MIN_CORE_VERSION` with it.

### authvon-core

- **Breaking: the 2-part signed license file is removed.** `verify_license_file`,
  `LicenseFilePayload` and `AuthvonError::LicenseFile` are gone from the crate root and `prelude`,
  and so is the wasm export `verify_license_file`. The server stopped issuing the file (the
  customer-portal download and the engine route were removed on 2026-10-22), and no SDK path used
  it. An exhaustive `match` on `AuthvonError` that had a `LicenseFile` arm must drop it. The offline
  credential is the cached activation token (`verify_offline_activation`).
- **Breaking: optional expected-issuer check on every signed token.** New
  `check_issuer(found, expected)` (crate root and `prelude`) and `AuthvonError::IssuerMismatch
  { expected, found }` (wasm code `ISSUER_MISMATCH`). `verify_activation_token`,
  `verify_floating_lease_token`, `verify_domain_token_raw`, `verify_attestation` and
  `verify_offline_activation` take a trailing `expected_issuer: Option<&str>`, and
  `DomainVerifyOptions` has a new `expected_issuer: Option<String>` field; pass `None` to keep the
  old behaviour. A new public field and a new error variant are breaking on their own: a
  `DomainVerifyOptions { .. }` struct literal without `expected_issuer` no longer compiles, and an
  exhaustive `match` on `AuthvonError` needs an `IssuerMismatch` arm. The issuer is checked after
  the signature, time claims and scope; the compare ignores ASCII case and one trailing slash on
  either side, and an empty or whitespace-only expected issuer means "not given". A domain token
  with another issuer is `licensed: false` with reason `ISSUER_MISMATCH`, and honours the token's
  own `bind.enforcement` like a host mismatch (`DomainBlocked("ISSUER_MISMATCH")` under
  `hard_block`), because the signature has verified by then. The wasm exports take the same value
  as a trailing optional argument.
- **Breaking: a `licensed: false` domain result carries no features.**
  `verify_domain_token` returns `features: vec![]`, `status: None` and `expires_at: None` whenever
  `licensed` is false (a host outside the allow-list, a failed token, a non-active licence). It used to
  return the token's features, status and expiry for a host mismatch. `reason`, `host`, `hosts` and
  `enforcement` are unchanged; `hard_block` still returns `DomainBlocked`. The TypeScript SDK behaves the same.
- **`verify_attestation` returns the verified `iat`**. The return type is now
  `Result<i64, AuthvonError>` (the signed `iat`, returned only after every check passes); the wasm
  export returns it as a number. Breaking for callers that matched on `()`. Workspace version
  moves to 0.6.0.
- **`check_clock_rollback` and `CLOCK_ROLLED_BACK`**. A pure rule: a clock more
  than `CLOCK_ROLLBACK_TOLERANCE_SECS` (300) behind a stored high-water mark fails with
  `AuthvonError::License` code `CLOCK_ROLLED_BACK`. Exported from the crate root, `prelude` and
  wasm. Workspace version moves to 0.5.0.
- **`ValidationCode::NoActiveLease`.** A floating license with no live seat lease answers
  `NO_ACTIVE_LEASE`; it used to parse as `Unknown("NO_ACTIVE_LEASE")`. The wire string is
  unchanged, so a caller that matched `Unknown` for it must match the new variant.

### authvon

- **Breaking: `ClientConfig::expected_issuer` / `with_expected_issuer` and
  `DomainVerifyOptions.expected_issuer`.** When set, the response attestations, the
  cached offline activation token and domain tokens must carry that `iss` (case and one trailing
  slash ignored), or fail with `AuthvonError::IssuerMismatch` (domain: reason `ISSUER_MISMATCH`).
  Unset, nothing changes at run time, but both are new public fields: a `ClientConfig { .. }` or
  `DomainVerifyOptions { .. }` struct literal must name them (or build with `ClientConfig::new` /
  `DomainVerifyOptions { .., ..Default::default() }`), and an exhaustive `match` on `AuthvonError` needs an `IssuerMismatch` arm.
- **Clock high-water mark**. The client keeps `clock-high-water` in its cache and
  offline validate fails with `CLOCK_ROLLED_BACK` when the clock is more than 300 seconds behind
  it. A verified online exchange replaces the mark; offline passes only move it forward.
- **The clock mark is the verified attestation `iat`**. After a verified online
  exchange the client stores the response attestation's signed `iat` as `clock-high-water`, not
  the skew-corrected local time, so a man in the middle can no longer lower it with a `Date` header (with a pinned `publicKey`; an unpinned client trusts the JWKS it fetched over TLS).
- **Security: a success response whose `attestation` field was malformed (not a string) or
  duplicated was returned without verification; it now fails with `NonceMissing`.**

## 0.4.0 — 2026-10-12

Requires Authvon server 0.4.0 or later. `authvon-core` moves to 0.4.0 with the workspace (breaking, see
below), and the TypeScript SDK's `MIN_CORE_VERSION` with it.
`MeterState.last_reset_at` / `next_reset_at` stay `Option<String>`; the TypeScript SDK now
matches it.

### authvon

- **No CPU component.** The device resolver no longer sets a `cpu_id`
  on the probe result, because the field is gone from `authvon-core`. What the SDK sends is
  unchanged: it never sent a `cpuId`.

### authvon-core

- **Breaking: `cpuId` is removed.** `DeviceProbeResult::cpu_id` is gone and `COMPONENT_KEYS`
  is `["motherboardUuid", "diskSerial", "macAddress"]` (`[&str; 3]`). `normalize_component` /
  `hash_component` return `None` for `"cpuId"`, as for any unknown key, and
  `DeviceProbeResult::from_json` (the wasm export `build_device_metadata`) ignores a `cpuId`
  key of any type instead of hashing it or rejecting a wrong type. The engine no longer scores
  it either (weights motherboard 3, disk 2, MAC 1).
- **`DeviceProbeResult::from_json`** parses the probe's camelCase JSON (the wasm export's input):
  the top level must be an object, every field is optional, and `null` now means "not known" for
  the `isContainer` / `isVirtualMachine` flags too (read as `false`; a `null` flag used to be
  rejected while a `null` component was accepted). A value of the wrong type is still rejected.
  The wasm export `build_device_metadata` uses it, so a non-object (`[]`, `null`) is now
  `INVALID_INPUT` instead of an all-default probe.
- **Component normalisation trims exactly what the engine trims.** `normalize_component` used
  Rust's `str::trim`, which strips U+0085 (NEL) and keeps U+FEFF (BOM); the engine's
  `normalizeComponents` uses JavaScript's `trim`, which does the opposite. A component wrapped in
  a BOM or NEL therefore hashed to a value the engine would never produce for it. It now trims
  JavaScript's set. Every other value hashes as before.

## 0.3.0 — 2026-10-12

Requires Authvon server 0.3.0 or later. Closes every remaining difference from the TypeScript SDK's public surface: `fixtures/sdk_surface.json` now lists only language-idiom differences. The tagged
0.2.0 still carries the gaps listed under its "Known parity gaps" heading below. `authvon-core`
moves to 0.3.0 with the workspace, and the TypeScript SDK's `MIN_CORE_VERSION` with it.

### Breaking

- **The crate root is the public API; the modules are private.** Import from `authvon::`
  (`AuthvonClient`, `ClientConfig`, the option and result types, `AuthvonError`, `JwksKey`, ...).
  `authvon::client::*`, `authvon::config::*` and the other module paths are gone, and so is the
  `authvon_core` re-export (depend on `authvon-core` directly for the core). Plumbing left the
  public API: `HttpTransport`, `HttpResponse`, `TransportOutcome`, `HeartbeatScheduler`,
  `HeartbeatSender`, `UsageQueue`, `UsageSender`, `EncryptedAdapter`, `resolve_storage`,
  `merge_offline_token`, `revocation_refresh_due`, `REVOCATION_FETCHED_AT_KEY`,
  `resolve_acquire_fingerprint`, `now_unix`, `parse_attested` and `SystemProbe` (still the default
  probe).
- **`ClientConfig.storage` is a `Storage` enum** — `Auto` (default), `File`, `Memory` or
  `Custom(Box<dyn StorageAdapter>)`, the TypeScript `storage` union; `with_storage` takes it.
  `MemoryAdapter`, `FileAdapter` and `create_auto_storage` are `#[doc(hidden)]` (tests only).
- **`HostFacts` has the TypeScript fields:** `machine_id`, `host_name`, `motherboard_uuid`,
  `disk_serial`, `mac_address`, `is_container`, `is_virtual_machine` — no nested
  `components: DeviceProbeResult`, so a custom `HostProbe` needs nothing from `authvon-core`.
- **`verify_domain_token(token, &DomainVerifyOptions)` takes key material as a string** (raw
  base64url key, PEM SPKI, or a JWKS document with every key tried) and `now_unix: Option<i64>`
  (`None` = the local clock), as in TypeScript. `verify_domain_token_with_key_material` is gone.
- **`DownloadResult` is `{ dest_path, bytes_written, sha256, resumed, artifact }`.** `path` became
  `dest_path`; `size_bytes` (the whole file) became `bytes_written` (bytes written by this call);
  `artifact` is the download-url record. `DownloadOptions` gained `on_progress` (so it is no
  longer `Debug`-derived; `Debug` is implemented by hand).
- **Offline validation answers `code: ValidationCode::OfflineValid`** (`"OFFLINE_VALID"`) with no
  `meta`; it used to answer `Valid` with `meta: {"offline": true, "source": "OFFLINE_VALID"}`.
- **`Activation`, `ValidationResult` and `LeaseResult` have no `nonce` field** (`authvon-core`).
  It was never read: the echoed nonce is verified inside the signed attestation.
- **A `/v1/licenses/me` body of the wrong shape is `AuthvonError::License { code:
  "UNEXPECTED_RESPONSE" }`**, as in TypeScript, instead of `Api { code: "UNKNOWN_ERROR" }`.
- `SDK_NONCE_INJECTION_FAILED` is gone: the usage report is serialised with its nonce, so the
  branch that could fail no longer exists.
- **Downloads have no total deadline.** The signed-URL GET used the API client's 10 s (or
  `timeout`) limit for the whole transfer; it now uses a client with a connect timeout and an idle
  (per-read) timeout of `timeout` and no total limit, so a large artifact on a slow link
  completes while bytes keep arriving. A failure mid-stream keeps the partial file for a later
  `resume`; only a SHA-256 mismatch deletes it. Same as TypeScript.
  A body that ends cleanly but short of the artifact's `size_bytes` (no `Content-Length` declared)
  is also `AuthvonError::Network` with the file kept, not a hash mismatch.
- **`/v1/licenses/me` answers:** a 2xx `success: false` or an empty licence or product id is now
  `UNEXPECTED_RESPONSE` too (it was the server's error code, or accepted), as in TypeScript.
- `DEVICE_PROBE_FAILED` carries `details: { "cause": ... }`, as in TypeScript.

### Added

- `report_domain_usage(endpoint, token, host)` — the opt-in, fire-and-forget domain usage report,
  same endpoint and body as TypeScript's `reportDomainUsage`; works inside or
  outside a Tokio runtime and never fails.
- `DownloadOptions.on_progress: Option<DownloadProgress>` (`DownloadProgress` =
  `Arc<dyn Fn(u64, u64) + Send + Sync>`, exported) — called per received chunk with (bytes of the
  file so far, total), as TypeScript's `onProgress`.
- `DownloadResult.artifact` and `bytes_written`; `Storage`; root exports of the result types
  under their TypeScript names (`DownloadUrlResult` for the download-url record), plus
  `ValidationCode` and `Product`.
- `authvon-core`: `ValidationCode::OfflineValid`.

### Language-idiom differences that remain

Listed with their reasons in `fixtures/sdk_surface.json`: Rust names (`base_url`,
`timeout: Duration`, `validate_with`), `Result` and one `AuthvonError` enum (`Network`,
`Storage`, `NonceMissing`, `RevocationSignature`, `Jwks`/`KeyLength` stand for TypeScript's
`NETWORK_ERROR`, `STORAGE_ERROR`, `NONCE_MISSING`, `REVOCATION_LIST_INVALID`,
`INVALID_KEY_MATERIAL`), `Option<T>`, typed `ValidationCode` and named `Product`, the `Storage`
enum (no `"localstorage"` outside a browser), one key string instead of `string[]`, a synchronous
`HostProbe`, synchronous `verify_domain_token` and `report_usage`, and `register_exit_cleanup`
on an `Arc` of the client.

## 0.2.0 — 2026-10-12 (tagged `sdk-rust-v0.2.0`; not published to crates.io)

Requires `authvon-core` 0.2.0 and an app that sends the `hard` device-binding default (Authvon server 0.3.0). The SDKs have no consumers yet, which is why this release breaks the API. The
entries under "Unreleased" below, which were never released, ship in this version too.

### Breaking

- **`ActivateInput` fields are optional and it derives `Default`.** `device_fingerprint` is now
  `Option<String>` (it was `String`); `activate(ActivateInput::default())` is the whole call. The SDK
  collects the fingerprint, hashed components and host name; a value you set wins.
- **`transfer_to(TransferOptions)` replaces `transfer_to(to_fingerprint, options)`.**
  `to_device_fingerprint` is an option and defaults to this device; `from_device_fingerprint` is the
  cached activation's unless set. The SDK never picks the device to remove.
- **`check_for_update(CheckUpdateOptions)`** replaces the positional `(product_id, ...)` form; the
  product id is resolved from the licence.
- **`ensure_public_keys(force)`** takes a `force` flag (a pinned client ignores it).
- **`UsageReportResult` shape fix.** It now deserialises the real response, `{ accepted, duplicates,
  blocked, meters }`, as in the TypeScript SDK. The old `{ license_id, processed, skipped }` never
  matched the wire.
- **Exit cleanup stays opt-in** (`register_exit_cleanup()`), now documented as the only automatic seat
  release, as in TypeScript.
- **`INSECURE_ENDPOINT`:** a non-`https://` base URL is refused at construction
  (`AuthvonError::License { code: "INSECURE_ENDPOINT", .. }`), except loopback.
- **New policies default to `device_binding: hard`** (server side, Authvon server 0.3.0).
- **`refresh_revocation_*` helpers are hidden** from the public API.

### Added

- **Containers send no hardware components.** In a container `deviceMetadata` carries only `isContainer` / `isVirtualMachine`; `cpuId`, `motherboardUuid`, `diskSerial` and `macAddress` belong to the host and would let sibling containers on one host score 100 %. The container is identified by its random id alone.

- **Offline validation checks the device.** A cached activation token is bound to the device fingerprint the activation was made with (`aud`). When the SDK derived that fingerprint and this device's identity differs, offline validation fails with `FINGERPRINT_MISMATCH`; an explicit `deviceFingerprint` passed to `validate()` is compared with `aud` instead. With an override activation, an older cache entry (the cache now records `fingerprintSource`), or no derivable identity (no machine id, browser, probe failure) the check is skipped. A soft-binding accept of a changed device (`deviceChanged: true`, not re-baselined) is remembered in the cache (`deviceChangeAccepted`) and lifts the check for it, because soft binding tolerates the change; a later unchanged or re-baselined VALID result, or re-activation, clears it.

- **macOS and Windows readers, checked against documented output.** Both SDKs run the same command lines (checked against `probeCommands` in `fixtures/host_samples.json`) and parse them with the same rules. macOS: the MAC address is the burned-in one from `networksetup -listallhardwareports` (lowest `enN`), because `ifconfig en0` shows the private Wi-Fi address macOS 15 may use; `ifconfig en0` is a fallback. Windows: no `wmic`; the disk is the one holding the system drive (else the lowest `Index` with a usable serial), the MAC address comes from `Get-NetAdapter -Physical` (Bluetooth and WAN adapters skipped, burned-in address preferred, built-in PCI adapters first, then the lowest address), and `isVirtualMachine` comes from the computer's manufacturer and model, not `HypervisorPresent`, which is also true on a physical machine running Hyper-V, WSL 2 or virtualization-based security. A locally administered (randomised) MAC address is never sent; a byte-order mark before PowerShell output and serials such as `0000_0000_0000_0000.` are handled the same way in both SDKs.

- Device identity collection: `HostProbe`, `HostFacts` and `SystemProbe` (the default probe),
  `ClientConfig::with_device_probe`. The hashed components are
  `motherboardUuid`, `diskSerial` and `macAddress` (no `cpuId` on any platform: a CPU model or Windows `ProcessorId` is shared by every machine of that model; firmware placeholders such as all-zero UUIDs or "To Be Filled By O.E.M." are skipped), plus `isContainer` / `isVirtualMachine`. In a
  container the SDK keeps a random id under `device-id` in its storage folder (mount it as a volume;
  no environment variable). A failing probe surfaces as `DEVICE_PROBE_FAILED`.
- `authvon-core` 0.2.0: the device-identity functions and golden vectors; `MIN_CORE_VERSION` in the
  TypeScript SDK moves with it.

### Known parity gaps with the TypeScript SDK

Still waiting for an owner ruling (`pending-ruling` in `fixtures/sdk_surface.json`):

- Rust exposes the attestation `nonce` on `Activation`, `ValidationResult` and `LeaseResult`; TS
  strips it.
- `DownloadResult`: Rust `path`, `size_bytes`, `resumed`; TS `destPath`, `bytesWritten`, `artifact`.
  Rust has no download progress callback.
- `DomainVerifyResult` carries `host`, `hosts` and `enforcement` in Rust only; TS-only exports are
  `reportDomainUsage` and the `License` type.
- Error codes: `DEVICE_PROBE_FAILED`, `INVALID_DOWNLOAD_URL`, `IO_ERROR`, `RESUME_READ_FAILED` and
  `SDK_NONCE_INJECTION_FAILED` are Rust only; `INVALID_KEY_MATERIAL`, `EMPTY_BODY` and
  `UNEXPECTED_RESPONSE` are TS only.
- Rust-only exports (`authvon_core`, `merge_offline_token`, `HeartbeatScheduler`, the storage
  adapters, `HttpTransport` and similar) are implementation helpers, recorded as `pending-ruling`
  in `fixtures/sdk_surface.json`.

All of these are closed in 0.3.0.

### Earlier changes now shipping in 0.2.0

#### Breaking

- **Offline floating seats need a device fingerprint.** `acquire_seat` with `offline: Some(true)`
  now sends the cached activation's fingerprint when `device_fingerprint` is `None`, and returns
  `AuthvonError::License { code: "DEVICE_FINGERPRINT_REQUIRED", .. }` before sending when there is
  none. The server refuses an offline seat without one (HTTP 400) and limits offline passes per
  device (HTTP 429 `OFFLINE_TOKEN_RATE_LIMITED`).
  An empty `device_fingerprint` (`Some("")`) counts as `None`, as in the TypeScript SDK; it used
  to be sent as is and refused by the server with HTTP 400.
- **The transfer throttle error changed status and code.** The server now answers HTTP **403**
  `TRANSFER_LIMIT_EXCEEDED`; it used to answer HTTP **400** `TRANSFER_LIMIT_REACHED`. Code that
  matches on status 400 or on `TRANSFER_LIMIT_REACHED` for "transfer limit reached" must be
  updated. A transfer can also be refused with 403 `TRANSFER_DISABLED` or 403
  `LICENSE_IN_GRACE_PERIOD`.
- `TransferResult.transfers_remaining` is `Option<i64>`: `None` means the license's transfer
  period is `unlimited`.
- **The offline fallback enforces freshness.** A cached activation token carries the license's
  freshness terms; offline validation returns `AuthvonError::License` with
  `FIRST_CONNECTION_REQUIRED` (no verified revocation fetch yet and the first-connection
  deadline has passed) or `REVOCATION_LIST_STALE` (the last verified fetch is older than the
  allowed age; not the same as `STALE_REVOCATION_LIST`). Tokens without these claims behave as
  before. A client that used to validate offline without ever fetching a list can now fail with `FIRST_CONNECTION_REQUIRED` once the first-connection deadline passes.

#### Changed

- **`validate()` records a revocation fetch.** After a successful online validate the client
  refreshes a missing or old revocation list in the background (never delaying or failing the
  validate), and records `revocation-fetched-at` only after a fetch whose signature verified and
  whose list was stored. `start()` is no longer required for the stamp.
- **`authvon-core` 0.1.2** adds the public `check_offline_freshness` and the wire fields
  `deviceMetadata`, `userRef`, `deviceChanged`, `deviceRebaselined` and `deviceMatchScoreBp`.
  The client replaces its cached fingerprint only when `deviceRebaselined` is true.

#### Added

- `ClientConfig::with_user_ref`, `ActivateInput.user_ref` and `ActivateInput.device_metadata`:
  the end-user reference and device components for user-bound licenses and fuzzy device
  binding. The server may answer `USER_REF_REQUIRED`, `DEVICE_BOUND_TO_OTHER_USER`,
  `USER_LIMIT_REACHED` or `DEVICE_LIMIT_PER_USER_REACHED`.
- `validate_with(ValidateOptions { user_ref, device_metadata, device_fingerprint })` for per-call
  overrides, and `ValidationResult.device_changed` / `device_match_score_bp`.
- `refresh_revocation_if_stale()` to run the background refresh on demand.
- `USER_REF_REQUIRED`, `DEVICE_BOUND_TO_OTHER_USER`, `USER_LIMIT_REACHED` and `DEVICE_LIMIT_PER_USER_REACHED` now classify as `AuthvonError::License` (as in the TypeScript SDK) instead of `AuthvonError::Api`.
