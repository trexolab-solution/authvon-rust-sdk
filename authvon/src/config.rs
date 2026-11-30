//! `authvon` SDK client configuration.
//!
//! Mirrors the essentials of `ClientConfig` in the TypeScript SDK's types module
//! (`endpoint`/`licenseKey`/`publicKey`/`storage`/`timeoutMs`/`encryptCache`),
//! renamed to idiomatic Rust field names (`base_url`, `timeout: Duration`,
//! `encrypt_cache`), plus (added alongside the background
//! machinery that consumes them) `revocation_check_interval_seconds` /
//! `usage_flush_interval_ms` / `usage_flush_batch_size` — mirroring
//! the TypeScript SDK's `revocationCheckIntervalSeconds` / `usageFlushIntervalMs` /
//! `usageFlushBatchSize`, defaults included.
//!
//! This struct only *holds* configuration — it performs no I/O and does not
//! decide how `storage` gets wrapped for at-rest encryption. That wiring
//! (`encrypt_cache` ⇒ wrap `storage` in [`crate::storage::EncryptedAdapter`])
//! mirrors `AuthvonClient`'s constructor in the TypeScript SDK's client module (its
//! `makeInnerStorage` helper and `encryptCache === false` ternary) and is
//! exposed here as the standalone [`crate::storage::resolve_storage`]
//! helper — the client constructor calls it once during construction,
//! the same way the TypeScript SDK's client module does.

use std::sync::Arc;
use std::time::Duration;

use crate::device::HostProbe;
use crate::storage::Storage;

/// Default request timeout — mirrors the TypeScript SDK's
/// `defaultTimeoutMs = 10_000`.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// The most retries `max_retries` allows: the pause doubles each time (1 s, 2 s, 4 s, ...).
pub const MAX_RETRIES_LIMIT: u32 = 10;

/// Configuration for the `authvon` Rust SDK's transport + storage layer.
///
/// Construct via [`ClientConfig::new`] (sane defaults: `10s` timeout,
/// at-rest cache encryption on, auto-selected storage) and override fields
/// with the `with_*` builder methods.
pub struct ClientConfig {
    /// Base URL of the Authvon server `/v1` API, e.g.
    /// `https://licenses.example.com` or (loopback dev/test only)
    /// `http://127.0.0.1:9599`. Validated by `crate::transport::HttpTransport::new`,
    /// not here — this struct performs no I/O and does no validation of its
    /// own.
    pub base_url: String,
    /// The license key sent as `Authorization: License <license_key>` on
    /// every request, and used to derive the `crate::storage::EncryptedAdapter`
    /// key when `encrypt_cache` is true.
    pub license_key: String,
    /// Optional pinned Ed25519 public key (base64, SPKI PEM, or JWKS JSON —
    /// see `authvon_core::jwks`). When `None`, a host application is
    /// expected to fetch `/v1/.well-known/jwks.json` itself (mirrors
    /// the TypeScript SDK's doc comment: "auto-fetched ... if omitted").
    pub public_key: Option<String>,
    /// Per-request timeout, mirrors `sdk-ts`'s `timeoutMs` (default 10s).
    pub timeout: Duration,
    /// How many times a request is retried after a network error or a 5xx answer, with a pause that
    /// doubles each time (1 s, 2 s, 4 s, ...). Mirrors `sdk-ts`'s `maxRetries` (default 3). With the
    /// default a request that never gets through takes about 7 s of pauses before it fails, and
    /// `validate()` makes two requests before it falls back to the cached token; `0` is one attempt and
    /// no retry, which makes that fallback immediate on a device that is offline. At most
    /// [`MAX_RETRIES_LIMIT`]; set it with [`ClientConfig::with_max_retries`].
    pub max_retries: u32,
    /// Whether the local cache is encrypted at rest (AES-256-GCM, key
    /// derived from `license_key`). Default `true`, matching `sdk-ts`'s
    /// `encryptCache` default (`config.encryptCache === false` is the only
    /// opt-out branch in the TypeScript SDK's client module).
    pub encrypt_cache: bool,
    /// Where the cache lives — [`Storage::Auto`] by default (file-backed when a home
    /// directory is resolvable, in memory otherwise). Wrapped in AES-256-GCM at-rest
    /// encryption when `encrypt_cache` is true, whatever the choice.
    pub storage: Storage,
    /// How often [`crate::client::AuthvonClient::start`]'s background
    /// revocation poller re-fetches `/v1/.well-known/revocation-list.json`.
    /// Mirrors `sdk-ts`'s `revocationCheckIntervalSeconds` (default `3600`,
    /// i.e. hourly).
    pub revocation_check_interval_seconds: u64,
    /// How often the batched usage queue auto-flushes on a timer (in
    /// addition to flushing whenever the buffer reaches
    /// `usage_flush_batch_size`). Mirrors `sdk-ts`'s `usageFlushIntervalMs`
    /// (default `10_000`, i.e. 10s).
    pub usage_flush_interval_ms: u64,
    /// Buffer size that triggers an immediate usage-event flush. Mirrors
    /// `sdk-ts`'s `usageFlushBatchSize` (default `100`).
    pub usage_flush_batch_size: usize,
    /// End-user reference sent as `userRef` on `activate` and
    /// `validate` when neither the call nor the cached activation supplies
    /// one. Opaque to the SDK — use a stable id or hash, never a clear email.
    pub user_ref: Option<String>,
    /// Reads the host's machine id and hardware parts. `None` uses
    /// `crate::device::SystemProbe`; supply your own on a platform it cannot read,
    /// or to make tests deterministic.
    pub device_probe: Option<Arc<dyn HostProbe>>,
    /// The issuer this deployment signs with: its
    /// public origin, the server's `WRAPPER_URL`, e.g.
    /// `https://licenses.example.com`. When set, every signed token the client
    /// verifies (the response attestations on `activate`/`validate`/
    /// `acquire_seat`/usage, and the cached offline activation token) must carry
    /// this `iss` (ASCII case and one trailing slash ignored) or is
    /// refused with [`authvon_core::AuthvonError::IssuerMismatch`] (code
    /// `ISSUER_MISMATCH`). `None`, or an empty string, skips the check.
    pub expected_issuer: Option<String>,
}

impl ClientConfig {
    /// Builds a config with the same defaults `sdk-ts`'s `AuthvonClient`
    /// constructor applies when the corresponding `ClientConfig` fields are
    /// omitted: `timeout = 10s`, `encrypt_cache = true`, `storage = "auto"`.
    pub fn new(base_url: impl Into<String>, license_key: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            license_key: license_key.into(),
            public_key: None,
            timeout: DEFAULT_TIMEOUT,
            // The transport's own default; a test pins that the two agree.
            max_retries: 3,
            encrypt_cache: true,
            storage: Storage::Auto,
            revocation_check_interval_seconds: 3600,
            usage_flush_interval_ms: 10_000,
            usage_flush_batch_size: 100,
            user_ref: None,
            device_probe: None,
            expected_issuer: None,
        }
    }

    /// Replaces the default `crate::device::SystemProbe`.
    pub fn with_device_probe(mut self, probe: Arc<dyn HostProbe>) -> Self {
        self.device_probe = Some(probe);
        self
    }

    /// Pins a known Ed25519 public key instead of relying on the caller to
    /// fetch `/v1/.well-known/jwks.json`.
    pub fn with_public_key(mut self, public_key: impl Into<String>) -> Self {
        self.public_key = Some(public_key.into());
        self
    }

    /// Overrides the default 10s per-request timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Overrides the default of 3 retries after a network error or a 5xx answer. `0` is one
    /// attempt and no retry; values above [`MAX_RETRIES_LIMIT`] (10) are limited to it.
    pub fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries.min(MAX_RETRIES_LIMIT);
        self
    }

    /// Overrides the default `true` at-rest cache encryption.
    pub fn with_encrypt_cache(mut self, encrypt_cache: bool) -> Self {
        self.encrypt_cache = encrypt_cache;
        self
    }

    /// Overrides the default [`Storage::Auto`] (e.g. [`Storage::Memory`] in tests, or
    /// [`Storage::Custom`] with your own adapter).
    pub fn with_storage(mut self, storage: Storage) -> Self {
        self.storage = storage;
        self
    }

    /// Overrides the default 3600s (hourly) revocation-poll interval.
    pub fn with_revocation_check_interval_seconds(mut self, seconds: u64) -> Self {
        self.revocation_check_interval_seconds = seconds;
        self
    }

    /// Overrides the default 10s usage-queue auto-flush timer.
    pub fn with_usage_flush_interval_ms(mut self, ms: u64) -> Self {
        self.usage_flush_interval_ms = ms;
        self
    }

    /// Overrides the default usage-queue auto-flush batch-size threshold
    /// (100).
    pub fn with_usage_flush_batch_size(mut self, batch_size: usize) -> Self {
        self.usage_flush_batch_size = batch_size;
        self
    }

    /// Sets the default end-user reference — see
    /// [`ClientConfig::user_ref`].
    pub fn with_user_ref(mut self, user_ref: impl Into<String>) -> Self {
        self.user_ref = Some(user_ref.into());
        self
    }

    /// Sets the issuer every verified token must carry — see
    /// [`ClientConfig::expected_issuer`].
    pub fn with_expected_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.expected_issuer = Some(issuer.into());
        self
    }
}

#[cfg(test)]
mod max_retries_tests {
    use super::*;

    #[test]
    fn the_default_is_the_transports_own_default() {
        assert_eq!(ClientConfig::new("http://127.0.0.1:9599", "k").max_retries, crate::transport::MAX_RETRIES);
    }
}
