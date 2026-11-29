//! Batched usage-event queue.
//!
//! Ports the TypeScript SDK's `UsageQueue`: buffers
//! events from [`crate::client::AuthvonClient::report_usage`] in memory and
//! flushes them to `POST /v1/licenses/:id/usage` either when the buffer
//! reaches a configured batch size, or after a configured interval elapses.
//!
//! **Divergences from the TS original (deliberate, documented)**:
//! - The TS queue only starts its `setInterval` timer lazily, on the first
//!   `enqueue()`, and stops it whenever the buffer drains to empty (a
//!   Node event-loop-exit concern: a live timer keeps the process alive).
//!   This port instead spawns ONE always-on background interval task in
//!   [`UsageQueue::new`] that ticks for the life of the queue — an idle
//!   timer costs nothing in a long-running Rust process, and it avoids a
//!   `startTimer`/`stopTimer` state machine.
//! - The TS `send()`'s try/catch wraps only the actual `POST` call (license
//!   id / source-identifier resolution happen outside it, un-guarded). This
//!   port wraps the ENTIRE license-id + source-identifier + POST sequence in
//!   one error path ([`do_flush`]), so ANY failure re-buffers the drained
//!   batch — a small safety improvement, since a failed license-id lookup
//!   under the TS scheme would otherwise silently drop the batch (the throw
//!   happens before `send()`'s own try ever starts).
//! - `flush()`'s coalescing of concurrent calls is approximated with a
//!   [`tokio::sync::Mutex`] held across the whole flush body (the ONE place
//!   in this crate a lock spans an `.await` — see [`do_flush`]) rather than
//!   literally sharing one in-flight `Promise`/result value with every
//!   concurrent caller.
//!
//! **Wire value**: the `source` field sent with every report is the literal
//! string `"sdk"` (not e.g. `"sdk-rust"`) — mirrors the TypeScript SDK's
//! `send()` exactly; the Authvon server's meters.route module only recognizes
//! `"sdk" | "backend"`, nothing SDK-language-specific.
//!
//! **Idempotency keys**: each buffered event gets its own
//! [`uuid::Uuid::new_v4`] — mirrors `crypto.randomUUID()` in the TS
//! original: a fresh, unique key per event, so a retried flush is safe to
//! double-send server-side (the server de-duplicates on this key).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use authvon_core::request;
use authvon_core::wire::{MeterState, UsageEvent, UsageReportRequest, UsageReportResult};
use authvon_core::{generate_nonce, parse_api_response, AuthvonError};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use uuid::Uuid;

use crate::attest::JwksKey;
use crate::attest::Attested;
use crate::client::{self, corrected_now_unix, resolve_license_id, update_clock_skew};
use crate::storage::StorageAdapter;
use crate::transport::HttpTransport;

/// Abstraction over "send a usage-report batch" / "fetch live meter
/// snapshots", so [`UsageQueue`] can be exercised in tests without a real
/// HTTP transport. [`HttpTransport`] is the only production implementation.
///
/// `send_usage` additionally takes the fresh `nonce` this flush sent
/// and the verification `now_unix` needed to strictly check the server's
/// signed response attestation. Signing-key-rotation
/// addition: the single `key: &PublicKey` this used to take is now
/// `keys_cache`/`pinned` — the memoized JWKS key-SET cache plus whether it
/// was pinned at construction — so an implementation can verify via
/// [`crate::client::verify_attested_with_refresh`] (refetching JWKS once
/// and retrying on a signature-class failure, unless `pinned`) exactly the
/// way `AuthvonClient::activate`/`validate_online`/`acquire_seat` do.
/// `get_usage` is unchanged: the attested-exchange list is
/// `activate`/`validate`/`acquire-seat`/`usage` (the POST), not the plain
/// `GET /v1/licenses/:id/usage` read.
///
/// added `skew_cache`: the SAME memoized
/// clock-skew cache [`crate::client::AuthvonClient`] shares with this queue
/// (see [`UsageQueue::new`]) — `now_unix` is expected to already be
/// corrected by the skew memoized from a PRIOR response (via
/// [`crate::client::corrected_now_unix`]) by the caller ([`send_batch`]), so
/// this trait method only needs `skew_cache` to update it from ITS OWN
/// response after that response has passed attestation verification (via
/// [`crate::client::update_clock_skew`]) — mirrors
/// `AuthvonClient::activate`/`validate_online`/`acquire_seat` doing the same
/// update after their own attested-verify call.
#[async_trait::async_trait]
pub trait UsageSender: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    async fn send_usage(
        &self,
        license_id: &str,
        req: &UsageReportRequest,
        nonce: &str,
        keys_cache: &StdMutex<Option<Vec<JwksKey>>>,
        pinned: bool,
        now_unix: i64,
        skew_cache: &StdMutex<i64>,
        expected_issuer: Option<&str>,
    ) -> Result<Attested<UsageReportResult>, AuthvonError>;

    async fn get_usage(&self, license_id: &str) -> Result<Vec<MeterState>, AuthvonError>;
}

/// The usage-report request body: the report's fields plus the anti-replay `nonce`,
/// as one JSON object — the shape the TypeScript SDK sends
/// (`{ events, source, sourceIdentifier, nonce }`).
fn usage_report_body(req: &UsageReportRequest, nonce: &str) -> Value {
    #[derive(serde::Serialize)]
    struct Body<'a> {
        #[serde(flatten)]
        report: &'a UsageReportRequest,
        nonce: &'a str,
    }
    // Strings, numbers and an already-parsed `Value` in a struct with string keys:
    // serde_json cannot fail to serialise that (it fails only on non-string map keys).
    serde_json::to_value(Body { report: req, nonce })
        .expect("a usage report with string keys always serialises to JSON")
}

#[async_trait::async_trait]
impl UsageSender for HttpTransport {
    async fn send_usage(
        &self,
        license_id: &str,
        req: &UsageReportRequest,
        nonce: &str,
        keys_cache: &StdMutex<Option<Vec<JwksKey>>>,
        pinned: bool,
        now_unix: i64,
        skew_cache: &StdMutex<i64>,
        expected_issuer: Option<&str>,
    ) -> Result<Attested<UsageReportResult>, AuthvonError> {
        let mut spec = request::report_usage(license_id, req);
        // `UsageReportRequest` (authvon-core) has no `nonce` field — the server's usage
        // route takes it as a top-level key beside the report fields (see
        // the Authvon server's SDK routes), so the body is built
        // with the nonce in it rather than patched afterwards.
        spec.body = Some(usage_report_body(req, nonce));
        let response = self.execute(&spec).await?;
        let result: Attested<UsageReportResult> = client::verify_attested_with_refresh(
            self,
            keys_cache,
            pinned,
            response.status,
            &response.body,
            nonce,
            now_unix,
            expected_issuer,
        )
        .await?;
        // only update the memoized skew from a
        // response that has ITSELF already passed attestation verification
        // (the `?` above) — ready for the next attested exchange (activate/
        // validate/acquire-seat/usage), whichever comes next.
        update_clock_skew(skew_cache, &response);
        Ok(result)
    }

    async fn get_usage(&self, license_id: &str) -> Result<Vec<MeterState>, AuthvonError> {
        let spec = request::get_usage(license_id);
        let response = self.execute(&spec).await?;
        let parsed: UsageMetersResponse = parse_api_response(response.status, &response.body)?;
        Ok(parsed.meters)
    }
}

/// The `GET /v1/licenses/:id/usage` envelope's `data` shape —
/// `{ "meters": MeterState[] }`, not a bare array. See
/// `AuthvonClient.getUsage` in the TypeScript SDK's client module and
/// the Authvon server's `.get("/licenses/:id/usage", ...)` handler.
#[derive(Debug, Deserialize)]
struct UsageMetersResponse {
    meters: Vec<MeterState>,
}

// --- Howard Hinnant civil-calendar inverse -------------------------------

/// The inverse of `client.rs`'s private `days_since_epoch`: converts days
/// since the Unix epoch back to a proleptic-Gregorian `(year, month, day)`.
/// Self-contained here (not sharing/modifying `client.rs`'s forward
/// algorithm) since only [`iso8601_from_millis`] needs it, and it's pure
/// calendar math with no clock access. Howard Hinnant's `civil_from_days`,
/// reproduced verbatim (http://howardhinnant.github.io/date_algorithms.html).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

/// Formats a unix-epoch-milliseconds timestamp as an ISO-8601 UTC string
/// (`YYYY-MM-DDTHH:MM:SS.sssZ`) — mirrors `new Date().toISOString()` in
/// the TypeScript SDK's `enqueue()`. Fed by [`client::now_unix_millis`] (the
/// crate's single clock-reading module — see its doc comment).
fn iso8601_from_millis(millis: i64) -> String {
    let days = millis.div_euclid(86_400_000);
    let ms_of_day = millis.rem_euclid(86_400_000);
    let (year, month, day) = civil_from_days(days);
    let hour = ms_of_day / 3_600_000;
    let minute = (ms_of_day / 60_000) % 60;
    let second = (ms_of_day / 1_000) % 60;
    let ms = ms_of_day % 1_000;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}Z")
}

/// Best-effort read of the cached activation's `device_fingerprint`, used as
/// the `sourceIdentifier` on every usage report — mirrors the TypeScript SDK's
/// `getSourceIdentifier()` provider, which reads the same cached activation.
/// Swallows every failure (no cached activation, storage error, parse
/// error) as `None` — a missing source identifier is not fatal to sending a
/// usage report.
async fn resolve_source_identifier(storage: &dyn StorageAdapter) -> Option<String> {
    let raw = storage.get(client::ACTIVATION_KEY).await.ok().flatten()?;
    let cached: client::CachedActivation = client::from_json(&raw).ok()?;
    Some(cached.device_fingerprint)
}

/// Shared state behind [`UsageQueue`]'s `Arc` — split out so the always-on
/// background flush task (spawned once in [`UsageQueue::new`]) can hold its
/// own `Arc` clone independent of the [`UsageQueue`] handle itself.
struct UsageQueueInner {
    sender: Arc<dyn UsageSender>,
    transport: Arc<HttpTransport>,
    storage: Arc<dyn StorageAdapter>,
    /// Shared with [`crate::client::AuthvonClient`]'s own license-id cache —
    /// a single memoized source of truth, not a second cache.
    license_id_cache: Arc<StdMutex<Option<String>>>,
    /// Shared with [`crate::client::AuthvonClient`]'s own public-key-SET
    /// cache — [`send_batch`] passes it straight through to
    /// [`UsageSender::send_usage`], which resolves/verifies against it
    /// (refetching once on a signature failure via
    /// [`crate::client::verify_attested_with_refresh`], unless `pinned`)
    /// rather than a second cache.
    public_keys: Arc<StdMutex<Option<Vec<JwksKey>>>>,
    /// Mirrors [`crate::client::AuthvonClient`]'s own `pinned` flag — `true`
    /// iff `ClientConfig::public_key` was set at construction, in which
    /// case a usage-flush verification failure never triggers a JWKS
    /// refetch either.
    pinned: bool,
    /// Shared with [`crate::client::AuthvonClient`]'s own memoized
    /// clock-skew cache — [`send_batch`]
    /// corrects the `now_unix` it passes to [`UsageSender::send_usage`] by
    /// the skew memoized from a PRIOR attested response via
    /// [`crate::client::corrected_now_unix`], and
    /// [`UsageSender::send_usage`]'s `HttpTransport` impl updates it from
    /// ITS OWN response after verification — a single source of truth, not
    /// a second cache with its own drift.
    clock_skew_ms: Arc<StdMutex<i64>>,
    /// Never held across an `.await` — only ever locked for the synchronous
    /// push/drain/re-prepend operations below.
    buffer: StdMutex<Vec<UsageEvent>>,
    /// The ONE lock in this crate that spans an `.await`: serializes
    /// concurrent [`do_flush`] calls (approximating the TS original's
    /// `flushInProgress` promise-coalescing — see the module docs).
    flush_lock: AsyncMutex<()>,
    flush_batch_size: usize,
    stopped: AtomicBool,
    /// [`crate::config::ClientConfig::expected_issuer`] — checked on the usage
    /// report's attestation like on every other attested exchange.
    expected_issuer: Option<String>,
}

/// A running batched usage-event queue. Constructed once by
/// [`crate::client::AuthvonClient::new`] via [`UsageQueue::new`]; stopped by
/// [`crate::client::AuthvonClient::stop`] via [`UsageQueue::stop`].
pub struct UsageQueue {
    inner: Arc<UsageQueueInner>,
    /// `None` when [`UsageQueue::new`] was called with no ambient Tokio
    /// runtime — see that constructor's doc comment. Every use site below
    /// (`stop`, `Drop`) treats `None` as "nothing to abort", never as an
    /// error.
    ticker_handle: Option<JoinHandle<()>>,
}

impl UsageQueue {
    /// Builds the queue and — only when a Tokio runtime is already running
    /// on the calling thread — spawns its always-on background auto-flush
    /// timer (ticks every `flush_interval`, calling [`do_flush`] — a no-op
    /// if the buffer is empty).
    ///
    /// [`crate::client::AuthvonClient::new`] (this fn's only caller) is a
    /// plain synchronous constructor, callable before any Tokio runtime
    /// exists — e.g. a host application building a client at module-init
    /// time, before its own `#[tokio::main]` body ever runs, or inside a
    /// plain `#[test]`. `tokio::spawn` unconditionally panics with no
    /// ambient runtime, which would make `AuthvonClient::new` itself panic
    /// in that situation (it must not). So this checks
    /// via [`tokio::runtime::Handle::try_current`] first and simply *skips*
    /// spawning the ticker when no runtime is available, rather than
    /// letting that panic propagate.
    ///
    /// Auto-flush-on-a-timer is then disabled for the entire remaining life
    /// of this queue instance (the decision is made once, here, at
    /// construction — there's no later recheck if a runtime starts
    /// afterwards). This is a deliberate, narrow degradation, not a silent
    /// data-loss risk: [`Self::flush_usage`] (manual) and the batch-size
    /// threshold path in [`Self::report_usage`] (guarded the same way — see
    /// there) both still work correctly and still drain the buffer; a host
    /// that constructs its client off-runtime and never calls either simply
    /// doesn't get automatic time-based flushing, which is a strict
    /// improvement over the previous behavior (a hard panic on
    /// construction).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        sender: Arc<dyn UsageSender>,
        transport: Arc<HttpTransport>,
        storage: Arc<dyn StorageAdapter>,
        license_id_cache: Arc<StdMutex<Option<String>>>,
        public_keys: Arc<StdMutex<Option<Vec<JwksKey>>>>,
        pinned: bool,
        clock_skew_ms: Arc<StdMutex<i64>>,
        flush_interval: Duration,
        flush_batch_size: usize,
        expected_issuer: Option<String>,
    ) -> Self {
        let inner = Arc::new(UsageQueueInner {
            sender,
            transport,
            storage,
            license_id_cache,
            public_keys,
            pinned,
            clock_skew_ms,
            buffer: StdMutex::new(Vec::new()),
            flush_lock: AsyncMutex::new(()),
            flush_batch_size,
            stopped: AtomicBool::new(false),
            expected_issuer,
        });

        let ticker_handle = tokio::runtime::Handle::try_current().ok().map(|handle| {
            let ticker_inner = Arc::clone(&inner);
            handle.spawn(async move {
                let mut ticker =
                    tokio::time::interval_at(Instant::now() + flush_interval, flush_interval);
                loop {
                    ticker.tick().await;
                    let _ = do_flush(&ticker_inner).await;
                }
            })
        });

        Self {
            inner,
            ticker_handle,
        }
    }

    /// Enqueues one [`UsageEvent`] per `(meter_name, quantity)` pair. A
    /// no-op after [`Self::stop`] has been called — mirrors `enqueue()`'s
    /// `if (this.stopped) return;`. Fires an async, fire-and-forget flush
    /// if the buffer reaches `flush_batch_size` immediately after this call
    /// — mirrors `enqueue()`'s `void this.flush().catch(() => {})`.
    ///
    /// Same off-runtime guard as [`Self::new`]'s ticker: this fn itself is
    /// synchronous and callable with no ambient Tokio runtime, so the
    /// threshold-triggered spawn is skipped (not attempted-and-panicking)
    /// when [`tokio::runtime::Handle::try_current`] finds none. The event(s)
    /// just enqueued are never lost in that case — they stay buffered for
    /// the next successful auto-flush tick or a manual [`Self::flush_usage`]
    /// call.
    pub fn report_usage(&self, report: HashMap<String, f64>) {
        if self.inner.stopped.load(Ordering::SeqCst) {
            return;
        }

        let reported_at = Some(iso8601_from_millis(client::now_unix_millis()));
        let should_flush = {
            let mut buffer = self
                .inner
                .buffer
                .lock()
                .expect("usage buffer mutex poisoned");
            for (meter_name, quantity) in report {
                buffer.push(UsageEvent {
                    meter_name,
                    quantity,
                    reported_at: reported_at.clone(),
                    idempotency_key: Some(Uuid::new_v4().to_string()),
                    metadata: None,
                });
            }
            buffer.len() >= self.inner.flush_batch_size
        };

        if should_flush {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let inner = Arc::clone(&self.inner);
                handle.spawn(async move {
                    let _ = do_flush(&inner).await;
                });
            }
        }
    }

    /// Forces an immediate flush, returning `Ok(None)` if the buffer was
    /// empty (nothing to send).
    pub async fn flush_usage(&self) -> Result<Option<UsageReportResult>, AuthvonError> {
        do_flush(&self.inner).await
    }

    /// Fetches live per-meter usage state directly from the server —
    /// bypasses the local buffer entirely.
    pub async fn get_usage(&self) -> Result<Vec<MeterState>, AuthvonError> {
        let license_id = resolve_license_id(
            &self.inner.transport,
            &*self.inner.storage,
            &self.inner.license_id_cache,
        )
        .await?;
        self.inner.sender.get_usage(&license_id).await
    }

    /// Marks the queue stopped (no further [`Self::report_usage`] calls are
    /// buffered), cancels the auto-flush timer, then performs one final
    /// best-effort flush of anything left in the buffer (errors swallowed —
    /// mirrors `stop()`'s `try { await this.flush(); } catch {}`). Safe to
    /// call more than once: the second call simply has nothing left to
    /// flush and an already-aborted timer.
    pub async fn stop(&self) {
        self.inner.stopped.store(true, Ordering::SeqCst);
        if let Some(handle) = &self.ticker_handle {
            handle.abort();
        }
        let _ = do_flush(&self.inner).await;
    }
}

impl Drop for UsageQueue {
    fn drop(&mut self) {
        if let Some(handle) = &self.ticker_handle {
            handle.abort();
        }
    }
}

/// Drains the buffer and sends it as one batch, serialized against any
/// other concurrent flush via `inner.flush_lock` (held for this whole
/// function body — see the module docs). Returns `Ok(None)` if the buffer
/// was empty. On any failure — license-id resolution, or the send itself —
/// re-prepends the drained events to the front of the current buffer and
/// returns the error, so no event is lost on a failed flush.
async fn do_flush(inner: &Arc<UsageQueueInner>) -> Result<Option<UsageReportResult>, AuthvonError> {
    let _flush_guard = inner.flush_lock.lock().await;

    let drained: Vec<UsageEvent> = {
        let mut buffer = inner.buffer.lock().expect("usage buffer mutex poisoned");
        if buffer.is_empty() {
            return Ok(None);
        }
        std::mem::take(&mut *buffer)
    };

    match send_batch(inner, &drained).await {
        Ok(result) => Ok(Some(result)),
        Err(err) => {
            let mut buffer = inner.buffer.lock().expect("usage buffer mutex poisoned");
            let mut requeued = drained;
            requeued.append(&mut buffer);
            *buffer = requeued;
            Err(err)
        }
    }
}

/// Resolves `license_id` + `source_identifier`, then POSTs `events` as one
/// batch with `source: "sdk"` (the literal value the TypeScript SDK's usage-queue module sends —
/// see the module docs).
///
/// Also resolves a fresh nonce so [`UsageSender::send_usage`] can
/// strictly verify the response attestation against the
/// memoized key set — a failure here (nonce generation, or the
/// send/verification itself) propagates as an `Err`, which [`do_flush`]
/// re-buffers exactly like any other failed flush; there is no offline
/// fallback for usage reporting. Key resolution (and the
/// refetch-once-on-signature-failure retry) happens inside
/// [`UsageSender::send_usage`] itself, at verify-time — not here — so this
/// fn just passes `inner.public_keys`/`inner.pinned` straight through.
async fn send_batch(
    inner: &Arc<UsageQueueInner>,
    events: &[UsageEvent],
) -> Result<UsageReportResult, AuthvonError> {
    let license_id =
        resolve_license_id(&inner.transport, &*inner.storage, &inner.license_id_cache).await?;
    let source_identifier = resolve_source_identifier(&*inner.storage).await;

    let req = UsageReportRequest {
        events: events.to_vec(),
        source: Some("sdk".to_string()),
        source_identifier,
    };

    let nonce = generate_nonce()?;
    // corrected by the skew memoized from a
    // PRIOR attested response — see `corrected_now_unix`'s docs. This
    // usage-flush path used to call the raw `client::now_unix()`, ignoring
    // the memoized skew entirely.
    let now = corrected_now_unix(&inner.clock_skew_ms);

    let result = inner
        .sender
        .send_usage(
            &license_id,
            &req,
            &nonce,
            &inner.public_keys,
            inner.pinned,
            now,
            &inner.clock_skew_ms,
            inner.expected_issuer.as_deref(),
        )
        .await?;
    // the flush verified its attestation (and refreshed the skew), so
    // the high-water mark is replaced with the attestation's signed iat, as in the client.
    client::write_clock_high_water(&*inner.storage, result.iat).await;
    Ok(result.data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::MemoryAdapter;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn the_usage_report_body_carries_the_nonce_beside_the_report_fields() {
        let req = UsageReportRequest {
            events: vec![UsageEvent {
                meter_name: "api_calls".to_string(),
                quantity: 2.0,
                reported_at: Some("2026-10-12T00:00:00.000Z".to_string()),
                idempotency_key: Some("k1".to_string()),
                // A number parsed from JSON text keeps its exact text (arbitrary_precision);
                // it must survive the flattened body unchanged.
                metadata: Some(serde_json::from_str(r#"{"ratio":0.000001}"#).unwrap()),
            }],
            source: Some("sdk".to_string()),
            source_identifier: Some("fp-1".to_string()),
        };
        let mut want = serde_json::to_value(&req).unwrap();
        want.as_object_mut().unwrap().insert("nonce".to_string(), Value::String("n0nce".to_string()));
        let body = usage_report_body(&req, "n0nce");
        assert_eq!(body, want);
        assert!(body.to_string().contains(r#""ratio":0.000001"#), "{body}");
    }
    use tokio::sync::oneshot;

    /// A [`UsageSender`] stub that records every batch it's sent and can be
    /// told to fail on demand — lets tests observe queue behavior without a
    /// real network call.
    struct StubUsageSender {
        sent_batches: StdMutex<Vec<UsageReportRequest>>,
        should_fail: AtomicBool,
        send_count: AtomicUsize,
        /// The `iat` the stub reports as the verified attestation's.
        iat: std::sync::atomic::AtomicI64,
        /// Fired (best-effort — only the first send consumes it) after the
        /// first `send_usage` call completes, so tests can await a
        /// deterministic signal instead of an arbitrary sleep.
        signal: StdMutex<Option<oneshot::Sender<()>>>,
    }

    impl StubUsageSender {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                sent_batches: StdMutex::new(Vec::new()),
                should_fail: AtomicBool::new(false),
                send_count: AtomicUsize::new(0),
                iat: std::sync::atomic::AtomicI64::new(1_700_000_000),
                signal: StdMutex::new(None),
            })
        }

        fn with_signal() -> (Arc<Self>, oneshot::Receiver<()>) {
            let (tx, rx) = oneshot::channel();
            let stub = Self::new();
            *stub.signal.lock().expect("signal mutex poisoned") = Some(tx);
            (stub, rx)
        }
    }

    #[async_trait::async_trait]
    impl UsageSender for StubUsageSender {
        async fn send_usage(
            &self,
            _license_id: &str,
            req: &UsageReportRequest,
            _nonce: &str,
            _keys_cache: &StdMutex<Option<Vec<JwksKey>>>,
            _pinned: bool,
            _now_unix: i64,
            _skew_cache: &StdMutex<i64>,
            _expected_issuer: Option<&str>,
        ) -> Result<Attested<UsageReportResult>, AuthvonError> {
            self.send_count.fetch_add(1, Ordering::SeqCst);
            if let Some(tx) = self.signal.lock().expect("signal mutex poisoned").take() {
                let _ = tx.send(());
            }
            if self.should_fail.load(Ordering::SeqCst) {
                return Err(AuthvonError::Network("stub: simulated failure".to_string()));
            }
            let processed = req.events.len() as i64;
            self.sent_batches
                .lock()
                .expect("sent_batches mutex poisoned")
                .push(req.clone());
            Ok(Attested {
                data: UsageReportResult {
                    accepted: processed,
                    duplicates: 0,
                    blocked: 0,
                    meters: Vec::new(),
                },
                iat: self.iat.load(Ordering::SeqCst),
            })
        }

        async fn get_usage(&self, _license_id: &str) -> Result<Vec<MeterState>, AuthvonError> {
            Ok(Vec::new())
        }
    }

    const PUBLIC_KEY_B64URL: &str = include_str!("../../fixtures/public_key.b64url.txt");

    /// Builds a [`UsageQueue`] wired to `sender`, with a pre-seeded license
    /// id (so [`resolve_license_id`] never needs a network call), a
    /// pre-seeded, pinned (`pinned: true`) fixture key SET (so
    /// [`UsageSender::send_usage`] never needs a real JWKS fetch — every
    /// call site in these tests goes through [`StubUsageSender`] anyway,
    /// which ignores the key material entirely, but pinning here still
    /// mirrors a real `AuthvonClient` constructed with
    /// `ClientConfig::with_public_key`), and a large `flush_interval` (so
    /// the always-on ticker never fires mid-test) unless overridden by the
    /// caller via `flush_interval`.
    fn test_queue(
        sender: Arc<dyn UsageSender>,
        flush_batch_size: usize,
        flush_interval: Duration,
    ) -> UsageQueue {
        let transport = Arc::new(
            HttpTransport::new(
                "http://127.0.0.1:9599".to_string(),
                "lic_test_key".to_string(),
                Duration::from_secs(1),
            )
            .expect("transport construction should succeed for a loopback base_url"),
        );
        let storage: Arc<dyn StorageAdapter> = Arc::new(MemoryAdapter::new());
        let license_id_cache = Arc::new(StdMutex::new(Some("license-id-fixture".to_string())));
        let public_keys = Arc::new(StdMutex::new(Some(vec![JwksKey {
            kid: String::new(),
            x: PUBLIC_KEY_B64URL.trim().to_string(),
        }])));
        let clock_skew_ms = Arc::new(StdMutex::new(0i64));
        UsageQueue::new(
            sender,
            transport,
            storage,
            license_id_cache,
            public_keys,
            true,
            clock_skew_ms,
            flush_interval,
            flush_batch_size,
            None,
        )
    }

    fn sample_report(n: usize) -> HashMap<String, f64> {
        (0..n)
            .map(|i| (format!("meter-{i}"), (i + 1) as f64))
            .collect()
    }

    #[test]
    fn iso8601_from_millis_matches_the_epoch_and_a_known_fixture_date() {
        assert_eq!(iso8601_from_millis(0), "1970-01-01T00:00:00.000Z");
        // Same fixture value already validated by client.rs's
        // `parse_http_date_to_epoch_ms` test.
        assert_eq!(
            iso8601_from_millis(1_767_225_600_000),
            "2026-01-01T00:00:00.000Z"
        );
        assert_eq!(
            iso8601_from_millis(1_767_225_600_123),
            "2026-01-01T00:00:00.123Z"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn enqueue_n_events_holds_n_with_unique_idempotency_keys() {
        let sender = StubUsageSender::new();
        let queue = test_queue(sender, 100, Duration::from_secs(3600));

        queue.report_usage(sample_report(5));

        let buffer = queue.inner.buffer.lock().expect("buffer mutex poisoned");
        assert_eq!(buffer.len(), 5);
        let unique_keys: std::collections::HashSet<_> = buffer
            .iter()
            .map(|event| event.idempotency_key.clone().expect("key should be set"))
            .collect();
        assert_eq!(
            unique_keys.len(),
            5,
            "every event must have a unique idempotencyKey"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn manual_flush_sends_one_batch_and_clears_the_buffer() {
        let sender = StubUsageSender::new();
        let queue = test_queue(
            Arc::clone(&sender) as Arc<dyn UsageSender>,
            100,
            Duration::from_secs(3600),
        );

        queue.report_usage(sample_report(3));
        let result = queue
            .flush_usage()
            .await
            .expect("flush should succeed")
            .expect("flush of a non-empty buffer should return a result");
        assert_eq!(result.accepted, 3);

        assert_eq!(sender.send_count.load(Ordering::SeqCst), 1);
        assert_eq!(
            queue
                .inner
                .buffer
                .lock()
                .expect("buffer mutex poisoned")
                .len(),
            0
        );

        // A second flush with nothing buffered is a no-op.
        let second = queue.flush_usage().await.expect("flush should succeed");
        assert!(second.is_none());
        assert_eq!(sender.send_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn auto_flush_triggers_once_the_batch_threshold_is_reached() {
        let (sender, signal) = StubUsageSender::with_signal();
        let queue = test_queue(
            Arc::clone(&sender) as Arc<dyn UsageSender>,
            3,
            Duration::from_secs(3600),
        );

        // Below threshold: no auto-flush.
        queue.report_usage(sample_report(2));
        tokio::task::yield_now().await;
        assert_eq!(sender.send_count.load(Ordering::SeqCst), 0);

        // Crossing the threshold triggers a fire-and-forget flush.
        queue.report_usage(sample_report(1));
        tokio::time::timeout(Duration::from_secs(5), signal)
            .await
            .expect("auto-flush should fire well within the timeout")
            .expect("the signal sender should not be dropped without sending");

        assert_eq!(sender.send_count.load(Ordering::SeqCst), 1);
        assert_eq!(
            queue
                .inner
                .buffer
                .lock()
                .expect("buffer mutex poisoned")
                .len(),
            0
        );
    }

    #[tokio::test(start_paused = true)]
    async fn failed_flush_requeues_the_batch_at_the_front() {
        let sender = StubUsageSender::new();
        sender.should_fail.store(true, Ordering::SeqCst);
        let queue = test_queue(
            Arc::clone(&sender) as Arc<dyn UsageSender>,
            100,
            Duration::from_secs(3600),
        );

        queue.report_usage(sample_report(2));
        let err = queue
            .flush_usage()
            .await
            .expect_err("flush should propagate the sender's failure");
        assert!(matches!(err, AuthvonError::Network(_)));

        assert_eq!(
            queue
                .inner
                .buffer
                .lock()
                .expect("buffer mutex poisoned")
                .len(),
            2,
            "a failed flush must re-buffer the drained events"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stop_drains_the_buffer_and_is_safe_to_call_twice() {
        let sender = StubUsageSender::new();
        let queue = test_queue(
            Arc::clone(&sender) as Arc<dyn UsageSender>,
            100,
            Duration::from_secs(3600),
        );

        queue.report_usage(sample_report(1));
        queue.stop().await;
        assert_eq!(sender.send_count.load(Ordering::SeqCst), 1);

        // Further enqueues after stop() are no-ops.
        queue.report_usage(sample_report(1));
        assert_eq!(
            queue
                .inner
                .buffer
                .lock()
                .expect("buffer mutex poisoned")
                .len(),
            0
        );

        // Double-stop is safe (nothing left to flush, timer already
        // aborted).
        queue.stop().await;
        assert_eq!(sender.send_count.load(Ordering::SeqCst), 1);
    }
}
