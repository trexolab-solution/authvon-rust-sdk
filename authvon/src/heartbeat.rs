//! Background heartbeat scheduler for floating-license leases.
//!
//! Ports the TypeScript SDK's `HeartbeatScheduler`:
//! every `interval` (`(lease.heartbeatIntervalSeconds ?? 120) * 1000` ms in
//! the TypeScript SDK's client module), POST `/v1/licenses/:id/heartbeat` with the held
//! `leaseToken`. On success, reset a consecutive-failure counter. On
//! failure, increment it; after 3 consecutive failures (`maxFailures` in the
//! TS original), stop the scheduler and invoke `on_expired` once.
//!
//! **The lease token is never rotated on success** — mirrors the TypeScript SDK's heartbeat module
//! exactly: `leaseToken` is a `readonly` constructor parameter there, and
//! the server's heartbeat handler looks a lease up by
//! that exact token and only extends `expiresAt`, so there is nothing for a
//! successful beat to write back to the cache.
//!
//! **Testability**: the "send one heartbeat" step is factored behind the
//! [`HeartbeatSender`] trait (implemented for [`crate::transport::HttpTransport`]
//! in production) specifically so tests can inject a stub that fails on
//! demand, without a real network call — see this module's own
//! `#[cfg(test)]` unit tests below.
//!
//! **Cancellation**: [`HeartbeatScheduler::spawn`] returns a handle wrapping
//! a [`tokio::task::JoinHandle`]. [`HeartbeatScheduler::stop`] aborts the
//! task immediately (even mid-sleep) via [`tokio::task::JoinHandle::abort`],
//! which tokio documents as safe to call more than once — so repeated
//! `stop()` calls (and `Drop` calling it again) are not an error. A
//! `Drop` impl also aborts, so a scheduler that's replaced or dropped
//! without an explicit `stop()` call (e.g. a bug in a caller) never leaks a
//! running task — a small, deliberate improvement over the TS original
//! (which has no equivalent to `Drop`; a forgotten `clearInterval` there
//! would leak a `setInterval` for the life of the process).

use std::sync::Arc;
use std::time::Duration;

use authvon_core::request;
use authvon_core::wire::{HeartbeatRequest, HeartbeatResult};
use authvon_core::{parse_api_response, AuthvonError};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::transport::HttpTransport;

/// Abstraction over "send one heartbeat", so [`HeartbeatScheduler`] can be
/// exercised in tests without a real HTTP transport. [`HttpTransport`] is
/// the only production implementation.
#[async_trait::async_trait]
pub trait HeartbeatSender: Send + Sync {
    async fn send_heartbeat(
        &self,
        license_id: &str,
        req: &HeartbeatRequest,
    ) -> Result<HeartbeatResult, AuthvonError>;
}

#[async_trait::async_trait]
impl HeartbeatSender for HttpTransport {
    async fn send_heartbeat(
        &self,
        license_id: &str,
        req: &HeartbeatRequest,
    ) -> Result<HeartbeatResult, AuthvonError> {
        let spec = request::heartbeat(license_id, req);
        let response = self.execute(&spec).await?;
        parse_api_response(response.status, &response.body)
    }
}

/// The pure "3 consecutive failures trips the breaker" decision — factored
/// out of the tokio loop so it's unit-testable with no runtime at all.
/// Mirrors the TypeScript SDK's `consecutiveFailures`/`maxFailures = 3` exactly.
#[derive(Debug, Default)]
struct StrikeCounter {
    consecutive_failures: u32,
}

impl StrikeCounter {
    const MAX_FAILURES: u32 = 3;

    /// Records a failed beat. Returns `true` if this failure just reached
    /// the 3-strike threshold (caller should stop the scheduler and fire
    /// `on_expired`).
    fn record_failure(&mut self) -> bool {
        self.consecutive_failures += 1;
        self.consecutive_failures >= Self::MAX_FAILURES
    }

    /// Records a successful beat, resetting the streak.
    fn record_success(&mut self) {
        self.consecutive_failures = 0;
    }
}

/// A running background heartbeat loop for one acquired floating-license
/// lease. Construct via [`HeartbeatScheduler::spawn`]; cancel via
/// [`HeartbeatScheduler::stop`] (or simply drop it — see the module docs).
#[derive(Debug)]
pub struct HeartbeatScheduler {
    handle: JoinHandle<()>,
}

impl HeartbeatScheduler {
    /// Spawns the background loop. The first beat fires after `interval`
    /// has elapsed (not immediately) — mirrors `setInterval`'s semantics in
    /// the TypeScript SDK's `start()`, unlike `tokio::time::interval`'s default
    /// (which ticks immediately on the very first `.tick()`).
    ///
    /// `on_expired` runs synchronously on the scheduler's own task when the
    /// 3rd consecutive failure is recorded; it must not block (a caller
    /// needing to do async work, e.g. deleting a cached lease, should
    /// `tokio::spawn` its own fire-and-forget task from inside the
    /// callback — see [`crate::client::AuthvonClient::acquire_seat`]).
    pub(crate) fn spawn(
        sender: Arc<dyn HeartbeatSender>,
        license_id: String,
        lease_token: String,
        interval: Duration,
        on_expired: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        let handle = tokio::spawn(async move {
            let mut counter = StrikeCounter::default();
            let mut ticker = tokio::time::interval_at(Instant::now() + interval, interval);
            loop {
                ticker.tick().await;
                let req = HeartbeatRequest {
                    lease_token: lease_token.clone(),
                };
                match sender.send_heartbeat(&license_id, &req).await {
                    Ok(_) => counter.record_success(),
                    Err(_) => {
                        if counter.record_failure() {
                            on_expired();
                            break;
                        }
                    }
                }
            }
        });
        Self { handle }
    }

    /// Cancels the background loop. Safe to call more than once (tokio
    /// documents `JoinHandle::abort` as idempotent), and safe to call after
    /// the loop has already stopped itself (3-strike expiry) — there's
    /// simply nothing left to abort.
    pub fn stop(&self) {
        self.handle.abort();
    }
}

impl Drop for HeartbeatScheduler {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration as StdDuration;
    use tokio::sync::oneshot;

    #[test]
    fn strike_counter_trips_on_the_third_consecutive_failure() {
        let mut counter = StrikeCounter::default();
        assert!(!counter.record_failure(), "1st failure must not trip");
        assert!(!counter.record_failure(), "2nd failure must not trip");
        assert!(
            counter.record_failure(),
            "3rd consecutive failure must trip"
        );
    }

    #[test]
    fn strike_counter_resets_on_success() {
        let mut counter = StrikeCounter::default();
        assert!(!counter.record_failure());
        assert!(!counter.record_failure());
        counter.record_success();
        assert!(
            !counter.record_failure(),
            "1st failure after a reset must not trip"
        );
        assert!(!counter.record_failure());
        assert!(
            counter.record_failure(),
            "3rd consecutive failure must trip again"
        );
    }

    /// A [`HeartbeatSender`] stub that always fails, counting attempts —
    /// lets tests observe "the task truly stopped sending" without a real
    /// network call.
    struct FailingSender {
        attempts: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl HeartbeatSender for FailingSender {
        async fn send_heartbeat(
            &self,
            _license_id: &str,
            _req: &HeartbeatRequest,
        ) -> Result<HeartbeatResult, AuthvonError> {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            Err(AuthvonError::Network("stub: simulated failure".to_string()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn three_consecutive_failures_fire_on_expired_and_stop_the_loop() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let sender = Arc::new(FailingSender {
            attempts: Arc::clone(&attempts),
        });
        let (expired_tx, expired_rx) = oneshot::channel::<()>();
        let expired_tx = std::sync::Mutex::new(Some(expired_tx));

        let scheduler = HeartbeatScheduler::spawn(
            sender,
            "license-id".to_string(),
            "lease-token".to_string(),
            StdDuration::from_millis(5),
            move || {
                if let Some(tx) = expired_tx.lock().expect("mutex poisoned").take() {
                    let _ = tx.send(());
                }
            },
        );

        tokio::time::timeout(StdDuration::from_secs(5), expired_rx)
            .await
            .expect("on_expired should fire well within the timeout")
            .expect("the oneshot sender should not be dropped without sending");

        // Exactly 3 attempts should have been made (the loop stops itself
        // right after the 3rd failure — no 4th beat).
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        // Grace period: advance virtual time well past several more
        // would-be intervals and confirm the attempt count is unchanged —
        // proves the task actually stopped, not just that `on_expired`
        // fired once while the loop kept running.
        tokio::time::advance(StdDuration::from_millis(50)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            3,
            "no further beats should be sent after the 3rd failure"
        );

        scheduler.stop();
        scheduler.stop(); // idempotent
    }

    struct SucceedingSender {
        attempts: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl HeartbeatSender for SucceedingSender {
        async fn send_heartbeat(
            &self,
            license_id: &str,
            req: &HeartbeatRequest,
        ) -> Result<HeartbeatResult, AuthvonError> {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            Ok(HeartbeatResult {
                lease_token: req.lease_token.clone(),
                expires_at: format!("expires-for-{license_id}"),
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stop_cancels_a_healthy_scheduler_with_no_panic() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let sender = Arc::new(SucceedingSender {
            attempts: Arc::clone(&attempts),
        });
        let scheduler = HeartbeatScheduler::spawn(
            sender,
            "license-id".to_string(),
            "lease-token".to_string(),
            StdDuration::from_millis(5),
            || panic!("on_expired must never fire for a healthy sender"),
        );

        // A genuine (paused-clock) sleep, not a manual `advance()` +
        // `yield_now()` pair: `tokio::time::advance` only moves the mocked
        // clock forward and yields once — it does not itself drive the
        // timer wheel, so a spawned task's `Interval` never actually fires
        // unless the test task truly parks waiting on something. `sleep`
        // does park, which lets tokio's paused-clock auto-advance run the
        // scheduler task's due ticks before this resumes.
        tokio::time::sleep(StdDuration::from_millis(17)).await;
        assert!(attempts.load(Ordering::SeqCst) >= 2);

        scheduler.stop();
        scheduler.stop(); // double-stop is safe
    }
}
