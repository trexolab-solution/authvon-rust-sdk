//! Async HTTP transport for the `authvon` Rust SDK.
//!
//! Ports the TypeScript SDK's `HttpClient`: takes a
//! pure [`RequestSpec`] built by `authvon_core::request`, executes it over
//! `reqwest`, and hands the raw `(status, body)` back to the caller — who
//! passes it to `authvon_core::response::parse_api_response` to get a typed
//! result or an [`AuthvonError`]. This module never verifies or interprets
//! response *content* — that's `authvon-core`'s job; this is purely the I/O
//! layer the core deliberately excludes.

use std::time::Duration;

use authvon_core::request::{HttpMethod, RequestSpec};
use authvon_core::AuthvonError;
use reqwest::Client;
use tokio::time::sleep;

/// Maximum number of *retries* (not counting the initial attempt) — mirrors
/// the TypeScript SDK's `retries = 3` default (`for (attempt = 0; attempt <= retries; attempt++)`
/// is 4 total attempts: 1 initial + 3 retries).
pub const MAX_RETRIES: u32 = 3;

/// One HTTP response as delivered to the caller — the raw status/body pair
/// `authvon_core::response::parse_api_response` expects, plus the `Date`
/// response header (when present) for future clock-skew comparison
/// (`authvon_core::clock_skew`) once the async client wires it in.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
    /// The raw `Date` response header value (RFC 7231 IMF-fixdate string,
    /// e.g. `"Tue, 07 Jul 2026 12:00:00 GMT"`), if the server sent one.
    /// Parsing it into a unix timestamp for `authvon_core::clock_skew` is
    /// left to the caller — this module only captures it.
    pub server_date: Option<String>,
}

impl HttpResponse {
    /// The captured `Date` response header, if any. A tiny named accessor
    /// (rather than reaching into the `server_date` field directly) so
    /// callers reads like `response.server_date_header()`.
    pub fn server_date_header(&self) -> Option<&str> {
        self.server_date.as_deref()
    }
}

/// The outcome of one HTTP attempt, as far as the retry policy cares —
/// deliberately a tiny, pure enum so [`should_retry`] can be unit-tested
/// without ever making a real network call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportOutcome {
    /// A response was received with this HTTP status code.
    Status(u16),
    /// The request failed before any HTTP status was received — a network
    /// error, DNS failure, TLS handshake failure, connection reset, or a
    /// timeout (the request was aborted by the client-side timeout).
    /// Mirrors the TypeScript SDK's `isRetryable(err)` branch (`AbortError` /
    /// `TypeError` from `fetch`).
    NetworkError,
}

/// Pure retry decision — mirrors the TypeScript SDK's two retry branches exactly:
/// - a completed response retries only on `status >= 500`
///   (`res.status >= 500 && attempt < retries`);
/// - a network-level failure (timeout/DNS/connection reset/abort) always
///   retries (subject to the attempt-count check the caller applies
///   separately).
///
/// Factored out as a standalone function (rather than inlined in the retry
/// loop) specifically so it has a compile/test gate independent of any real
/// HTTP call — see the `transport_retry_policy` tests below and
/// `authvon/tests/t7_1a_transport.rs`.
pub fn should_retry(outcome: TransportOutcome) -> bool {
    match outcome {
        TransportOutcome::Status(status) => status >= 500,
        TransportOutcome::NetworkError => true,
    }
}

/// Pure exponential backoff delay for a given (zero-indexed) retry attempt —
/// mirrors the TypeScript SDK's `delay(2 ** attempt * 1000)`.
pub fn backoff_delay(attempt: u32) -> Duration {
    Duration::from_millis(2u64.saturating_pow(attempt) * 1000)
}

/// Rejects a `base_url` that isn't `https://`, **except** `http://127.0.0.1`
/// / `http://localhost` (and subdomains of `.localhost`, and the IPv6
/// loopback literal) for local dev/testing — e.g. a test server on
/// `http://127.0.0.1:9599`. Plain HTTP is allowed only for loopback hosts.
/// A production `base_url` pointing anywhere else over `http://` is rejected
/// outright: license keys travel in the `Authorization` header on every
/// request, and shipping that in plaintext to a non-loopback host is exactly
/// the kind of mistake this check exists to catch at construction time
/// rather than silently leaking a customer's license key over the wire.
///
/// Reuses `authvon_core::host_match::{normalize_host, is_loopback}` (the
/// same loopback classification `authvon-core`'s domain-binding
/// `allow_localhost` check uses) rather than re-deriving the loopback rule
/// here.
fn ensure_https_or_loopback(base_url: &str) -> Result<(), AuthvonError> {
    let trimmed = base_url.trim();

    if trimmed.starts_with("https://") {
        return Ok(());
    }

    if let Some(rest) = trimmed.strip_prefix("http://") {
        let host = authvon_core::host_match::normalize_host(rest);
        if authvon_core::host_match::is_loopback(&host) {
            return Ok(());
        }
        return Err(insecure_endpoint(format!(
            "base_url must use https:// — got http://{host}. Only http://127.0.0.1 and \
             http://localhost are allowed over plain HTTP, for local dev/testing (e.g. a \
             local test server on loopback)."
        )));
    }

    Err(insecure_endpoint(format!(
        "base_url must start with https:// (or http:// for a loopback host, local dev/testing \
         only) — got {trimmed:?}"
    )))
}

/// The TypeScript SDK's `INSECURE_ENDPOINT` error (same error codes).
fn insecure_endpoint(message: String) -> AuthvonError {
    AuthvonError::License {
        code: "INSECURE_ENDPOINT".to_string(),
        message,
        details: None,
    }
}

/// Async HTTP transport over the Authvon server `/v1` API.
///
/// Executes a pure [`RequestSpec`] (built by `authvon_core::request`) via
/// `reqwest`: attaches `Authorization: License <license_key>` +
/// `Content-Type: application/json`, applies the configured timeout, and
/// retries up to [`MAX_RETRIES`] times with exponential backoff on 5xx
/// responses or network-level failures (mirrors the TypeScript SDK's http module).
/// Returns the raw `(status, body)` — verifying/parsing that body is
/// `authvon_core::response::parse_api_response`'s job, not this struct's.
#[derive(Debug)]
pub struct HttpTransport {
    client: Client,
    /// For signed-URL artifact downloads: `timeout` bounds connecting and each read
    /// (no byte for that long fails the download), never the whole transfer — a large
    /// artifact on a slow link may take far longer than one API call.
    download_client: Client,
    base_url: String,
    license_key: String,
    /// Retries after the first attempt (see [`MAX_RETRIES`] for the default).
    max_retries: u32,
}

impl HttpTransport {
    /// Builds a transport against `base_url`, authenticating as
    /// `license_key`. Rejects a non-HTTPS `base_url` unless it's loopback
    /// (see [`ensure_https_or_loopback`]) — this is the one fallible step;
    /// everything else here (building the underlying `reqwest::Client`) only
    /// fails for entirely-unexpected `reqwest` builder errors (e.g. an
    /// unsupported TLS backend at compile time), which the constructor
    /// surfaces as [`AuthvonError::Network`] rather than panicking.
    pub fn new(
        base_url: impl Into<String>,
        license_key: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, AuthvonError> {
        let base_url = base_url.into();
        ensure_https_or_loopback(&base_url)?;

        let client = Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|err| AuthvonError::Network(format!("failed to build HTTP client: {err}")))?;
        let download_client = Client::builder()
            .connect_timeout(timeout)
            .read_timeout(timeout)
            .build()
            .map_err(|err| AuthvonError::Network(format!("failed to build HTTP client: {err}")))?;

        Ok(Self {
            client,
            download_client,
            base_url: base_url.trim_end_matches('/').to_string(),
            license_key: license_key.into(),
            max_retries: MAX_RETRIES,
        })
    }

    /// Sets the retries [`Self::execute`] allows after the first attempt (default [`MAX_RETRIES`]).
    pub fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }

    /// Executes `spec` with this transport's retry policy ([`MAX_RETRIES`] retries unless
    /// [`Self::with_max_retries`] set another, exponential backoff on 5xx/network errors).
    pub async fn execute(&self, spec: &RequestSpec) -> Result<HttpResponse, AuthvonError> {
        self.execute_with_retries(spec, self.max_retries).await
    }

    /// Same as [`Self::execute`] but with an explicit retry budget — mainly
    /// so tests can exercise the retry loop without waiting through the full
    /// default backoff schedule.
    pub async fn execute_with_retries(
        &self,
        spec: &RequestSpec,
        max_retries: u32,
    ) -> Result<HttpResponse, AuthvonError> {
        let mut last_err: Option<AuthvonError> = None;

        for attempt in 0..=max_retries {
            match self.execute_once(spec).await {
                Ok(response) => {
                    if attempt < max_retries
                        && should_retry(TransportOutcome::Status(response.status))
                    {
                        last_err = Some(AuthvonError::Network(format!(
                            "server responded {} (retrying)",
                            response.status
                        )));
                        sleep(backoff_delay(attempt)).await;
                        continue;
                    }
                    return Ok(response);
                }
                Err(err) => {
                    if attempt < max_retries && should_retry(TransportOutcome::NetworkError) {
                        last_err = Some(err);
                        sleep(backoff_delay(attempt)).await;
                        continue;
                    }
                    return Err(err);
                }
            }
        }

        Err(last_err
            .unwrap_or_else(|| AuthvonError::Network("request failed after retries".to_string())))
    }

    /// The client for [`crate::download::download_artifact_from_url`]: it GETs a
    /// server-issued **signed** URL that must *not* carry the `Authorization: License
    /// <key>` header [`Self::execute_once`] attaches, and it has a connect timeout and an
    /// idle (per-read) timeout but no total deadline. Same TLS backend as the API client.
    pub(crate) fn download_client(&self) -> &Client {
        &self.download_client
    }

    /// A single HTTP attempt — no retry logic here at all.
    async fn execute_once(&self, spec: &RequestSpec) -> Result<HttpResponse, AuthvonError> {
        let method = match spec.method {
            HttpMethod::Get => reqwest::Method::GET,
            HttpMethod::Post => reqwest::Method::POST,
            HttpMethod::Delete => reqwest::Method::DELETE,
        };
        let url = format!("{}{}", self.base_url, spec.path);

        let mut builder = self
            .client
            .request(method, &url)
            .header("Authorization", format!("License {}", self.license_key))
            .header("Content-Type", "application/json");

        if !spec.query.is_empty() {
            builder = builder.query(&spec.query);
        }
        if let Some(body) = &spec.body {
            // `RequestSpec::body` is always plain data assembled by
            // `authvon_core::request`'s builders (see that module's
            // `to_value` doc comment) — serialization is infallible.
            let body_bytes = serde_json::to_vec(body)
                .expect("RequestSpec body is plain data and always serializes");
            builder = builder.body(body_bytes);
        }

        let response = builder
            .send()
            .await
            .map_err(|err| AuthvonError::Network(err.to_string()))?;

        let status = response.status().as_u16();
        let server_date = response
            .headers()
            .get(reqwest::header::DATE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let body = response
            .text()
            .await
            .map_err(|err| AuthvonError::Network(err.to_string()))?;

        Ok(HttpResponse {
            status,
            body,
            server_date,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_retry_on_5xx_status() {
        assert!(should_retry(TransportOutcome::Status(500)));
        assert!(should_retry(TransportOutcome::Status(502)));
        assert!(should_retry(TransportOutcome::Status(599)));
    }

    #[test]
    fn should_not_retry_on_non_5xx_status() {
        assert!(!should_retry(TransportOutcome::Status(200)));
        assert!(!should_retry(TransportOutcome::Status(400)));
        assert!(!should_retry(TransportOutcome::Status(404)));
        assert!(!should_retry(TransportOutcome::Status(499)));
    }

    #[test]
    fn should_retry_on_network_error() {
        assert!(should_retry(TransportOutcome::NetworkError));
    }

    #[test]
    fn backoff_delay_is_exponential_matching_http_ts() {
        // Mirrors the TypeScript SDK's `delay(2 ** attempt * 1000)`.
        assert_eq!(backoff_delay(0), Duration::from_millis(1000));
        assert_eq!(backoff_delay(1), Duration::from_millis(2000));
        assert_eq!(backoff_delay(2), Duration::from_millis(4000));
        assert_eq!(backoff_delay(3), Duration::from_millis(8000));
    }

    #[test]
    fn https_base_url_is_accepted() {
        assert!(ensure_https_or_loopback("https://licenses.example.com").is_ok());
        assert!(ensure_https_or_loopback("https://licenses.example.com/").is_ok());
    }

    #[test]
    fn plain_http_to_a_non_loopback_host_is_rejected() {
        let err = ensure_https_or_loopback("http://evil.com").unwrap_err();
        match err {
            AuthvonError::License { code, message, .. } => {
                assert_eq!(code, "INSECURE_ENDPOINT");
                assert!(message.contains("https://"));
            }
            other => panic!("expected INSECURE_ENDPOINT, got {other:?}"),
        }
    }

    #[test]
    fn plain_http_to_loopback_is_allowed_for_local_dev() {
        assert!(ensure_https_or_loopback("http://127.0.0.1:9599").is_ok());
        assert!(ensure_https_or_loopback("http://localhost:9599").is_ok());
        assert!(ensure_https_or_loopback("http://localhost").is_ok());
    }

    #[test]
    fn non_http_scheme_is_rejected() {
        assert!(ensure_https_or_loopback("ftp://example.com").is_err());
        assert!(ensure_https_or_loopback("not-a-url-at-all").is_err());
    }

    #[test]
    fn http_transport_new_rejects_non_loopback_http() {
        let err = HttpTransport::new("http://evil.com", "lic_test", crate::config::DEFAULT_TIMEOUT).unwrap_err();
        assert!(matches!(err, AuthvonError::License { ref code, .. } if code == "INSECURE_ENDPOINT"));
    }

    #[test]
    fn http_transport_new_accepts_loopback_http() {
        let transport =
            HttpTransport::new("http://127.0.0.1:9599", "lic_test", crate::config::DEFAULT_TIMEOUT).unwrap();
        assert_eq!(transport.base_url, "http://127.0.0.1:9599");
    }

    #[test]
    fn http_transport_new_accepts_https() {
        let transport =
            HttpTransport::new("https://licenses.example.com/", "lic_test", crate::config::DEFAULT_TIMEOUT)
                .unwrap();
        // Trailing slash trimmed so `base_url + spec.path` doesn't double up.
        assert_eq!(transport.base_url, "https://licenses.example.com");
    }
}
