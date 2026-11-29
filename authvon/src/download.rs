//! Artifact update-check + streaming signed-URL download.
//!
//! - [`parse_nullable_artifact_response`]: `GET /v1/products/:id/artifacts/latest`, where a
//!   `success: true` envelope with `data: null` is the valid "no update" answer (the generic
//!   `authvon_core::parse_api_response` would reject it as malformed).
//! - [`download_artifact_from_url`]: a plain GET of the server-issued signed URL, streamed to
//!   disk chunk by chunk with an incremental SHA-256 and `Range`-based resume.
//!
//! **Same semantics as the TypeScript SDK** (its download module): the body is streamed (never buffered whole), progress is reported per chunk
//! as (bytes of the file so far, total), the destination folder is created, a failure mid-stream
//! leaves the partial file in place so a later `resume` continues it, and only a SHA-256 mismatch
//! deletes the file. The same error codes are used for the same failures.
//!
//! **No total deadline.** The download uses
//! [`crate::transport::HttpTransport::download_client`], which bounds connecting and each read by
//! the configured timeout but not the whole transfer; the TypeScript SDK aborts on the same idle
//! timeout.
//!
//! **Signed URL, not the SDK's own base URL.** The `download_url` can be any `https://` host
//! (a CDN, object storage, …) or, on a local test server, the loopback `LocalAdapter`
//! route. It is a bearer capability in itself (time-limited, HMAC-signed), so it must **not**
//! carry the `Authorization: License <key>` header, and the transport's HTTPS-or-loopback rule
//! for the SDK's own `base_url` does not apply — see [`ensure_http_or_https_scheme`].

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use authvon_core::wire::{ApiResponse, DownloadUrl, LatestArtifactResult};
use authvon_core::{parse_api_response, AuthvonError};
use futures_util::StreamExt;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Chunk size used both for reading an existing partial file to seed the
/// resume hash ([`seed_hasher_from_file`]) and (implicitly, via whatever
/// size `reqwest` hands back per polled chunk) for writing the downloaded
/// body — bounds memory to a small, fixed window regardless of file size.
const CHUNK_SIZE: usize = 64 * 1024;

/// Progress callback for [`DownloadOptions::on_progress`]: `(downloaded_bytes,
/// total_bytes)`.
pub type DownloadProgress = Arc<dyn Fn(u64, u64) + Send + Sync>;

/// Input to [`crate::client::AuthvonClient::download_artifact`] — the same fields as
/// the TypeScript SDK's `DownloadOptions`.
#[derive(Clone)]
pub struct DownloadOptions {
    /// Where to write the artifact. Parent directories are created if they
    /// don't already exist.
    pub dest_path: PathBuf,
    /// If `true` and a partial file already exists at `dest_path` shorter
    /// than the artifact's full size, resumes via `Range: bytes=<len>-`
    /// instead of re-downloading from scratch. Mirrors the TypeScript SDK's
    /// `downloadArtifact`'s `options.resume` + `stat()` check.
    pub resume: bool,
    /// Called as bytes arrive with `(downloaded_bytes, total_bytes)`: the size of the
    /// file on disk so far (a resumed prefix included) and the artifact's full size.
    /// The last call reports `(total, total)`. Same meaning as the TypeScript SDK's
    /// `onProgress`.
    pub on_progress: Option<DownloadProgress>,
}

impl std::fmt::Debug for DownloadOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DownloadOptions")
            .field("dest_path", &self.dest_path)
            .field("resume", &self.resume)
            .field("on_progress", &self.on_progress.as_ref().map(|_| "Fn(u64, u64)"))
            .finish()
    }
}

impl DownloadOptions {
    /// Convenience constructor: a fresh (non-resuming) download to
    /// `dest_path`.
    pub fn new(dest_path: impl Into<PathBuf>) -> Self {
        Self {
            dest_path: dest_path.into(),
            resume: false,
            on_progress: None,
        }
    }
}

/// Result of a completed, hash-verified download — the same fields, with the same
/// meanings, as the TypeScript SDK's `DownloadResult`.
#[derive(Debug, Clone, PartialEq)]
pub struct DownloadResult {
    /// The path the artifact was written to — always `options.dest_path`.
    pub dest_path: PathBuf,
    /// Bytes written by this call. After a resumed download this excludes the
    /// bytes that were already on disk; the whole file is `artifact.size_bytes`.
    pub bytes_written: u64,
    /// The lowercase-hex SHA-256 of the full file on disk — verified equal
    /// to the server's [`DownloadUrl::sha256`] before this function returns
    /// `Ok`.
    pub sha256: String,
    /// Whether this download resumed a pre-existing partial file (`true`)
    /// or started fresh (`false`) — the server may decline a `Range`
    /// request (responding `200` instead of `206`), in which case this is
    /// `false` even though `options.resume` was `true`.
    pub resumed: bool,
    /// The download-url record the server issued for this download (signed URL,
    /// expiry, size, hash, filename, content type, yanked flag).
    pub artifact: DownloadUrl,
}

/// Builds an [`AuthvonError::Download`] — the one variant this module's
/// failures (other than raw network errors, which stay
/// [`AuthvonError::Network`]) are reported as.
fn download_error(code: &str, message: impl Into<String>) -> AuthvonError {
    AuthvonError::Download {
        code: code.to_string(),
        message: message.into(),
        details: None,
    }
}

/// Parses the response of `GET /v1/products/:id/artifacts/latest`, where a
/// `success: true` envelope with `data: null` is the valid "no artifact
/// matches this platform/arch/channel" outcome — see the module docs for why
/// `authvon_core::parse_api_response::<LatestArtifactResult>` alone can't be
/// used directly (it treats *any* `success: true, data: null` as a malformed
/// response, which is the right default for every other `/v1` endpoint but
/// wrong for this one).
///
/// First peeks the envelope generically (`ApiResponse<Value>`) purely to
/// classify the `success`/`data` combination; a genuine failure envelope
/// (`success: false`) or a "there is a match" envelope both fall through to
/// [`parse_api_response`], so every bit of `authvon-core`'s existing
/// error-code classification (`AuthvonError::License` vs.
/// `AuthvonError::Api`, unparseable-body handling, …) still applies
/// unchanged — this function adds exactly one new case, nothing else.
pub(crate) fn parse_nullable_artifact_response(
    status: u16,
    body: &str,
) -> Result<Option<LatestArtifactResult>, AuthvonError> {
    if let Ok(envelope) = serde_json::from_str::<ApiResponse<Value>>(body) {
        if envelope.success && envelope.data.is_none() {
            return Ok(None);
        }
    }
    parse_api_response::<LatestArtifactResult>(status, body).map(Some)
}

/// Rejects a `download_url` that isn't obviously `http://` or `https://`.
/// Deliberately much looser than
/// [`crate::transport::HttpTransport`]'s `ensure_https_or_loopback`: that
/// check governs the SDK's *own* configured `base_url` (where shipping a
/// license key in plaintext to a non-loopback host is a real risk this SDK
/// controls), whereas a `download_url` is a one-off, time-limited,
/// server-issued signed capability that carries no long-lived secret and
/// may legitimately point at any CDN/object-storage host over `https://`, or
/// the loopback `LocalAdapter` route (`http://127.0.0.1:.../v1/artifacts/_local/...`)
/// on a local test server. This function exists only to catch an
/// obviously-wrong scheme (e.g. a server bug emitting `ftp://` or a relative
/// path) before handing the URL to `reqwest`.
fn ensure_http_or_https_scheme(url: &str) -> Result<(), AuthvonError> {
    if url.starts_with("http://") || url.starts_with("https://") {
        Ok(())
    } else {
        Err(download_error(
            "INVALID_DOWNLOAD_URL",
            format!("download_url must start with http:// or https:// — got {url:?}"),
        ))
    }
}

/// The pure "should this download resume, and from where" decision —
/// factored out of [`download_artifact_from_url`] so it's unit-testable
/// with no I/O or async runtime at all. Mirrors the TypeScript SDK's
/// `downloadArtifact`'s resume check: only resume if `resume` was requested
/// *and* a partial file already exists *and* it's strictly shorter than the
/// artifact's full size (an existing file of size `0` or a file already
/// equal to/larger than `total_size` both start fresh, same as the TS
/// `s.size > 0 && s.size < meta.size_bytes` guard).
#[derive(Debug, Clone, PartialEq, Eq)]
struct ResumePlan {
    /// The `Range` header value to send, if any.
    range_header: Option<String>,
    /// Where a caller should start counting bytes-written from, assuming
    /// the server honors the `Range` request. The *actual* starting offset
    /// used for the real response is decided by [`should_append`], since
    /// the server may decline the range and respond `200` instead of `206`.
    start_offset: u64,
}

fn plan_resume(resume: bool, existing_len: Option<u64>, total_size: u64) -> ResumePlan {
    let no_resume = ResumePlan {
        range_header: None,
        start_offset: 0,
    };
    if !resume {
        return no_resume;
    }
    match existing_len {
        Some(len) if len > 0 && len < total_size => ResumePlan {
            range_header: Some(format!("bytes={len}-")),
            start_offset: len,
        },
        _ => no_resume,
    }
}

/// Whether a completed response should be **appended** to the existing
/// partial file (`true`) or the destination should be **truncated** and
/// started fresh (`false`) — mirrors `streamDownload`'s comment verbatim:
/// "If we asked for a Range and the server returned 200, it doesn't support
/// Range — start over from scratch (truncate). 206 means we got the
/// partial." A pure function of the two facts that decide it, so it's
/// unit-testable without a real HTTP round trip.
fn should_append(range_requested: bool, status: u16) -> bool {
    range_requested && status == 206
}

/// Hex-encodes `bytes` as lowercase hex — hand-rolled (no new dependency),
/// mirroring `authvon_core::fingerprint::compute_fingerprint`'s identical
/// pattern.
fn hex_encode(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // `write!` into a `String` cannot fail.
        write!(hex, "{byte:02x}").expect("hex formatting into a String cannot fail");
    }
    hex
}

/// Seeds `hasher` with the bytes already on disk at `path`, read in fixed
/// [`CHUNK_SIZE`] chunks rather than buffered whole (the TypeScript SDK reads it the
/// same way). Used only when resuming (appending to) an existing partial download.
async fn seed_hasher_from_file(hasher: &mut Sha256, path: &Path) -> Result<(), AuthvonError> {
    let mut file = tokio::fs::File::open(path).await.map_err(|err| {
        download_error(
            "RESUME_READ_FAILED",
            format!("failed to open existing partial download for resume: {err}"),
        )
    })?;
    let mut buf = [0u8; CHUNK_SIZE];
    loop {
        let n = file.read(&mut buf).await.map_err(|err| {
            download_error(
                "RESUME_READ_FAILED",
                format!("failed to read existing partial download for resume: {err}"),
            )
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(())
}

/// Fetches `meta.download_url` (a signed, time-limited capability — see the
/// module docs for why this takes a bare `reqwest::Client` rather than
/// [`crate::transport::HttpTransport`]) and streams it to
/// `options.dest_path`, verifying the full file's SHA-256 against
/// `meta.sha256` before returning `Ok`. On a hash mismatch, best-effort
/// deletes the file it just wrote and returns
/// `AuthvonError::Download { code: "SHA256_MISMATCH", .. }`.
///
/// Never buffers more than one response chunk (or, when seeding a resume
/// hash, one [`CHUNK_SIZE`] read) in memory at a time — see
/// [`seed_hasher_from_file`] and this function's own streaming loop below.
pub(crate) async fn download_artifact_from_url(
    client: &reqwest::Client,
    meta: DownloadUrl,
    options: DownloadOptions,
) -> Result<DownloadResult, AuthvonError> {
    ensure_http_or_https_scheme(&meta.download_url)?;

    let total_size = meta.size_bytes.max(0) as u64;
    let existing_len = if options.resume {
        tokio::fs::metadata(&options.dest_path)
            .await
            .ok()
            .map(|metadata| metadata.len())
    } else {
        None
    };
    let plan = plan_resume(options.resume, existing_len, total_size);

    let mut request = client.get(&meta.download_url);
    if let Some(range) = &plan.range_header {
        request = request.header(reqwest::header::RANGE, range.clone());
    }
    let response = request
        .send()
        .await
        .map_err(|err| AuthvonError::Network(err.to_string()))?;

    let status = response.status().as_u16();
    if !response.status().is_success() {
        return Err(download_error(
            "HTTP_ERROR",
            format!("Download failed with HTTP {status}"),
        ));
    }

    let append = should_append(plan.range_header.is_some(), status);
    let start_offset = if append { plan.start_offset } else { 0 };

    if let Some(parent) = options.dest_path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await.map_err(|err| {
                download_error(
                    "IO_ERROR",
                    format!("failed to create destination directory: {err}"),
                )
            })?;
        }
    }

    let mut hasher = Sha256::new();
    if append {
        seed_hasher_from_file(&mut hasher, &options.dest_path).await?;
    }

    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .append(append)
        .truncate(!append)
        .open(&options.dest_path)
        .await
        .map_err(|err| {
            download_error(
                "IO_ERROR",
                format!("failed to open destination file: {err}"),
            )
        })?;

    let mut downloaded = start_offset;
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(err) => {
                // Keep what arrived: a later `resume` continues from it.
                let _ = file.flush().await;
                return Err(AuthvonError::Network(err.to_string()));
            }
        };
        file.write_all(&chunk).await.map_err(|err| {
            download_error(
                "IO_ERROR",
                format!("failed writing downloaded bytes: {err}"),
            )
        })?;
        hasher.update(&chunk);
        downloaded += chunk.len() as u64;
        if let Some(on_progress) = &options.on_progress {
            // A server that declared no size reports the bytes so far as the total,
            // as the TypeScript SDK does.
            on_progress(downloaded, if total_size > 0 { total_size } else { downloaded });
        }
    }
    file.flush().await.map_err(|err| {
        download_error(
            "IO_ERROR",
            format!("failed flushing downloaded file: {err}"),
        )
    })?;
    drop(file);

    // A body that ended cleanly but short of the artifact's size is a cut connection
    // (hyper already rejects one short of its declared Content-Length): keep the partial
    // file for a resume and never reach the hash verdict, which would delete it.
    if total_size > 0 && downloaded < total_size {
        return Err(AuthvonError::Network(format!(
            "download ended after {downloaded} of {total_size} bytes"
        )));
    }

    let sha256 = hex_encode(&hasher.finalize());
    if sha256 != meta.sha256 {
        let _ = tokio::fs::remove_file(&options.dest_path).await;
        return Err(download_error(
            "SHA256_MISMATCH",
            format!("SHA-256 mismatch: expected {}, got {sha256}", meta.sha256),
        ));
    }

    Ok(DownloadResult {
        dest_path: options.dest_path,
        bytes_written: downloaded - start_offset,
        sha256,
        resumed: append,
        artifact: meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── plan_resume ─────────────────────────────────────────────────────

    #[test]
    fn plan_resume_no_resume_requested_starts_fresh() {
        let plan = plan_resume(false, Some(1000), 5000);
        assert_eq!(plan.range_header, None);
        assert_eq!(plan.start_offset, 0);
    }

    #[test]
    fn plan_resume_no_existing_file_starts_fresh() {
        let plan = plan_resume(true, None, 5000);
        assert_eq!(plan.range_header, None);
        assert_eq!(plan.start_offset, 0);
    }

    #[test]
    fn plan_resume_empty_existing_file_starts_fresh() {
        let plan = plan_resume(true, Some(0), 5000);
        assert_eq!(plan.range_header, None);
        assert_eq!(plan.start_offset, 0);
    }

    #[test]
    fn plan_resume_existing_file_already_complete_starts_fresh() {
        // Existing file >= total size: nothing left to resume.
        assert_eq!(plan_resume(true, Some(5000), 5000).range_header, None);
        assert_eq!(plan_resume(true, Some(6000), 5000).range_header, None);
    }

    #[test]
    fn plan_resume_partial_existing_file_builds_range_header() {
        let plan = plan_resume(true, Some(1234), 5000);
        assert_eq!(plan.range_header, Some("bytes=1234-".to_string()));
        assert_eq!(plan.start_offset, 1234);
    }

    // ── should_append ───────────────────────────────────────────────────

    #[test]
    fn should_append_when_range_requested_and_server_honors_it() {
        assert!(should_append(true, 206));
    }

    #[test]
    fn should_not_append_when_range_requested_but_server_ignores_it() {
        // Server doesn't support Range — responds 200 with the full body.
        assert!(!should_append(true, 200));
    }

    #[test]
    fn should_not_append_when_no_range_was_requested() {
        assert!(!should_append(false, 200));
        // Even a (bizarre) 206 with no Range request shouldn't append.
        assert!(!should_append(false, 206));
    }

    // ── hex_encode / incremental SHA-256 streaming correctness ─────────

    #[test]
    fn hex_encode_matches_known_vector() {
        // SHA-256 of the empty string — a well-known test vector.
        let mut hasher = Sha256::new();
        hasher.update(b"");
        assert_eq!(
            hex_encode(&hasher.finalize()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn incremental_hashing_matches_one_shot_hashing() {
        let data = b"the quick brown fox jumps over the lazy dog".repeat(1000);

        // One-shot: a single `update` call over the whole buffer.
        let mut one_shot = Sha256::new();
        one_shot.update(&data);
        let one_shot_hex = hex_encode(&one_shot.finalize());

        // Incremental: the same bytes fed in fixed-size chunks, exactly as
        // `download_artifact_from_url`'s streaming loop and
        // `seed_hasher_from_file` do.
        let mut incremental = Sha256::new();
        for chunk in data.chunks(CHUNK_SIZE) {
            incremental.update(chunk);
        }
        let incremental_hex = hex_encode(&incremental.finalize());

        assert_eq!(one_shot_hex, incremental_hex);
    }

    #[test]
    fn a_mismatched_hash_is_detected() {
        let mut hasher = Sha256::new();
        hasher.update(b"actual content");
        let actual_sha256 = hex_encode(&hasher.finalize());

        let claimed_sha256 = "0".repeat(64);
        assert_ne!(actual_sha256, claimed_sha256);
    }

    // ── seed_hasher_from_file (chunked read seeds the same hash as a
    //    one-shot hash of the same on-disk bytes; real temp file, no
    //    network) ──────────────────────────────────────────────────────

    #[tokio::test]
    async fn seed_hasher_from_file_matches_one_shot_hash_of_the_same_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("partial.bin");
        // Larger than CHUNK_SIZE so the chunked read loop actually loops
        // more than once.
        let existing: Vec<u8> = (0..(CHUNK_SIZE * 3 + 17))
            .map(|i| (i % 256) as u8)
            .collect();
        tokio::fs::write(&path, &existing).await.expect("write");

        let mut seeded = Sha256::new();
        seed_hasher_from_file(&mut seeded, &path)
            .await
            .expect("seed_hasher_from_file should succeed");
        let seeded_hex = hex_encode(&seeded.finalize());

        let mut one_shot = Sha256::new();
        one_shot.update(&existing);
        let one_shot_hex = hex_encode(&one_shot.finalize());

        assert_eq!(seeded_hex, one_shot_hex);
    }

    // ── parse_nullable_artifact_response ────────────────────────────────

    #[test]
    fn no_matching_artifact_parses_to_none() {
        let body = r#"{"success":true,"data":null}"#;
        let result = parse_nullable_artifact_response(200, body).expect("should not error");
        assert_eq!(result, None);
    }

    #[test]
    fn a_matching_artifact_parses_to_some() {
        let body = r#"{
            "success": true,
            "data": {
                "artifact": {
                    "id": "art_1",
                    "productId": "prod_1",
                    "version": "1.2.3",
                    "versionSortable": "00001.00002.00003",
                    "platform": "linux",
                    "arch": "x64",
                    "channel": "stable",
                    "status": "published",
                    "yanked": false,
                    "publishedAt": "2026-07-01T00:00:00.000Z",
                    "isSecurityUpdate": false,
                    "sha256": "deadbeef",
                    "sizeBytes": 4096
                },
                "updateAvailable": true
            }
        }"#;
        let result = parse_nullable_artifact_response(200, body)
            .expect("should not error")
            .expect("should be Some");
        assert!(result.update_available);
        assert_eq!(result.artifact.id, "art_1");
        assert_eq!(result.artifact.sha256, "deadbeef");
    }

    #[test]
    fn a_failure_envelope_still_propagates_as_an_error() {
        let body = r#"{"success":false,"error":{"code":"NOT_FOUND","message":"no such product"}}"#;
        let err = parse_nullable_artifact_response(404, body).unwrap_err();
        match err {
            AuthvonError::Api { code, status, .. } => {
                assert_eq!(code, "NOT_FOUND");
                assert_eq!(status, 404);
            }
            other => panic!("expected AuthvonError::Api, got {other:?}"),
        }
    }

    // ── ensure_http_or_https_scheme ─────────────────────────────────────

    #[test]
    fn http_and_https_schemes_are_accepted() {
        assert!(ensure_http_or_https_scheme("https://cdn.example.com/a.bin").is_ok());
        assert!(
            ensure_http_or_https_scheme("http://127.0.0.1:9599/v1/artifacts/_local/tok").is_ok()
        );
    }

    #[test]
    fn other_schemes_are_rejected() {
        assert!(ensure_http_or_https_scheme("ftp://example.com/a.bin").is_err());
        assert!(ensure_http_or_https_scheme("not-a-url-at-all").is_err());
    }
}
