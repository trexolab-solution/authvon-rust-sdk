//! End-to-end integration coverage for
//! [`AuthvonClient::check_for_update`] and [`AuthvonClient::download_artifact`]
//! over real loopback sockets.
//!
//! This is the OPTIONAL piece called out in the task brief ("if feasible
//! without heavy setup") — the mandatory gate is `src/download.rs`'s own
//! unit tests (pure `plan_resume`/`should_append`/hex-encoding/hashing
//! logic, plus a real-temp-file `seed_hasher_from_file` test). Those cover
//! every piece of *logic* in isolation; what they can't prove is that the
//! pieces are wired together correctly against a real `reqwest` HTTP round
//! trip — that's what this file adds.
//!
//! `download_artifact_from_url` and `parse_nullable_artifact_response` are
//! both `pub(crate)`, so — unlike `src/download.rs`'s own `#[cfg(test)]`
//! module — this integration test file (compiled as a separate crate that
//! only sees `authvon`'s public API, same as every other `tests/t7_1*.rs`
//! file in this crate) can only reach them indirectly, through the public
//! [`AuthvonClient::download_artifact`] / [`AuthvonClient::check_for_update`]
//! methods. That means each test below needs a tiny fake HTTP server: one
//! for the license-authed `POST /v1/artifacts/:id/download-url` /
//! `GET /v1/products/:id/artifacts/latest` calls `AuthvonClient` makes via
//! the SDK's internal HTTP transport, and (for the download tests) a second,
//! separate server standing in for the *signed* download URL — deliberately
//! a different port, not just a different path on the same listener, so
//! there's no ambiguity from `reqwest`'s HTTP/1.1 keep-alive connection
//! pooling reusing a socket across the two logically-distinct requests.
//!
//! No mocking crate is added for this — `tokio::net::TcpListener` plus a
//! hand-rolled (headers-only, `Content-Length`-aware, `Connection: close`)
//! HTTP/1.1 responder is enough for the fixed, single-request-then-close
//! traffic pattern every test here needs.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use authvon::{
    AuthvonClient, CheckUpdateOptions, ClientConfig, DownloadOptions, MemoryAdapter, Storage,
    StorageAdapter,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct EmptyProbe;
impl authvon::HostProbe for EmptyProbe {
    fn read(&self) -> authvon::HostFacts {
        authvon::HostFacts::default()
    }
}


// ── tiny hand-rolled loopback HTTP/1.1 responder ───────────────────────────

/// Reads one full HTTP/1.1 request (headers, plus any `Content-Length` body)
/// off `socket` and returns it as a lossy-UTF8 string — enough for a test
/// handler to inspect a header (e.g. `Range:`) without a real HTTP parser.
async fn read_one_http_request(socket: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = socket.read(&mut chunk).await.expect("read request headers");
        assert!(n > 0, "peer closed before sending a full request");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_length: usize = header_text
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().to_string())
        })
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    while buf.len() < header_end + content_length {
        let n = socket.read(&mut chunk).await.expect("read request body");
        assert!(n > 0, "peer closed before sending the full request body");
        buf.extend_from_slice(&chunk[..n]);
    }

    String::from_utf8_lossy(&buf).into_owned()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Binds a loopback listener, accepts exactly one connection, reads the
/// request off it, hands the request text to `respond` for a raw HTTP
/// response (status line + headers + body, as bytes), writes that response,
/// then closes the connection. Returns the address to connect to.
async fn spawn_single_response<F>(respond: F) -> SocketAddr
where
    F: FnOnce(&str) -> Vec<u8> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept one connection");
        let request = read_one_http_request(&mut socket).await;
        let response = respond(&request);
        let _ = socket.write_all(&response).await;
        let _ = socket.shutdown().await;
    });
    addr
}

fn json_response(body: String) -> Vec<u8> {
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut out = headers.into_bytes();
    out.extend_from_slice(body.as_bytes());
    out
}

fn full_blob_response(body: &[u8]) -> Vec<u8> {
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut out = headers.into_bytes();
    out.extend_from_slice(body);
    out
}

/// A blob-GET handler that honors a `Range: bytes=<start>-` request header
/// (responding `206` + `Content-Range`) and otherwise serves the full body
/// with `200`.
fn range_aware_blob_handler(full_body: Vec<u8>) -> impl FnOnce(&str) -> Vec<u8> {
    move |request: &str| {
        let range_start: Option<usize> = request
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("range:")
                    .map(|v| v.trim().to_string())
            })
            .and_then(|range_value| {
                range_value
                    .trim_start_matches("bytes=")
                    .trim_end_matches('-')
                    .parse()
                    .ok()
            });

        match range_start {
            Some(start) if start < full_body.len() => {
                let slice = &full_body[start..];
                let headers = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    start,
                    full_body.len() - 1,
                    full_body.len(),
                    slice.len()
                );
                let mut out = headers.into_bytes();
                out.extend_from_slice(slice);
                out
            }
            _ => full_blob_response(&full_body),
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(hex, "{byte:02x}").expect("hex formatting into a String cannot fail");
    }
    hex
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(&hasher.finalize())
}

fn deterministic_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn test_client(base_url: &str) -> AuthvonClient {
    let config =
        ClientConfig::new(base_url, "lic_test_key")
            .with_device_probe(std::sync::Arc::new(EmptyProbe))
            .with_storage(Storage::Memory);
    AuthvonClient::new(config).expect("client construction should succeed for a loopback base_url")
}

/// A client whose product id is already cached, so `check_for_update` sends
/// only the update request (the product id otherwise comes from `/licenses/me`).
async fn test_client_with_product(base_url: &str) -> AuthvonClient {
    let storage = MemoryAdapter::new();
    storage.set("product-id", "prod_1").await.expect("seed product id");
    let config = ClientConfig::new(base_url, "lic_test_key")
        .with_device_probe(std::sync::Arc::new(EmptyProbe))
        .with_encrypt_cache(false)
        .with_storage(Storage::Custom(Box::new(storage)));
    AuthvonClient::new(config).expect("client construction should succeed for a loopback base_url")
}

fn download_url_json(download_url: &str, sha256: &str, size_bytes: usize) -> String {
    format!(
        r#"{{"success":true,"data":{{"download_url":"{download_url}","expires_at":"2099-01-01T00:00:00.000Z","size_bytes":{size_bytes},"sha256":"{sha256}","yanked":false}}}}"#
    )
}

// ── download_artifact: fresh download ──────────────────────────────────────

#[tokio::test]
async fn download_artifact_streams_and_verifies_sha256_end_to_end() {
    let full_body = deterministic_bytes(200_000);
    let expected_sha256 = sha256_hex(&full_body);

    let blob_body = full_body.clone();
    let blob_addr =
        spawn_single_response(move |_request: &str| full_blob_response(&blob_body)).await;
    let download_url = format!("http://{blob_addr}/blob");
    let post_addr = spawn_single_response({
        let download_url = download_url.clone();
        let expected_sha256 = expected_sha256.clone();
        move |_request: &str| {
            json_response(download_url_json(
                &download_url,
                &expected_sha256,
                full_body.len(),
            ))
        }
    })
    .await;

    let client = test_client(&format!("http://{post_addr}"));
    let dir = tempfile::tempdir().expect("tempdir");
    let dest_path = dir.path().join("artifact.bin");

    let progress = Arc::new(Mutex::new(Vec::<(u64, u64)>::new()));
    let mut options = DownloadOptions::new(&dest_path);
    options.on_progress = Some(Arc::new({
        let progress = Arc::clone(&progress);
        move |done, total| progress.lock().unwrap().push((done, total))
    }));
    let result = client
        .download_artifact("art_1", options)
        .await
        .expect("download_artifact should succeed against a well-behaved fake server");

    assert_eq!(result.dest_path, dest_path);
    assert_eq!(result.bytes_written, 200_000);
    assert_eq!(result.sha256, expected_sha256);
    assert!(!result.resumed);
    // The download-url record the SDK received, as in the TypeScript SDK.
    assert_eq!(result.artifact.sha256, expected_sha256);
    assert_eq!(result.artifact.size_bytes, 200_000);
    assert!(result.artifact.download_url.ends_with("/blob"));

    // Progress: (bytes of the file so far, total), increasing, ending at the total.
    let calls = progress.lock().unwrap().clone();
    assert!(!calls.is_empty(), "on_progress must be called");
    assert!(calls.windows(2).all(|w| w[0].0 < w[1].0), "{calls:?}");
    assert!(calls.iter().all(|&(_, total)| total == 200_000));
    assert_eq!(*calls.last().unwrap(), (200_000, 200_000));

    let on_disk = tokio::fs::read(&dest_path)
        .await
        .expect("read downloaded file");
    assert_eq!(on_disk, deterministic_bytes(200_000));
}

// ── download_artifact: resume via Range ────────────────────────────────────

#[tokio::test]
async fn download_artifact_resumes_a_partial_file_via_range() {
    let full_body = deterministic_bytes(200_000);
    let expected_sha256 = sha256_hex(&full_body);
    let existing_len = 50_000usize;

    let blob_addr = spawn_single_response(range_aware_blob_handler(full_body.clone())).await;
    let download_url = format!("http://{blob_addr}/blob");
    let post_addr = spawn_single_response({
        let download_url = download_url.clone();
        let expected_sha256 = expected_sha256.clone();
        let total_len = full_body.len();
        move |_request: &str| {
            json_response(download_url_json(
                &download_url,
                &expected_sha256,
                total_len,
            ))
        }
    })
    .await;

    let client = test_client(&format!("http://{post_addr}"));
    let dir = tempfile::tempdir().expect("tempdir");
    let dest_path = dir.path().join("artifact.bin");
    tokio::fs::write(&dest_path, &full_body[..existing_len])
        .await
        .expect("seed a partial existing file");

    let progress = Arc::new(Mutex::new(Vec::<(u64, u64)>::new()));
    let mut options = DownloadOptions::new(&dest_path);
    options.resume = true;
    options.on_progress = Some(Arc::new({
        let progress = Arc::clone(&progress);
        move |done, total| progress.lock().unwrap().push((done, total))
    }));

    let result = client
        .download_artifact("art_1", options)
        .await
        .expect("resumed download_artifact should succeed");

    assert!(
        result.resumed,
        "server honored Range with 206 — expected resumed=true"
    );
    // Bytes written by THIS call, not the whole file.
    assert_eq!(result.bytes_written, (full_body.len() - existing_len) as u64);
    assert_eq!(result.sha256, expected_sha256);
    // Progress counts the bytes already on disk, so it reaches the total.
    let calls = progress.lock().unwrap().clone();
    assert!(calls[0].0 > existing_len as u64, "{calls:?}");
    assert_eq!(*calls.last().unwrap(), (full_body.len() as u64, full_body.len() as u64));

    let on_disk = tokio::fs::read(&dest_path)
        .await
        .expect("read resumed file");
    assert_eq!(on_disk, full_body);
}

// ── download_artifact: SHA-256 mismatch ────────────────────────────────────

#[tokio::test]
async fn download_artifact_detects_a_sha256_mismatch_and_deletes_the_corrupt_file() {
    let full_body = deterministic_bytes(10_000);
    let wrong_sha256 = "0".repeat(64);

    let blob_body = full_body.clone();
    let blob_addr =
        spawn_single_response(move |_request: &str| full_blob_response(&blob_body)).await;
    let download_url = format!("http://{blob_addr}/blob");
    let post_addr = spawn_single_response({
        let download_url = download_url.clone();
        move |_request: &str| {
            json_response(download_url_json(
                &download_url,
                &wrong_sha256,
                full_body.len(),
            ))
        }
    })
    .await;

    let client = test_client(&format!("http://{post_addr}"));
    let dir = tempfile::tempdir().expect("tempdir");
    let dest_path = dir.path().join("artifact.bin");

    let err = client
        .download_artifact("art_1", DownloadOptions::new(&dest_path))
        .await
        .expect_err("a SHA-256 mismatch should be reported as an error");

    match err {
        authvon::AuthvonError::Download { code, .. } => {
            assert_eq!(code, "SHA256_MISMATCH");
        }
        other => panic!("expected AuthvonError::Download(SHA256_MISMATCH), got {other:?}"),
    }

    assert!(
        tokio::fs::metadata(&dest_path).await.is_err(),
        "the corrupt file should have been deleted"
    );
}

// ── check_for_update ────────────────────────────────────────────────────────

#[tokio::test]
async fn check_for_update_end_to_end_returns_none_for_no_matching_artifact() {
    let addr = spawn_single_response(|_request: &str| {
        json_response(r#"{"success":true,"data":null}"#.to_string())
    })
    .await;
    let client = test_client_with_product(&format!("http://{addr}")).await;

    let result = client
        .check_for_update(CheckUpdateOptions {
            platform: "linux".into(),
            arch: "x64".into(),
            ..Default::default()
        })
        .await
        .expect("should not error for a null (no match) response");

    assert_eq!(result, None);
}

#[tokio::test]
async fn check_for_update_end_to_end_returns_some_for_a_matching_artifact() {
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
    }"#
    .to_string();
    let addr = spawn_single_response(move |_request: &str| json_response(body)).await;
    let client = test_client_with_product(&format!("http://{addr}")).await;

    let result = client
        .check_for_update(CheckUpdateOptions {
            platform: "linux".into(),
            arch: "x64".into(),
            channel: Some("stable".into()),
            current_version: Some("1.0.0".into()),
        })
        .await
        .expect("should not error for a matching artifact")
        .expect("should be Some");

    assert!(result.update_available);
    assert_eq!(result.artifact.id, "art_1");
}

/// Accepts connections until the test ends, recording each request line's path
/// and answering `/v1/licenses/me` with a licence summary and anything else with
/// `{"success":true,"data":null}`.
async fn spawn_recording_server() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("local_addr");
    let paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let recorded = Arc::clone(&paths);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { return };
            let request = read_one_http_request(&mut socket).await;
            let path = request
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("")
                .to_string();
            let body = if path == "/v1/licenses/me" {
                r#"{"success":true,"data":{"id":"lic_1","licenseKey":"lic_test_key","productId":"prod_1","policyId":"pol_1","customerExternalId":"user_1","status":"active","fingerprint":"abc"}}"#
            } else {
                r#"{"success":true,"data":null}"#
            };
            recorded.lock().unwrap().push(path);
            let _ = socket.write_all(&json_response(body.to_string())).await;
            let _ = socket.shutdown().await;
        }
    });
    (addr, paths)
}

#[tokio::test]
async fn check_for_update_reads_licenses_me_once_then_uses_the_cached_product_id() {
    let (addr, paths) = spawn_recording_server().await;
    let client = test_client(&format!("http://{addr}"));
    let options = || CheckUpdateOptions {
        platform: "linux".into(),
        arch: "x64".into(),
        ..Default::default()
    };

    client.check_for_update(options()).await.expect("first check");
    let me_calls = |paths: &[String]| paths.iter().filter(|p| *p == "/v1/licenses/me").count();
    let first: Vec<String> = paths.lock().unwrap().clone();
    assert_eq!(me_calls(&first), 1, "the first check resolves the product id once: {first:?}");
    assert!(first.last().unwrap().starts_with("/v1/products/prod_1/artifacts/latest?"));

    client.check_for_update(options()).await.expect("second check");
    let all: Vec<String> = paths.lock().unwrap().clone();
    let second = &all[first.len()..];
    assert_eq!(me_calls(second), 0, "the second check uses the cached product id: {second:?}");
    assert_eq!(second.len(), 1);
}

// ── /v1/licenses/me of the wrong shape ─────────────────────────────────────

#[tokio::test]
async fn a_licenses_me_body_of_the_wrong_shape_is_unexpected_response() {
    // `success: true` but no usable licence summary: the same code as the TypeScript SDK.
    let addr = spawn_single_response(|_request: &str| {
        json_response(r#"{"success":true,"data":{"unexpected":true}}"#.to_string())
    })
    .await;
    let client = test_client(&format!("http://{addr}"));
    match client.ensure_license_id().await {
        Err(authvon::AuthvonError::License { code, .. }) => assert_eq!(code, "UNEXPECTED_RESPONSE"),
        other => panic!("expected UNEXPECTED_RESPONSE, got {other:?}"),
    }
}

// ── slow, stalled and interrupted downloads ─────────────────
//
// A download has no total deadline: it fails only when no byte arrives for the
// configured timeout. A failure mid-stream keeps the partial file, so a later
// `resume: true` call continues it; only a SHA-256 mismatch deletes it. The
// TypeScript SDK behaves the same (the TypeScript SDK's download tests).

/// Serves one response: `head` (status line + headers), then each chunk after `gap`.
/// With `stall_after = Some(n)`, it stops after `n` chunks and holds the socket open
/// for `stall`; with `close_after = Some(n)`, it closes the socket after `n` chunks.
async fn spawn_chunked_response(
    head: String,
    chunks: Vec<Vec<u8>>,
    gap: Duration,
    stall_after: Option<(usize, Duration)>,
    close_after: Option<usize>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback listener");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept one connection");
        let _ = read_one_http_request(&mut socket).await;
        let _ = socket.write_all(head.as_bytes()).await;
        for (i, chunk) in chunks.iter().enumerate() {
            if close_after == Some(i) {
                let _ = socket.shutdown().await;
                return;
            }
            if let Some((n, stall)) = stall_after {
                if n == i {
                    tokio::time::sleep(stall).await;
                    return;
                }
            }
            if i > 0 {
                tokio::time::sleep(gap).await;
            }
            let _ = socket.write_all(chunk).await;
            let _ = socket.flush().await;
        }
        let _ = socket.shutdown().await;
    });
    addr
}

fn blob_head(len: usize) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n")
}

async fn download_url_stub(download_url: String, sha256: String, size: usize) -> SocketAddr {
    spawn_single_response(move |_request: &str| json_response(download_url_json(&download_url, &sha256, size))).await
}

fn client_with_timeout(base_url: &str, timeout: Duration) -> AuthvonClient {
    let config = ClientConfig::new(base_url, "lic_test_key")
        .with_device_probe(std::sync::Arc::new(EmptyProbe))
        .with_timeout(timeout)
        .with_storage(Storage::Memory);
    AuthvonClient::new(config).expect("client")
}

#[tokio::test]
async fn a_download_longer_than_the_timeout_succeeds_while_bytes_keep_arriving() {
    let body = deterministic_bytes(40_000);
    let chunks: Vec<Vec<u8>> = body.chunks(10_000).map(<[u8]>::to_vec).collect();
    // Four chunks 400 ms apart: ~1.2 s in total against a 700 ms timeout.
    let blob = spawn_chunked_response(blob_head(body.len()), chunks, Duration::from_millis(400), None, None).await;
    let api = download_url_stub(format!("http://{blob}/blob"), sha256_hex(&body), body.len()).await;
    let client = client_with_timeout(&format!("http://{api}"), Duration::from_millis(700));
    let dir = tempfile::tempdir().expect("tempdir");
    let dest = dir.path().join("slow.bin");

    let progress = Arc::new(Mutex::new(Vec::<(u64, u64)>::new()));
    let mut options = DownloadOptions::new(&dest);
    options.on_progress = Some(Arc::new({
        let progress = Arc::clone(&progress);
        move |done, total| progress.lock().unwrap().push((done, total))
    }));
    let started = std::time::Instant::now();
    let result = client.download_artifact("art_1", options).await.expect("a slow but live download succeeds");
    assert!(started.elapsed() > Duration::from_millis(700), "the test must outlast the timeout");
    assert_eq!(result.bytes_written, 40_000);
    // Progress is reported as chunks arrive, not once at the end.
    assert!(progress.lock().unwrap().len() >= 4, "{:?}", progress.lock().unwrap());
}

#[tokio::test]
async fn a_stalled_download_fails_as_a_network_error_and_keeps_the_partial_file() {
    let body = deterministic_bytes(20_000);
    let chunks: Vec<Vec<u8>> = body.chunks(10_000).map(<[u8]>::to_vec).collect();
    let blob = spawn_chunked_response(
        blob_head(body.len()),
        chunks,
        Duration::from_millis(10),
        Some((1, Duration::from_secs(3))),
        None,
    )
    .await;
    let api = download_url_stub(format!("http://{blob}/blob"), sha256_hex(&body), body.len()).await;
    let client = client_with_timeout(&format!("http://{api}"), Duration::from_millis(400));
    let dir = tempfile::tempdir().expect("tempdir");
    let dest = dir.path().join("stalled.bin");

    match client.download_artifact("art_1", DownloadOptions::new(&dest)).await {
        Err(authvon::AuthvonError::Network(_)) => {}
        other => panic!("expected a network error, got {other:?}"),
    }
    let on_disk = tokio::fs::read(&dest).await.expect("the partial file is kept");
    assert_eq!(on_disk, body[..10_000].to_vec());
}

#[tokio::test]
async fn an_interrupted_download_keeps_the_partial_file_and_a_later_call_resumes_it() {
    let body = deterministic_bytes(30_000);
    let sha = sha256_hex(&body);
    let chunks: Vec<Vec<u8>> = body.chunks(10_000).map(<[u8]>::to_vec).collect();
    // The connection closes after the first chunk, short of the declared length.
    let blob = spawn_chunked_response(blob_head(body.len()), chunks, Duration::from_millis(10), None, Some(1)).await;
    let api = download_url_stub(format!("http://{blob}/blob"), sha.clone(), body.len()).await;
    let client = test_client(&format!("http://{api}"));
    let dir = tempfile::tempdir().expect("tempdir");
    let dest = dir.path().join("interrupted.bin");

    match client.download_artifact("art_1", DownloadOptions::new(&dest)).await {
        Err(authvon::AuthvonError::Network(_)) => {}
        other => panic!("expected a network error, got {other:?}"),
    }
    assert_eq!(tokio::fs::read(&dest).await.expect("partial file kept"), body[..10_000].to_vec());

    let blob = spawn_single_response(range_aware_blob_handler(body.clone())).await;
    let api = download_url_stub(format!("http://{blob}/blob"), sha.clone(), body.len()).await;
    let client = test_client(&format!("http://{api}"));
    let mut options = DownloadOptions::new(&dest);
    options.resume = true;
    let result = client.download_artifact("art_1", options).await.expect("the resumed download completes");
    assert!(result.resumed);
    assert_eq!(result.bytes_written, 20_000);
    assert_eq!(result.sha256, sha);
    assert_eq!(tokio::fs::read(&dest).await.unwrap(), body);
}

/// `/v1/licenses/me` answers the TypeScript SDK also reports as `UNEXPECTED_RESPONSE`:
/// a 2xx `success: false`, a body that is not JSON, and an empty licence or product id.
#[tokio::test]
async fn every_unusable_licenses_me_answer_is_unexpected_response() {
    let summary = |id: &str, product: &str| {
        format!(
            r#"{{"success":true,"data":{{"id":"{id}","licenseKey":"K","productId":"{product}","productName":null,"policyId":"p","customerExternalId":"c","customerEmail":null,"status":"active","fingerprint":"f","expiresAt":null,"lastSeenAt":null}}}}"#
        )
    };
    let bodies = [
        r#"{"success":false,"error":{"code":"SOMETHING","message":"no"}}"#.to_string(),
        "not json at all".to_string(),
        summary("", "prod_1"),
        summary("lic_1", ""),
    ];
    for body in bodies {
        let shown = body.clone();
        let addr = spawn_single_response(move |_request: &str| json_response(body)).await;
        let client = test_client(&format!("http://{addr}"));
        match client.ensure_license_id().await {
            Err(authvon::AuthvonError::License { code, .. }) => assert_eq!(code, "UNEXPECTED_RESPONSE", "{shown}"),
            other => panic!("{shown}: expected UNEXPECTED_RESPONSE, got {other:?}"),
        }
    }
}

/// A body that ends cleanly but short — of its declared `Content-Length`, or (with no
/// length declared) of the artifact's `size_bytes` — is a network failure, not a hash
/// mismatch: the partial file is kept for a resume. Same as the TypeScript SDK.
#[tokio::test]
async fn a_short_body_with_a_clean_end_is_a_network_error_and_keeps_the_file() {
    let body = deterministic_bytes(20_000);
    for declared in [true, false] {
        let head = if declared {
            blob_head(body.len())
        } else {
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_string()
        };
        let blob = spawn_chunked_response(head, vec![body[..5_000].to_vec()], Duration::from_millis(1), None, None).await;
        let api = download_url_stub(format!("http://{blob}/blob"), sha256_hex(&body), body.len()).await;
        let client = test_client(&format!("http://{api}"));
        let dir = tempfile::tempdir().expect("tempdir");
        let dest = dir.path().join("short.bin");
        match client.download_artifact("art_1", DownloadOptions::new(&dest)).await {
            Err(authvon::AuthvonError::Network(_)) => {}
            other => panic!("declared={declared}: expected a network error, got {other:?}"),
        }
        let kept = tokio::fs::read(&dest).await.expect("the partial file is kept");
        assert!(body.starts_with(&kept), "declared={declared}: the kept file is a prefix of the body");
    }
}
