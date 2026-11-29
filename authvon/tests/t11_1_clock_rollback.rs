//! clock high-water mark and CLOCK_ROLLED_BACK on the offline path.
#![allow(dead_code)]


use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use authvon_core::canonical_json::canonical_json;
use authvon_core::crypto::b64url_encode;
use authvon::AuthvonError;
const REVOCATION_FETCHED_AT_KEY: &str = "revocation-fetched-at";

fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}
use authvon::{AuthvonClient, ClientConfig, MemoryAdapter, StorageAdapter};
use ed25519_compact::{KeyPair, Seed};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const JWKS_JSON: &str = include_str!("../../fixtures/jwks.json");
const REVOCATION_LIST_JSON: &str = include_str!("../../fixtures/revocation_list.json");
const LICENSE_ID: &str = "a1111111-1111-4111-8111-111111111111";
const REVOKED_ID: &str = "e1111111-1111-4111-8111-111111111111";
const TEST_KID: &str = "p2-10-test-key";

// ── shared storage handle ──────────────────────────────────────────────────

/// Lets a test keep reading the same in-memory store the client writes to.
#[derive(Clone, Default)]
struct SharedStorage(Arc<MemoryAdapter>);

#[async_trait]
impl StorageAdapter for SharedStorage {
    async fn get(&self, key: &str) -> Result<Option<String>, AuthvonError> {
        self.0.get(key).await
    }
    async fn set(&self, key: &str, value: &str) -> Result<(), AuthvonError> {
        self.0.set(key, value).await
    }
    async fn delete(&self, key: &str) -> Result<(), AuthvonError> {
        self.0.delete(key).await
    }
}

// ── loopback HTTP stub ─────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct Request {
    method: String,
    path: String,
    body: String,
}

impl Request {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
}

type Handler = Arc<dyn Fn(&Request) -> Vec<u8> + Send + Sync>;

struct Stub {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl Stub {
    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }
    fn requests_to(&self, path_suffix: &str) -> Vec<Request> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.path.ends_with(path_suffix))
            .cloned()
            .collect()
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn read_request(socket: &mut TcpStream) -> Option<Request> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = socket.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_length: usize = head
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().to_string())
        })
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    while buf.len() < header_end + content_length {
        let n = socket.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let mut first = head.lines().next().unwrap_or("").split_whitespace();
    let method = first.next().unwrap_or("").to_string();
    let path = first.next().unwrap_or("").to_string();
    let body = String::from_utf8_lossy(&buf[header_end..header_end + content_length]).into_owned();
    Some(Request { method, path, body })
}

/// Serves every connection with `handler`, one response per connection.
async fn spawn_stub(handler: Handler) -> Stub {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
    let addr = listener.local_addr().expect("local_addr");
    let requests: Arc<Mutex<Vec<Request>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&requests);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { return };
            let handler = Arc::clone(&handler);
            let recorded = Arc::clone(&recorded);
            tokio::spawn(async move {
                if let Some(request) = read_request(&mut socket).await {
                    recorded.lock().unwrap().push(request.clone());
                    let response = handler(&request);
                    let _ = socket.write_all(&response).await;
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    Stub { addr, requests }
}

fn http(status: u16, body: &str) -> Vec<u8> {
    let reason = if status == 200 { "OK" } else { "Error" };
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body.as_bytes());
    out
}

/// As [`http`], with an explicit `Date` header (the unsigned value the old code trusted).
fn http_dated(body: &str, date: &str) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDate: {date}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body.as_bytes());
    out
}

fn http_date(unix: i64) -> String {
    // RFC 7231 IMF-fixdate for `unix` (UTC).
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[days.rem_euclid(7) as usize], d, MONTHS[(m - 1) as usize], y,
        secs / 3600, (secs % 3600) / 60, secs % 60
    )
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// `/v1/licenses/me`, `/validate`, `/activate`, `/acquire-seat` and `/usage` all answer attested at `iat`, with a `Date` header
/// `date_offset` seconds away from it.
fn iat_handler(key: Arc<KeyPair>, iat: i64, date_offset: i64) -> Handler {
    Arc::new(move |req: &Request| {
        if req.path.ends_with("/v1/licenses/me") {
            return http(200, &json!({ "success": true, "data": {
                "id": LICENSE_ID, "licenseKey": "lic_test_key", "productId": "prod-1", "policyId": "p",
                "customerExternalId": "c", "status": "active", "fingerprint": "lf" } }).to_string());
        }
        let nonce = req.json()["nonce"].as_str().unwrap_or_default().to_string();
        let data = if req.path.ends_with("/validate") {
            json!({ "valid": true, "code": "VALID" })
        } else if req.path.ends_with("/activate") {
            json!({ "id": "act-1", "licenseId": LICENSE_ID, "deviceFingerprint": req.json()["deviceFingerprint"], "status": "active", "activatedAt": "2026-10-12T00:00:00.000Z" })
        } else if req.path.ends_with("/acquire-seat") {
            json!({ "leaseToken": "lease-1", "expiresAt": "2099-01-01T00:00:00.000Z", "isOffline": false, "heartbeatIntervalSeconds": 60 })
        } else if req.path.ends_with("/usage") {
            json!({ "accepted": 1, "duplicates": 0, "blocked": 0, "meters": [] })
        } else {
            return not_found();
        };
        http_dated(&attested_at(&key, data, &nonce, iat), &http_date(iat + date_offset))
    })
}

fn not_found() -> Vec<u8> {
    http(404, r#"{"success":false,"error":{"code":"NOT_FOUND","message":"no route"}}"#)
}

// ── signing helpers ────────────────────────────────────────────────────────

/// The fixture JWKS plus the in-test attestation key.
fn trusted_jwks(key: &KeyPair) -> String {
    let mut doc: Value = serde_json::from_str(JWKS_JSON).unwrap();
    doc["keys"].as_array_mut().unwrap().push(json!({
        "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
        "kid": TEST_KID, "x": b64url_encode(key.pk.as_ref()),
    }));
    doc.to_string()
}

/// An attested success envelope for `data`, echoing the request's nonce.
fn attested(key: &KeyPair, data: Value, nonce: &str) -> String {
    attested_at(key, data, nonce, now_unix())
}

/// As [`attested`], with the attestation signed at `iat` (the window stays valid at the local clock).
fn attested_at(key: &KeyPair, data: Value, nonce: &str, iat: i64) -> String {
    let now = iat;
    let rdg = b64url_encode(&Sha256::digest(canonical_json(&data).as_bytes()));
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": TEST_KID });
    let payload = json!({
        "iss": "authvon-engine", "sub": LICENSE_ID, "nonce": nonce,
        "iat": now, "nbf": now, "exp": now_unix().max(now) + 120, "rdg": rdg, "scope": "response_attestation",
    });
    let message = format!(
        "{}.{}",
        b64url_encode(header.to_string().as_bytes()),
        b64url_encode(payload.to_string().as_bytes())
    );
    let signature = key.sk.sign(message.as_bytes(), None);
    let jws = format!("{message}.{}", b64url_encode(signature.as_ref()));
    json!({ "success": true, "data": data, "attestation": jws }).to_string()
}


use authvon::{HostFacts, HostProbe};

const MARK_KEY: &str = "clock-high-water";

struct FixedProbe(HostFacts);
impl HostProbe for FixedProbe {
    fn read(&self) -> HostFacts {
        self.0.clone()
    }
}


fn laptop() -> HostFacts {
    HostFacts { machine_id: Some("machine-1".into()), ..Default::default() }
}

/// `/v1/licenses/me` answers with `prod-1`; activate and validate answer attested.
fn identity_handler(key: Arc<KeyPair>) -> Handler {
    Arc::new(move |req: &Request| {
        if req.path.ends_with("/v1/licenses/me") {
            return http(200, &json!({ "success": true, "data": {
                "id": LICENSE_ID, "licenseKey": "lic_test_key", "productId": "prod-1", "policyId": "p",
                "customerExternalId": "c", "status": "active", "fingerprint": "lf" } }).to_string());
        }
        let nonce = req.json()["nonce"].as_str().unwrap_or_default().to_string();
        if req.path.ends_with("/activate") {
            let data = json!({ "id": "act-1", "licenseId": LICENSE_ID, "deviceFingerprint": req.json()["deviceFingerprint"], "status": "active", "activatedAt": "2026-10-12T00:00:00.000Z" });
            return http(200, &attested(&key, data, &nonce));
        }
        if req.path.ends_with("/validate") {
            let data = json!({ "valid": true, "code": "VALID" });
            return http(200, &attested(&key, data, &nonce));
        }
        not_found()
    })
}

fn test_key() -> Arc<KeyPair> {
    Arc::new(KeyPair::from_seed(Seed::default()))
}

/// The fixture activation payload re-signed with the in-test key, bound to `aud`.
fn activation_token_for(key: &KeyPair, aud: &str) -> String {
    let mut payload: Value = serde_json::from_str(include_str!("../../fixtures/activation_token.payload.json")).unwrap();
    payload["aud"] = Value::String(aud.to_string());
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": TEST_KID });
    let message = format!(
        "{}.{}",
        b64url_encode(header.to_string().as_bytes()),
        b64url_encode(payload.to_string().as_bytes())
    );
    let signature = key.sk.sign(message.as_bytes(), None);
    format!("{message}.{}", b64url_encode(signature.as_ref()))
}

/// `/v1/licenses/me` answers (product `prod-1`); every other route is a 404, so validate falls offline.
fn lookup_only_handler() -> Handler {
    Arc::new(|req: &Request| {
        if req.path.ends_with("/v1/licenses/me") {
            return http(200, &json!({ "success": true, "data": {
                "id": LICENSE_ID, "licenseKey": "lic_test_key", "productId": "prod-1", "policyId": "p",
                "customerExternalId": "c", "status": "active", "fingerprint": "lf" } }).to_string());
        }
        not_found()
    })
}

/// Fails every `set` of the mark, passes everything else through.
#[derive(Clone, Default)]
struct MarkFailingStorage(SharedStorage);

#[async_trait]
impl StorageAdapter for MarkFailingStorage {
    async fn get(&self, key: &str) -> Result<Option<String>, AuthvonError> {
        self.0.get(key).await
    }
    async fn set(&self, key: &str, value: &str) -> Result<(), AuthvonError> {
        if key == MARK_KEY {
            return Err(AuthvonError::Storage("disk full".into()));
        }
        self.0.set(key, value).await
    }
    async fn delete(&self, key: &str) -> Result<(), AuthvonError> {
        self.0.delete(key).await
    }
}

fn config(stub: &Stub, key: &KeyPair, storage: Box<dyn StorageAdapter>) -> ClientConfig {
    ClientConfig::new(stub.base_url(), "lic_test_key")
        .with_public_key(&trusted_jwks(key))
        .with_encrypt_cache(false)
        .with_storage(authvon::Storage::Custom(storage))
        .with_timeout(Duration::from_secs(5))
        .with_device_probe(Arc::new(FixedProbe(laptop())))
}

/// Storage holding an override-bound cached token; `fresh` also records a revocation fetch.
async fn seeded(key: &KeyPair, fresh: bool) -> SharedStorage {
    let storage = SharedStorage::default();
    let entry = json!({ "id": "act-1", "deviceFingerprint": "fp-x", "fingerprintSource": "override",
        "token": activation_token_for(key, "custom") });
    storage.set("activation", &entry.to_string()).await.unwrap();
    if fresh {
        storage.set("revocation-fetched-at", &now_unix().to_string()).await.unwrap();
    }
    storage
}

/// A client whose every route but the licence lookup is 404, so validate runs offline.
async fn offline_client(key: &KeyPair, storage: Box<dyn StorageAdapter>) -> AuthvonClient {
    let stub = spawn_stub(lookup_only_handler()).await;
    AuthvonClient::new(config(&stub, key, storage)).expect("client")
}

async fn stored_mark(storage: &SharedStorage) -> Option<i64> {
    storage.get(MARK_KEY).await.unwrap().and_then(|raw| raw.parse().ok())
}

fn code_of(err: &AuthvonError) -> String {
    match err {
        AuthvonError::License { code, .. } => code.clone(),
        other => format!("{other:?}"),
    }
}

#[tokio::test]
async fn offline_validate_fails_with_clock_rolled_back_when_clock_is_behind_the_mark() {
    let key = test_key();
    let storage = seeded(&key, true).await;
    storage.set(MARK_KEY, &(now_unix() + 86_400).to_string()).await.unwrap();
    let client = offline_client(&key, Box::new(storage.clone())).await;
    let err = client.validate().await.unwrap_err();
    assert_eq!(code_of(&err), "CLOCK_ROLLED_BACK", "{err:?}");
}

#[tokio::test]
async fn offline_validate_ignores_an_unparsable_mark() {
    let key = test_key();
    let storage = seeded(&key, true).await;
    storage.set(MARK_KEY, "not-a-number").await.unwrap();
    let client = offline_client(&key, Box::new(storage.clone())).await;
    let result = client.validate().await.expect("garbled mark counts as none");
    assert!(result.valid, "{result:?}");
}

#[tokio::test]
async fn offline_pass_only_moves_the_mark_forward() {
    let key = test_key();
    let storage = seeded(&key, true).await;
    let ahead = now_unix() + 100;
    storage.set(MARK_KEY, &ahead.to_string()).await.unwrap();
    let client = offline_client(&key, Box::new(storage.clone())).await;
    client.validate().await.expect("within tolerance");
    assert_eq!(stored_mark(&storage).await, Some(ahead), "mark ahead stays");

    let behind = now_unix() - 1_000;
    storage.set(MARK_KEY, &behind.to_string()).await.unwrap();
    client.validate().await.expect("valid");
    let after = stored_mark(&storage).await.unwrap();
    assert!((now_unix() - after).abs() <= 5, "mark moved to the clock, got {after}");
}

#[tokio::test]
async fn online_validate_replaces_the_mark_with_server_time_even_when_it_lowers_it() {
    let key = test_key();
    let stub = spawn_stub(identity_handler(Arc::clone(&key))).await;
    let storage = SharedStorage::default();
    storage.set("activation", &json!({ "id": "act-1", "deviceFingerprint": "fp-x" }).to_string()).await.unwrap();
    storage.set(MARK_KEY, &(now_unix() + 10_000_000).to_string()).await.unwrap();
    let client = AuthvonClient::new(config(&stub, &key, Box::new(storage.clone()))).unwrap();
    client.validate().await.expect("online validate");
    let after = stored_mark(&storage).await.unwrap();
    assert!((now_unix() - after).abs() <= 5, "mark replaced by corrected now, got {after}");

    // and an offline validate now passes
    let mut cached: Value = serde_json::from_str(&storage.get("activation").await.unwrap().unwrap()).unwrap();
    cached["token"] = json!(activation_token_for(&key, "custom"));
    cached["fingerprintSource"] = json!("override");
    storage.set("activation", &cached.to_string()).await.unwrap();
    storage.set("revocation-fetched-at", &now_unix().to_string()).await.unwrap();
    let offline = offline_client(&key, Box::new(storage.clone())).await;
    assert!(offline.validate().await.expect("offline passes").valid);
}

#[tokio::test]
async fn online_validate_never_raises_clock_rolled_back() {
    let key = test_key();
    let stub = spawn_stub(identity_handler(Arc::clone(&key))).await;
    let storage = SharedStorage::default();
    storage.set("activation", &json!({ "id": "act-1", "deviceFingerprint": "fp-x" }).to_string()).await.unwrap();
    storage.set(MARK_KEY, &(now_unix() + 86_400).to_string()).await.unwrap();
    let client = AuthvonClient::new(config(&stub, &key, Box::new(storage.clone()))).unwrap();
    let result = client.validate().await.expect("online path never raises it");
    assert!(result.valid, "{result:?}");
}

#[tokio::test]
async fn a_failing_storage_set_for_the_mark_does_not_fail_validate() {
    let key = test_key();
    let stub = spawn_stub(identity_handler(Arc::clone(&key))).await;
    let inner = SharedStorage::default();
    inner.set("activation", &json!({ "id": "act-1", "deviceFingerprint": "fp-x" }).to_string()).await.unwrap();
    let failing = MarkFailingStorage(inner.clone());
    let client = AuthvonClient::new(config(&stub, &key, Box::new(failing.clone()))).unwrap();
    assert!(client.validate().await.expect("online").valid);

    let storage = seeded(&key, true).await;
    let offline = offline_client(&key, Box::new(MarkFailingStorage(storage))).await;
    assert!(offline.validate().await.expect("offline").valid);
}

#[tokio::test]
async fn rollback_check_runs_before_the_freshness_check() {
    let key = test_key();
    let storage = seeded(&key, false).await; // no revocation fetch, first_conn_by has passed: freshness would refuse

    // Precondition: without the mark, freshness is what refuses.
    let control = offline_client(&key, Box::new(storage.clone())).await;
    let err = control.validate().await.unwrap_err();
    assert_eq!(code_of(&err), "FIRST_CONNECTION_REQUIRED", "{err:?}");

    // With the rolled-back mark, the rollback check wins because it runs first.
    storage.set(MARK_KEY, &(now_unix() + 86_400).to_string()).await.unwrap();
    let client = offline_client(&key, Box::new(storage.clone())).await;
    let err = client.validate().await.unwrap_err();
    assert_eq!(code_of(&err), "CLOCK_ROLLED_BACK", "{err:?}");
}

#[tokio::test]
async fn an_online_answer_whose_attestation_does_not_verify_never_touches_the_mark() {
    let key = test_key();
    // HTTP 200 on validate, but the attestation echoes a different nonce.
    let bad_key = Arc::clone(&key);
    let handler: Handler = Arc::new(move |req: &Request| {
        if req.path.ends_with("/v1/licenses/me") {
            return http(200, &json!({ "success": true, "data": {
                "id": LICENSE_ID, "licenseKey": "lic_test_key", "productId": "prod-1", "policyId": "p",
                "customerExternalId": "c", "status": "active", "fingerprint": "lf" } }).to_string());
        }
        if req.path.ends_with("/validate") {
            return http(200, &attested(&bad_key, json!({ "valid": true, "code": "VALID" }), "not-the-nonce"));
        }
        not_found()
    });
    let stub = spawn_stub(handler).await;
    let storage = seeded(&key, true).await;
    let ahead = now_unix() + 86_400;
    storage.set(MARK_KEY, &ahead.to_string()).await.unwrap();
    let client = AuthvonClient::new(config(&stub, &key, Box::new(storage.clone()))).unwrap();
    let err = client.validate().await.unwrap_err();
    assert_eq!(code_of(&err), "CLOCK_ROLLED_BACK", "{err:?}");
    assert_eq!(stored_mark(&storage).await, Some(ahead), "mark untouched");
    assert!(!stub.requests_to("/validate").is_empty(), "the answer did reach the client");
}

#[tokio::test]
async fn online_validate_stores_the_attestation_iat_not_the_corrected_time() {
    let key = test_key();
    let iat = now_unix() - 1_800;
    // The unsigned Date header is a day away from the signed iat.
    let stub = spawn_stub(iat_handler(Arc::clone(&key), iat, -86_400)).await;
    let storage = SharedStorage::default();
    storage.set("activation", &json!({ "id": "act-1", "deviceFingerprint": "fp-x" }).to_string()).await.unwrap();
    let client = AuthvonClient::new(config(&stub, &key, Box::new(storage.clone()))).unwrap();
    assert!(client.validate().await.expect("online validate").valid);
    assert_eq!(stored_mark(&storage).await, Some(iat), "the mark is the signed iat");
}

#[tokio::test]
async fn online_validate_replaces_the_mark_with_a_lower_iat() {
    let key = test_key();
    let iat = now_unix() - 600;
    let stub = spawn_stub(iat_handler(Arc::clone(&key), iat, 3_600)).await;
    let storage = SharedStorage::default();
    storage.set("activation", &json!({ "id": "act-1", "deviceFingerprint": "fp-x" }).to_string()).await.unwrap();
    storage.set(MARK_KEY, &(now_unix() + 10_000_000).to_string()).await.unwrap();
    let client = AuthvonClient::new(config(&stub, &key, Box::new(storage.clone()))).unwrap();
    client.validate().await.expect("online validate");
    assert_eq!(stored_mark(&storage).await, Some(iat), "the lower iat replaced the higher mark");

    let mut cached: Value = serde_json::from_str(&storage.get("activation").await.unwrap().unwrap()).unwrap();
    cached["token"] = json!(activation_token_for(&key, "custom"));
    cached["fingerprintSource"] = json!("override");
    storage.set("activation", &cached.to_string()).await.unwrap();
    storage.set("revocation-fetched-at", &now_unix().to_string()).await.unwrap();
    let offline = offline_client(&key, Box::new(storage.clone())).await;
    assert!(offline.validate().await.expect("offline passes").valid);
}

#[tokio::test]
async fn a_usage_flush_stores_the_attestation_iat() {
    let key = test_key();
    let iat = now_unix() - 1_800;
    let stub = spawn_stub(iat_handler(Arc::clone(&key), iat, -86_400)).await;
    let storage = SharedStorage::default();
    storage.set(MARK_KEY, &(now_unix() + 10_000_000).to_string()).await.unwrap();
    let client = AuthvonClient::new(config(&stub, &key, Box::new(storage.clone()))).unwrap();
    client.report_usage(std::collections::HashMap::from([("api_calls".to_string(), 1.0)]));
    let result = client.flush_usage().await.expect("flush").expect("one batch");
    assert_eq!(result.accepted, 1);
    assert_eq!(stored_mark(&storage).await, Some(iat), "the flush wrote the signed iat");
}

#[tokio::test]
async fn activate_stores_the_attestation_iat_not_the_corrected_time() {
    let key = test_key();
    let iat = now_unix() - 1_800;
    let stub = spawn_stub(iat_handler(Arc::clone(&key), iat, -86_400)).await;
    let storage = SharedStorage::default();
    storage.set(MARK_KEY, &(now_unix() + 10_000_000).to_string()).await.unwrap();
    let client = AuthvonClient::new(config(&stub, &key, Box::new(storage.clone()))).unwrap();
    client
        .activate(authvon::ActivateInput {
            device_fingerprint: Some("fp-1".into()),
            device_name: None,
            device_metadata: None,
            user_ref: None,
        })
        .await
        .expect("activate");
    assert_eq!(stored_mark(&storage).await, Some(iat), "activate wrote the signed iat");
}

#[tokio::test]
async fn acquire_seat_stores_the_attestation_iat_not_the_corrected_time() {
    let key = test_key();
    let iat = now_unix() - 1_800;
    let stub = spawn_stub(iat_handler(Arc::clone(&key), iat, -86_400)).await;
    let storage = SharedStorage::default();
    storage.set(MARK_KEY, &(now_unix() + 10_000_000).to_string()).await.unwrap();
    let client = AuthvonClient::new(config(&stub, &key, Box::new(storage.clone()))).unwrap();
    client
        .acquire_seat(authvon::AcquireSeatOptions::default())
        .await
        .expect("acquire seat");
    assert_eq!(stored_mark(&storage).await, Some(iat), "acquire_seat wrote the signed iat");
}
