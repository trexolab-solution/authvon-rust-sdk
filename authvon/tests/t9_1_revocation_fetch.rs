//! Revocation fetching and device metadata: the Rust
//! client records `revocation-fetched-at` only after a verified network
//! fetch, refreshes a missing or old list in the background after an online
//! validate, and sends/caches `deviceMetadata` and `userRef`.
//!
//! Every test talks to a tiny hand-rolled loopback HTTP/1.1 stub (same
//! approach as `t7_1d_download.rs`): it answers each connection with one
//! response and closes it. Attested responses (activate/validate) are signed
//! with an in-test Ed25519 key that the client trusts alongside the fixture
//! key, so the fixture `revocation_list.json` (signed by the fixture key)
//! still verifies against the same pinned JWKS document.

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
use authvon::{
    ActivateInput, AuthvonClient, ClientConfig, MemoryAdapter, StorageAdapter, TransferOptions,
    ValidateOptions,
};
use ed25519_compact::{KeyPair, Seed};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct EmptyProbe;
impl authvon::HostProbe for EmptyProbe {
    fn read(&self) -> authvon::HostFacts {
        authvon::HostFacts::default()
    }
}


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
    let now = now_unix();
    let rdg = b64url_encode(&Sha256::digest(canonical_json(&data).as_bytes()));
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": TEST_KID });
    let payload = json!({
        "iss": "authvon-engine", "sub": LICENSE_ID, "nonce": nonce,
        "iat": now, "nbf": now, "exp": now + 120, "rdg": rdg, "scope": "response_attestation",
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

fn tampered_revocation_list() -> String {
    let mut doc: Value = serde_json::from_str(REVOCATION_LIST_JSON).unwrap();
    let sig = doc["signature"].as_str().unwrap().to_string();
    let mut chars: Vec<char> = sig.chars().collect();
    chars[5] = if chars[5] == 'A' { 'B' } else { 'A' };
    doc["signature"] = Value::String(chars.into_iter().collect());
    doc.to_string()
}

async fn client_for(stub: &Stub, storage: &SharedStorage, jwks: &str) -> AuthvonClient {
    client_with(stub, storage, jwks, None)
}

fn client_with(stub: &Stub, storage: &SharedStorage, jwks: &str, user_ref: Option<&str>) -> AuthvonClient {
    let mut config = ClientConfig::new(stub.base_url(), "lic_test_key")
        .with_device_probe(std::sync::Arc::new(EmptyProbe))
        .with_public_key(jwks)
        .with_encrypt_cache(false)
        .with_storage(authvon::Storage::Custom(Box::new(storage.clone())))
        .with_timeout(Duration::from_secs(5));
    if let Some(user_ref) = user_ref {
        config = config.with_user_ref(user_ref);
    }
    AuthvonClient::new(config).expect("client construction should succeed")
}

async fn fetched_at(storage: &SharedStorage) -> Option<String> {
    storage.get(REVOCATION_FETCHED_AT_KEY).await.unwrap()
}

fn assert_recent(raw: &str) {
    let value: i64 = raw.parse().expect("revocation-fetched-at must be an integer");
    assert!((now_unix() - value).abs() <= 5, "fetched-at {value} not within 5s of now");
}

fn revocation_handler(body: String, status: u16) -> Handler {
    Arc::new(move |req: &Request| {
        if req.method == "GET" && req.path == "/v1/.well-known/revocation-list.json" {
            http(status, &body)
        } else {
            not_found()
        }
    })
}

// ── revocation-fetched-at is written only after a verified network fetch ──

/// [enforces:firstConnectionGraceSeconds]
/// [enforces:revocationCheckMaxStalenessSeconds]
#[tokio::test]
async fn a_verified_network_fetch_records_revocation_fetched_at() {
    let stub = spawn_stub(revocation_handler(REVOCATION_LIST_JSON.to_string(), 200)).await;
    let storage = SharedStorage::default();
    let client = client_for(&stub, &storage, JWKS_JSON).await;

    assert!(client.refresh_revocation_if_stale().await, "no list cached => a fetch happens");
    assert_recent(&fetched_at(&storage).await.expect("fetched-at must be written"));
    assert!(client.is_revoked(REVOKED_ID));
    assert_eq!(
        storage.get("revocation-list").await.unwrap().as_deref(),
        Some(REVOCATION_LIST_JSON)
    );
}

/// [enforces:revocationCheckMaxStalenessSeconds]
#[tokio::test]
async fn a_failed_fetch_does_not_record_revocation_fetched_at() {
    let stub = spawn_stub(revocation_handler(r#"{"error":"boom"}"#.to_string(), 500)).await;
    let storage = SharedStorage::default();
    let client = client_for(&stub, &storage, JWKS_JSON).await;

    assert!(!client.refresh_revocation_if_stale().await);
    assert_eq!(fetched_at(&storage).await, None);
    assert_eq!(stub.requests_to("revocation-list.json").len(), 1, "zero retries on the fetch");
}

/// [enforces:revocationCheckMaxStalenessSeconds]
#[tokio::test]
async fn a_list_with_a_bad_signature_is_not_recorded_and_the_old_list_stays() {
    let stub = spawn_stub(revocation_handler(tampered_revocation_list(), 200)).await;
    let storage = SharedStorage::default();
    storage.set("revocation-list", REVOCATION_LIST_JSON).await.unwrap();
    let client = client_for(&stub, &storage, JWKS_JSON).await;
    client.refresh_revocation_cache().await.unwrap();

    assert!(!client.refresh_revocation_if_stale().await, "a rejected list is not a fetch");
    assert_eq!(fetched_at(&storage).await, None);
    assert_eq!(
        storage.get("revocation-list").await.unwrap().as_deref(),
        Some(REVOCATION_LIST_JSON),
        "the cached list must stay the old, verified one"
    );
    assert!(client.is_revoked(REVOKED_ID));
}

/// [enforces:firstConnectionGraceSeconds]
#[tokio::test]
async fn re_reading_the_cached_list_at_startup_does_not_record_a_fetch() {
    let stub = spawn_stub(revocation_handler(REVOCATION_LIST_JSON.to_string(), 200)).await;
    let storage = SharedStorage::default();
    storage.set("revocation-list", REVOCATION_LIST_JSON).await.unwrap();
    let client = client_for(&stub, &storage, JWKS_JSON).await;

    client.refresh_revocation_cache().await.unwrap();
    assert!(client.is_revoked(REVOKED_ID), "the cached list was loaded");
    assert_eq!(fetched_at(&storage).await, None);
    assert!(stub.requests_to("revocation-list.json").is_empty());
}

#[tokio::test]
async fn a_fresh_list_is_not_refetched() {
    let stub = spawn_stub(revocation_handler(REVOCATION_LIST_JSON.to_string(), 200)).await;
    let storage = SharedStorage::default();
    storage.set("revocation-list", REVOCATION_LIST_JSON).await.unwrap();
    let recent = (now_unix() - 10).to_string();
    storage.set(REVOCATION_FETCHED_AT_KEY, &recent).await.unwrap();
    let client = client_for(&stub, &storage, JWKS_JSON).await;
    client.refresh_revocation_cache().await.unwrap();

    assert!(!client.refresh_revocation_if_stale().await);
    assert!(stub.requests_to("revocation-list.json").is_empty());
    assert_eq!(fetched_at(&storage).await.as_deref(), Some(recent.as_str()));
}

// ── validate: deviceMetadata, userRef, re-baseline, background refresh ────

/// A stub that answers validate with a signed VALID result (merged with
/// `extra`), activate/transfer with plausible records, and the revocation
/// list with the fixture.
fn engine_handler(key: KeyPair, extra: Value) -> Handler {
    Arc::new(move |req: &Request| {
        let body = req.json();
        let nonce = body["nonce"].as_str().unwrap_or("").to_string();
        if req.path == "/v1/.well-known/revocation-list.json" {
            return http(200, REVOCATION_LIST_JSON);
        }
        if req.path.ends_with("/validate") {
            let mut data = json!({ "valid": true, "code": "VALID", "licenseId": LICENSE_ID });
            for (k, v) in extra.as_object().unwrap() {
                data[k] = v.clone();
            }
            return http(200, &attested(&key, data, &nonce));
        }
        if req.path.ends_with("/activate") {
            let mut data = json!({
                "id": "act-1", "licenseId": LICENSE_ID,
                "deviceFingerprint": body["deviceFingerprint"], "status": "active",
                "activatedAt": "2026-10-10T00:00:00.000Z",
            });
            if let Some(user_ref) = body["userRef"].as_str() {
                data["userRef"] = json!(user_ref);
            }
            return http(200, &attested(&key, data, &nonce));
        }
        if req.path.ends_with("/transfer") {
            let record = |id: &str, fp: &Value, status: &str| json!({
                "id": id, "licenseId": LICENSE_ID, "deviceFingerprint": fp, "status": status,
                "activatedAt": "2026-10-10T00:00:00.000Z",
            });
            let data = json!({
                "from": record("act-1", &body["fromDeviceFingerprint"], "transferred"),
                "to": record("act-2", &body["toDeviceFingerprint"], "active"),
                "transfersRemaining": null,
            });
            return http(200, &json!({ "success": true, "data": data }).to_string());
        }
        not_found()
    })
}

async fn seed_activation(storage: &SharedStorage, activation: Value) {
    storage.set("license-id", LICENSE_ID).await.unwrap();
    storage.set("activation", &activation.to_string()).await.unwrap();
}

async fn cached_activation(storage: &SharedStorage) -> Value {
    serde_json::from_str(&storage.get("activation").await.unwrap().unwrap()).unwrap()
}

#[tokio::test]
async fn validate_sends_the_cached_device_metadata_and_user_ref() {
    let key = KeyPair::from_seed(Seed::generate());
    let jwks = trusted_jwks(&key);
    let stub = spawn_stub(engine_handler(key, json!({}))).await;
    let storage = SharedStorage::default();
    let metadata = json!({ "motherboardUuid": "mb-1", "macAddress": "aa:bb" });
    seed_activation(&storage, json!({
        "id": "act-1", "deviceFingerprint": "fp-1",
        "deviceMetadata": metadata, "userRef": "user-cached",
    }))
    .await;
    let client = client_with(&stub, &storage, &jwks, Some("user-config"));

    let result = client.validate().await.expect("validate should succeed");
    assert!(result.valid);
    let sent = stub.requests_to("/validate")[0].json();
    assert_eq!(sent["deviceFingerprint"], "fp-1");
    assert_eq!(sent["deviceMetadata"], metadata);
    assert_eq!(sent["userRef"], "user-cached", "the cached userRef wins over the config one");
}

#[tokio::test]
async fn validate_with_overrides_win_and_config_user_ref_is_the_fallback() {
    let key = KeyPair::from_seed(Seed::generate());
    let jwks = trusted_jwks(&key);
    let stub = spawn_stub(engine_handler(key, json!({}))).await;
    let storage = SharedStorage::default();
    seed_activation(&storage, json!({ "id": "act-1", "deviceFingerprint": "fp-1" })).await;
    let client = client_with(&stub, &storage, &jwks, Some("user-config"));

    client.validate().await.expect("validate should succeed");
    let first = stub.requests_to("/validate")[0].json();
    assert_eq!(first["userRef"], "user-config", "no cached userRef => config userRef");
    assert!(first.get("deviceMetadata").is_none(), "nothing cached, nothing sent");

    let override_md = json!({ "diskSerial": "disk-9" });
    client
        .validate_with(ValidateOptions {
            user_ref: Some("user-override".into()),
            device_metadata: Some(override_md.clone()),
            ..Default::default()
        })
        .await
        .expect("validate_with should succeed");
    let second = stub.requests_to("/validate")[1].json();
    assert_eq!(second["userRef"], "user-override");
    assert_eq!(second["deviceMetadata"], override_md);
}

#[tokio::test]
async fn a_valid_device_rebaselined_result_rebaselines_the_cached_fingerprint() {
    let key = KeyPair::from_seed(Seed::generate());
    let jwks = trusted_jwks(&key);
    // The server accepted a fuzzy match for the new fingerprint
    // and re-baselined the activation to it.
    let stub = spawn_stub(engine_handler(
        key,
        json!({ "deviceChanged": true, "deviceRebaselined": true, "deviceMatchScoreBp": 8000 }),
    ))
    .await;
    let storage = SharedStorage::default();
    seed_activation(&storage, json!({ "id": "act-1", "deviceFingerprint": "fp-old" })).await;
    let client = client_for(&stub, &storage, &jwks).await;

    // The app computed a new fingerprint for changed hardware and asks with it.
    let result = client
        .validate_with(ValidateOptions {
            device_fingerprint: Some("fp-new".into()),
            ..Default::default()
        })
        .await
        .expect("validate should succeed");
    assert_eq!(result.device_changed, Some(true));
    assert_eq!(stub.requests_to("/validate")[0].json()["deviceFingerprint"], "fp-new");
    assert_eq!(cached_activation(&storage).await["deviceFingerprint"], "fp-new");
}

#[tokio::test]
async fn a_soft_accept_keeps_the_cached_fingerprint_and_transfer_to_sends_the_old_one() {
    let key = KeyPair::from_seed(Seed::generate());
    let jwks = trusted_jwks(&key);
    // Soft accept below the threshold: changed, but not re-baselined.
    let stub = spawn_stub(engine_handler(
        key,
        json!({ "deviceChanged": true, "deviceRebaselined": false, "deviceMatchScoreBp": 6000 }),
    ))
    .await;
    let storage = SharedStorage::default();
    seed_activation(&storage, json!({ "id": "act-1", "deviceFingerprint": "fp-old" })).await;
    let client = client_for(&stub, &storage, &jwks).await;

    let result = client
        .validate_with(ValidateOptions {
            device_fingerprint: Some("fp-new".into()),
            ..Default::default()
        })
        .await
        .expect("validate should succeed");
    assert_eq!(result.device_changed, Some(true));
    assert_eq!(result.device_rebaselined, Some(false));
    assert_eq!(cached_activation(&storage).await["deviceFingerprint"], "fp-old");

    client
        .transfer_to(TransferOptions { to_device_fingerprint: Some("fp-target".into()), ..Default::default() })
        .await
        .expect("transfer should succeed");
    assert_eq!(stub.requests_to("/transfer")[0].json()["fromDeviceFingerprint"], "fp-old");
}

#[tokio::test]
async fn device_changed_without_the_device_rebaselined_field_keeps_the_cached_fingerprint() {
    let key = KeyPair::from_seed(Seed::generate());
    let jwks = trusted_jwks(&key);
    let stub = spawn_stub(engine_handler(key, json!({ "deviceChanged": true }))).await;
    let storage = SharedStorage::default();
    seed_activation(&storage, json!({ "id": "act-1", "deviceFingerprint": "fp-old" })).await;
    let client = client_for(&stub, &storage, &jwks).await;

    client
        .validate_with(ValidateOptions {
            device_fingerprint: Some("fp-new".into()),
            ..Default::default()
        })
        .await
        .expect("validate should succeed");
    assert_eq!(cached_activation(&storage).await["deviceFingerprint"], "fp-old");
}

#[tokio::test]
async fn a_valid_result_without_device_changed_keeps_the_cached_fingerprint() {
    let key = KeyPair::from_seed(Seed::generate());
    let jwks = trusted_jwks(&key);
    let stub = spawn_stub(engine_handler(key, json!({ "deviceChanged": false }))).await;
    let storage = SharedStorage::default();
    seed_activation(&storage, json!({ "id": "act-1", "deviceFingerprint": "fp-old" })).await;
    let client = client_for(&stub, &storage, &jwks).await;

    client
        .validate_with(ValidateOptions {
            device_fingerprint: Some("fp-new".into()),
            ..Default::default()
        })
        .await
        .expect("validate should succeed");
    assert_eq!(cached_activation(&storage).await["deviceFingerprint"], "fp-old");
}

/// [enforces:firstConnectionGraceSeconds]
/// [enforces:revocationCheckMaxStalenessSeconds]
#[tokio::test]
async fn an_online_validate_without_start_triggers_a_background_revocation_fetch() {
    let key = KeyPair::from_seed(Seed::generate());
    let jwks = trusted_jwks(&key);
    let stub = spawn_stub(engine_handler(key, json!({}))).await;
    let storage = SharedStorage::default();
    seed_activation(&storage, json!({ "id": "act-1", "deviceFingerprint": "fp-1" })).await;
    let client = client_for(&stub, &storage, &jwks).await;

    client.validate().await.expect("validate should succeed");
    let mut recorded = None;
    for _ in 0..100 {
        recorded = fetched_at(&storage).await;
        if recorded.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_recent(&recorded.expect("the background refresh must record a fetch"));
    assert_eq!(stub.requests_to("revocation-list.json").len(), 1);
}

#[tokio::test]
async fn an_online_validate_with_a_fresh_list_does_not_refetch() {
    let key = KeyPair::from_seed(Seed::generate());
    let jwks = trusted_jwks(&key);
    let stub = spawn_stub(engine_handler(key, json!({}))).await;
    let storage = SharedStorage::default();
    seed_activation(&storage, json!({ "id": "act-1", "deviceFingerprint": "fp-1" })).await;
    storage.set("revocation-list", REVOCATION_LIST_JSON).await.unwrap();
    storage.set(REVOCATION_FETCHED_AT_KEY, &now_unix().to_string()).await.unwrap();
    let client = client_for(&stub, &storage, &jwks).await;
    client.refresh_revocation_cache().await.unwrap();

    client.validate().await.expect("validate should succeed");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(stub.requests_to("revocation-list.json").is_empty());
}

// ── activate and transfer cache deviceMetadata and userRef ────────────────

#[tokio::test]
async fn activate_sends_and_caches_device_metadata_and_user_ref() {
    let key = KeyPair::from_seed(Seed::generate());
    let jwks = trusted_jwks(&key);
    let stub = spawn_stub(engine_handler(key, json!({}))).await;
    let storage = SharedStorage::default();
    storage.set("license-id", LICENSE_ID).await.unwrap();
    let client = client_with(&stub, &storage, &jwks, Some("user-config"));
    let metadata = json!({ "motherboardUuid": "mb-1" });

    client
        .activate(ActivateInput {
            device_fingerprint: Some("fp-1".into()),
            device_name: None,
            device_metadata: Some(metadata.clone()),
            user_ref: None,
        })
        .await
        .expect("activate should succeed");
    let sent = stub.requests_to("/activate")[0].json();
    assert_eq!(sent["userRef"], "user-config");
    assert_eq!(sent["deviceMetadata"], metadata);
    let cached = cached_activation(&storage).await;
    assert_eq!(cached["deviceMetadata"], metadata);
    assert_eq!(cached["userRef"], "user-config");

    client
        .activate(ActivateInput {
            device_fingerprint: Some("fp-1".into()),
            device_name: None,
            device_metadata: None,
            user_ref: Some("user-input".into()),
        })
        .await
        .expect("activate should succeed");
    assert_eq!(stub.requests_to("/activate")[1].json()["userRef"], "user-input");
    assert_eq!(cached_activation(&storage).await["userRef"], "user-input");
}

#[tokio::test]
async fn transfer_keeps_the_user_ref_and_caches_the_new_device_metadata() {
    let key = KeyPair::from_seed(Seed::generate());
    let jwks = trusted_jwks(&key);
    let stub = spawn_stub(engine_handler(key, json!({}))).await;
    let storage = SharedStorage::default();
    seed_activation(&storage, json!({
        "id": "act-1", "deviceFingerprint": "fp-1",
        "deviceMetadata": { "motherboardUuid": "old" }, "userRef": "user-a",
    }))
    .await;
    let client = client_for(&stub, &storage, &jwks).await;
    let new_md = json!({ "motherboardUuid": "new" });

    client
        .transfer_to(TransferOptions {
            to_device_fingerprint: Some("fp-2".into()),
            to_device_metadata: Some(new_md.clone()),
            ..Default::default()
        })
        .await
        .expect("transfer should succeed");
    let cached = cached_activation(&storage).await;
    assert_eq!(cached["deviceFingerprint"], "fp-2");
    assert_eq!(cached["userRef"], "user-a");
    assert_eq!(cached["deviceMetadata"], new_md);
}

/// Old caches (no deviceMetadata / userRef) still deserialize and validate.
#[tokio::test]
async fn an_old_cache_entry_still_validates() {
    let key = KeyPair::from_seed(Seed::generate());
    let jwks = trusted_jwks(&key);
    let stub = spawn_stub(engine_handler(key, json!({}))).await;
    let storage = SharedStorage::default();
    seed_activation(&storage, json!({ "id": "act-1", "deviceFingerprint": "fp-1", "token": "x" })).await;
    let client = client_for(&stub, &storage, &jwks).await;
    assert!(client.validate().await.expect("validate should succeed").valid);
    let sent = stub.requests_to("/validate")[0].json();
    assert!(sent.get("userRef").is_none());
}
