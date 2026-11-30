//! The Rust client collects the device identity itself, sends the
//! current device on validate, and falls back to the cached fingerprint only when
//! the host exposes none. Same loopback stub pattern as `t9_1_revocation_fetch.rs`.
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
use authvon::{
    AcquireSeatOptions, ActivateInput, AuthvonClient, ClientConfig, MemoryAdapter, StorageAdapter,
    TransferOptions, ValidateOptions,
};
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

// ── device identity ────────────────────────────────────────────────────────

use authvon::{HostFacts, HostProbe};

struct FixedProbe(HostFacts);
impl HostProbe for FixedProbe {
    fn read(&self) -> HostFacts {
        self.0.clone()
    }
}

fn laptop() -> HostFacts {
    HostFacts {
        machine_id: Some("machine-1".into()),
        host_name: Some("alice-laptop".into()),
        mac_address: Some("AA:BB:CC".into()),
        ..Default::default()
    }
}

fn client_with_probe(stub: &Stub, storage: &SharedStorage, jwks: &str, facts: HostFacts) -> AuthvonClient {
    let config = ClientConfig::new(stub.base_url(), "lic_test_key")
        .with_public_key(jwks)
        .with_encrypt_cache(false)
        .with_storage(authvon::Storage::Custom(Box::new(storage.clone())))
        .with_timeout(Duration::from_secs(5))
        .with_device_probe(Arc::new(FixedProbe(facts)));
    AuthvonClient::new(config).expect("client")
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

#[tokio::test]
async fn activate_without_arguments_sends_the_collected_identity() {
    let key = test_key();
    let stub = spawn_stub(identity_handler(Arc::clone(&key))).await;
    let storage = SharedStorage::default();
    let client = client_with_probe(&stub, &storage, &trusted_jwks(&key), laptop());

    client.activate(ActivateInput::default()).await.expect("activate");

    let sent = stub.requests_to("/activate")[0].json();
    assert_eq!(sent["deviceFingerprint"], json!(authvon_core::device_fingerprint("machine-1", "prod-1")));
    assert_eq!(sent["deviceName"], json!("alice-laptop"));
    assert_eq!(
        sent["deviceMetadata"]["macAddress"],
        json!(authvon_core::hash_component("macAddress", "AA:BB:CC", "prod-1").unwrap())
    );
    assert!(!sent.to_string().contains("AA:BB:CC"), "no raw component leaves the device");
}

#[tokio::test]
async fn an_explicit_fingerprint_wins() {
    let key = test_key();
    let stub = spawn_stub(identity_handler(Arc::clone(&key))).await;
    let client = client_with_probe(&stub, &SharedStorage::default(), &trusted_jwks(&key), laptop());
    let input = ActivateInput { device_fingerprint: Some("custom-fp".into()), ..Default::default() };
    client.activate(input).await.expect("activate");
    assert_eq!(stub.requests_to("/activate")[0].json()["deviceFingerprint"], json!("custom-fp"));
}

#[tokio::test]
async fn activate_without_identity_sends_nothing() {
    let key = test_key();
    let stub = spawn_stub(identity_handler(Arc::clone(&key))).await;
    let client = client_with_probe(&stub, &SharedStorage::default(), &trusted_jwks(&key), HostFacts::default());
    let err = client.activate(ActivateInput::default()).await.unwrap_err();
    assert!(format!("{err:?}").contains("DEVICE_FINGERPRINT_REQUIRED"), "{err:?}");
    assert!(stub.requests_to("/activate").is_empty(), "nothing was sent");
}

#[tokio::test]
async fn validate_sends_the_current_device_not_the_cached_one() {
    let key = test_key();
    let stub = spawn_stub(identity_handler(Arc::clone(&key))).await;
    let storage = SharedStorage::default();
    storage.set("activation", &json!({ "id": "act-1", "deviceFingerprint": "copied-from-another-machine" }).to_string()).await.unwrap();
    let client = client_with_probe(&stub, &storage, &trusted_jwks(&key), laptop());

    client.validate().await.expect("validate");

    let sent = stub.requests_to("/validate")[0].json();
    assert_eq!(sent["deviceFingerprint"], json!(authvon_core::device_fingerprint("machine-1", "prod-1")));
}

#[tokio::test]
async fn validate_falls_back_to_the_cached_fingerprint_when_no_identity_exists() {
    let key = test_key();
    let stub = spawn_stub(identity_handler(Arc::clone(&key))).await;
    let storage = SharedStorage::default();
    storage.set("activation", &json!({ "id": "act-1", "deviceFingerprint": "cached-fp" }).to_string()).await.unwrap();
    let client = client_with_probe(&stub, &storage, &trusted_jwks(&key), HostFacts::default());

    client.validate().await.expect("validate");

    assert_eq!(stub.requests_to("/validate")[0].json()["deviceFingerprint"], json!("cached-fp"));
}

// ── fix round 1: no empty fingerprint, no swallowed identity errors ──

fn failing_license_lookup_handler() -> Handler {
    Arc::new(|req: &Request| {
        if req.path.ends_with("/v1/licenses/me") {
            return http(500, r#"{"success":false,"error":{"code":"BOOM","message":"down"}}"#);
        }
        not_found()
    })
}

/// Identity handler plus a `/transfer` answer that echoes the fingerprints.
fn transfer_handler(key: Arc<KeyPair>) -> Handler {
    let base = identity_handler(key);
    Arc::new(move |req: &Request| {
        if req.path.ends_with("/transfer") {
            let body = req.json();
            let record = |id: &str, fp: &Value, status: &str| json!({
                "id": id, "licenseId": LICENSE_ID, "deviceFingerprint": fp, "status": status,
                "activatedAt": "2026-10-12T00:00:00.000Z",
            });
            let data = json!({
                "from": record("act-1", &body["fromDeviceFingerprint"], "transferred"),
                "to": record("act-2", &body["toDeviceFingerprint"], "active"),
                "transfersRemaining": null,
            });
            return http(200, &json!({ "success": true, "data": data }).to_string());
        }
        base(req)
    })
}

struct PanicProbe;
impl HostProbe for PanicProbe {
    fn read(&self) -> HostFacts {
        panic!("probe exploded");
    }
}

#[tokio::test]
async fn validate_without_identity_or_cache_errors_locally_and_sends_nothing() {
    let key = test_key();
    let stub = spawn_stub(identity_handler(Arc::clone(&key))).await;
    let client = client_with_probe(&stub, &SharedStorage::default(), &trusted_jwks(&key), HostFacts::default());

    let err = client.validate().await.unwrap_err();

    assert!(format!("{err:?}").contains("DEVICE_FINGERPRINT_REQUIRED"), "{err:?}");
    assert!(stub.requests_to("/validate").is_empty(), "no request, never an empty fingerprint");
}

#[tokio::test]
async fn a_probe_failure_falls_to_the_offline_token_and_never_sends_the_cached_fingerprint() {
    let key = test_key();
    let stub = spawn_stub(identity_handler(Arc::clone(&key))).await;
    let storage = SharedStorage::default();
    storage
        .set(
            "activation",
            &json!({
                "id": "act-1",
                "deviceFingerprint": "copied-fp",
                "token": include_str!("../../fixtures/activation_token.jwt").trim(),
            })
            .to_string(),
        )
        .await
        .unwrap();
    storage.set("revocation-fetched-at", &now_unix().to_string()).await.unwrap();
    let config = ClientConfig::new(stub.base_url(), "lic_test_key")
        .with_public_key(JWKS_JSON)
        .with_encrypt_cache(false)
        .with_storage(authvon::Storage::Custom(Box::new(storage.clone())))
        .with_timeout(Duration::from_secs(5))
        .with_device_probe(Arc::new(PanicProbe));
    let client = AuthvonClient::new(config).expect("client");

    let result = client.validate().await.expect("validates offline from the cached token");

    assert!(result.valid, "{result:?}");
    assert!(stub.requests_to("/validate").is_empty(), "no online request carried a fingerprint");
}

#[tokio::test]
async fn a_failed_product_lookup_does_not_fall_back_to_the_cached_fingerprint() {
    let stub = spawn_stub(failing_license_lookup_handler()).await;
    let storage = SharedStorage::default();
    storage.set("license-id", LICENSE_ID).await.unwrap();
    storage.set("activation", &json!({ "id": "act-1", "deviceFingerprint": "copied-fp" }).to_string()).await.unwrap();
    let client = client_with_probe(&stub, &storage, JWKS_JSON, laptop());

    let result = client.validate().await;

    assert!(result.is_err(), "{result:?}");
    assert!(stub.requests_to("/validate").is_empty(), "the cached fingerprint was not sent");
}

#[tokio::test]
async fn validate_sends_hashed_device_metadata() {
    let key = test_key();
    let stub = spawn_stub(identity_handler(Arc::clone(&key))).await;
    let client = client_with_probe(&stub, &SharedStorage::default(), &trusted_jwks(&key), laptop());

    client.validate().await.expect("validate");

    let sent = stub.requests_to("/validate")[0].json();
    assert_eq!(
        sent["deviceMetadata"]["macAddress"],
        json!(authvon_core::hash_component("macAddress", "AA:BB:CC", "prod-1").unwrap())
    );
    assert!(!sent.to_string().contains("AA:BB:CC"));
}

#[tokio::test]
async fn transfer_to_defaults_the_target_to_this_device() {
    let key = test_key();
    let stub = spawn_stub(transfer_handler(Arc::clone(&key))).await;
    let storage = SharedStorage::default();
    storage.set("activation", &json!({ "id": "act-1", "deviceFingerprint": "old-fp" }).to_string()).await.unwrap();
    let client = client_with_probe(&stub, &storage, &trusted_jwks(&key), laptop());

    client.transfer_to(TransferOptions::default()).await.expect("transfer");

    let sent = stub.requests_to("/transfer")[0].json();
    assert_eq!(sent["fromDeviceFingerprint"], json!("old-fp"));
    assert_eq!(sent["toDeviceFingerprint"], json!(authvon_core::device_fingerprint("machine-1", "prod-1")));
    assert_eq!(sent["toDeviceName"], json!("alice-laptop"));
    assert!(sent["toDeviceMetadata"]["macAddress"].is_string());
}

#[tokio::test]
async fn transfer_to_explicit_target_overrides_the_device() {
    let key = test_key();
    let stub = spawn_stub(transfer_handler(Arc::clone(&key))).await;
    let storage = SharedStorage::default();
    storage.set("activation", &json!({ "id": "act-1", "deviceFingerprint": "old-fp" }).to_string()).await.unwrap();
    let client = client_with_probe(&stub, &storage, &trusted_jwks(&key), laptop());

    let opts = TransferOptions { to_device_fingerprint: Some("target-fp".into()), ..Default::default() };
    client.transfer_to(opts).await.expect("transfer");

    assert_eq!(stub.requests_to("/transfer")[0].json()["toDeviceFingerprint"], json!("target-fp"));
}

#[tokio::test]
async fn transfer_to_without_identity_errors_and_sends_nothing() {
    let key = test_key();
    let stub = spawn_stub(transfer_handler(Arc::clone(&key))).await;
    let storage = SharedStorage::default();
    storage.set("activation", &json!({ "id": "act-1", "deviceFingerprint": "old-fp" }).to_string()).await.unwrap();
    let client = client_with_probe(&stub, &storage, &trusted_jwks(&key), HostFacts::default());

    let err = client.transfer_to(TransferOptions::default()).await.unwrap_err();

    assert!(format!("{err:?}").contains("DEVICE_FINGERPRINT_REQUIRED"), "{err:?}");
    assert!(stub.requests_to("/transfer").is_empty());
}

#[tokio::test]
async fn an_offline_seat_sends_the_current_device_fingerprint() {
    let key = test_key();
    let stub = spawn_stub(identity_handler(Arc::clone(&key))).await;
    let storage = SharedStorage::default();
    storage.set("activation", &json!({ "id": "act-1", "deviceFingerprint": "copied-fp" }).to_string()).await.unwrap();
    let client = client_with_probe(&stub, &storage, &trusted_jwks(&key), laptop());

    // The stub has no acquire-seat answer; the request body is what is under test.
    let _ = client.acquire_seat(AcquireSeatOptions { offline: Some(true), ..Default::default() }).await;

    let sent = stub.requests_to("/acquire-seat")[0].json();
    assert_eq!(sent["deviceFingerprint"], json!(authvon_core::device_fingerprint("machine-1", "prod-1")));
}

#[tokio::test]
async fn an_offline_seat_without_identity_errors_and_sends_nothing() {
    let key = test_key();
    let stub = spawn_stub(identity_handler(Arc::clone(&key))).await;
    let client = client_with_probe(&stub, &SharedStorage::default(), &trusted_jwks(&key), HostFacts::default());

    let err = client
        .acquire_seat(AcquireSeatOptions { offline: Some(true), ..Default::default() })
        .await
        .unwrap_err();

    assert!(format!("{err:?}").contains("DEVICE_FINGERPRINT_REQUIRED"), "{err:?}");
    assert!(stub.requests_to("/acquire-seat").is_empty());
}

// ── offline validation checks the device (aud) ─────────────────────────────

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

async fn offline_client(aud: &str, source: Option<&str>, probe: Arc<dyn HostProbe>) -> (Stub, AuthvonClient) {
    let key = test_key();
    let stub = spawn_stub(lookup_only_handler()).await;
    let storage = SharedStorage::default();
    let mut entry = json!({ "id": "act-1", "deviceFingerprint": "fp-x", "token": activation_token_for(&key, aud) });
    if let Some(source) = source {
        entry["fingerprintSource"] = json!(source);
    }
    storage.set("activation", &entry.to_string()).await.unwrap();
    storage.set("revocation-fetched-at", &now_unix().to_string()).await.unwrap();
    let config = ClientConfig::new(stub.base_url(), "lic_test_key")
        .with_public_key(&trusted_jwks(&key))
        .with_encrypt_cache(false)
        .with_storage(authvon::Storage::Custom(Box::new(storage)))
        .with_timeout(Duration::from_secs(5))
        .with_device_probe(probe);
    (stub, AuthvonClient::new(config).expect("client"))
}

fn machine(id: &str) -> Arc<dyn HostProbe> {
    Arc::new(FixedProbe(HostFacts { machine_id: Some(id.into()), ..Default::default() }))
}

fn device_a() -> String {
    authvon_core::device_fingerprint("machine-A", "prod-1")
}

#[tokio::test]
async fn a_derived_cache_copied_from_device_a_fails_on_device_b() {
    let (_stub, client) = offline_client(&device_a(), Some("derived"), machine("machine-B")).await;
    let err = client.validate().await.unwrap_err();
    assert!(format!("{err:?}").contains("FINGERPRINT_MISMATCH"), "{err:?}");
}

#[tokio::test]
async fn the_same_device_validates_offline() {
    let (_stub, client) = offline_client(&device_a(), Some("derived"), machine("machine-A")).await;
    let result = client.validate().await.expect("same device validates offline");
    assert!(result.valid, "{result:?}");
    assert_eq!(result.code, authvon::ValidationCode::OfflineValid);
}

#[tokio::test]
async fn an_override_activation_validates_offline_on_any_device() {
    let (_stub, client) = offline_client("custom", Some("override"), machine("machine-B")).await;
    let result = client.validate().await.expect("override: check skipped");
    assert!(result.valid, "{result:?}");
}

#[tokio::test]
async fn an_old_cache_entry_without_the_source_is_never_rejected() {
    let (_stub, client) = offline_client(&device_a(), None, machine("machine-B")).await;
    let result = client.validate().await.expect("unknown source: check skipped");
    assert!(result.valid, "{result:?}");
}

#[tokio::test]
async fn an_explicit_fingerprint_is_compared_with_the_token_audience() {
    let (_stub, client) = offline_client("custom", Some("override"), machine("machine-B")).await;
    let ok = ValidateOptions { device_fingerprint: Some("custom".into()), ..Default::default() };
    assert!(client.validate_with(ok).await.expect("matching option").valid);

    let bad = ValidateOptions { device_fingerprint: Some("other".into()), ..Default::default() };
    let err = client.validate_with(bad).await.unwrap_err();
    assert!(format!("{err:?}").contains("FINGERPRINT_MISMATCH"), "{err:?}");
}

#[tokio::test]
async fn activate_with_an_override_then_offline_validate_is_valid() {
    let key = test_key();
    let stub = spawn_stub(identity_handler(Arc::clone(&key))).await;
    let storage = SharedStorage::default();
    let client = client_with_probe(&stub, &storage, &trusted_jwks(&key), laptop());
    client
        .activate(ActivateInput { device_fingerprint: Some("custom".into()), ..Default::default() })
        .await
        .expect("activate");
    let cached: Value = serde_json::from_str(&storage.get("activation").await.unwrap().unwrap()).unwrap();
    assert_eq!(cached["fingerprintSource"], json!("override"));
    // Re-sign the cached token for the override and take the network away.
    let mut cached = cached;
    cached["token"] = json!(activation_token_for(&key, "custom"));
    storage.set("activation", &cached.to_string()).await.unwrap();
    storage.set("revocation-fetched-at", &now_unix().to_string()).await.unwrap();
    let offline_stub = spawn_stub(lookup_only_handler()).await;
    let config = ClientConfig::new(offline_stub.base_url(), "lic_test_key")
        .with_public_key(&trusted_jwks(&key))
        .with_encrypt_cache(false)
        .with_storage(authvon::Storage::Custom(Box::new(storage.clone())))
        .with_timeout(Duration::from_secs(5))
        .with_device_probe(Arc::new(FixedProbe(laptop())));
    let result = AuthvonClient::new(config).unwrap().validate().await.expect("override activation validates offline");
    assert!(result.valid, "{result:?}");

    let activated = stub.requests_to("/activate")[0].json();
    assert_eq!(activated["deviceFingerprint"], json!("custom"));
}

#[tokio::test]
async fn a_derived_activation_records_the_source() {
    let key = test_key();
    let stub = spawn_stub(identity_handler(Arc::clone(&key))).await;
    let storage = SharedStorage::default();
    let client = client_with_probe(&stub, &storage, &trusted_jwks(&key), laptop());
    client.activate(ActivateInput::default()).await.expect("activate");
    let cached: Value = serde_json::from_str(&storage.get("activation").await.unwrap().unwrap()).unwrap();
    assert_eq!(cached["fingerprintSource"], json!("derived"));
}

#[tokio::test]
async fn no_derivable_identity_keeps_offline_validation_working() {
    let (_stub, client) = offline_client(&device_a(), Some("derived"), Arc::new(FixedProbe(HostFacts::default()))).await;
    let result = client.validate().await.expect("no identity: check skipped");
    assert!(result.valid, "{result:?}");
}

#[tokio::test]
async fn a_probe_failure_skips_the_offline_device_check() {
    let (_stub, client) = offline_client(&device_a(), Some("derived"), Arc::new(PanicProbe)).await;
    let result = client.validate().await.expect("probe failure: check skipped");
    assert!(result.valid, "{result:?}");
}

// ── soft-binding accept lifts the offline check ──────────────

type Mode = Arc<Mutex<Option<Value>>>;

/// `/me` answers; `/validate` answers the attested data in `mode`, or 404 (network down) when `None`.
fn switchable_handler(key: Arc<KeyPair>, mode: Mode) -> Handler {
    Arc::new(move |req: &Request| {
        if req.path.ends_with("/v1/licenses/me") {
            return http(200, &json!({ "success": true, "data": {
                "id": LICENSE_ID, "licenseKey": "lic_test_key", "productId": "prod-1", "policyId": "p",
                "customerExternalId": "c", "status": "active", "fingerprint": "lf" } }).to_string());
        }
        if req.path.ends_with("/validate") {
            if let Some(data) = mode.lock().unwrap().clone() {
                let nonce = req.json()["nonce"].as_str().unwrap_or_default().to_string();
                return http(200, &attested(&key, data, &nonce));
            }
        }
        not_found()
    })
}

async fn soft_client(probe: Arc<dyn HostProbe>) -> (Stub, SharedStorage, Mode, AuthvonClient) {
    let key = test_key();
    let mode: Mode = Arc::new(Mutex::new(None));
    let stub = spawn_stub(switchable_handler(Arc::clone(&key), Arc::clone(&mode))).await;
    let storage = SharedStorage::default();
    let entry = json!({ "id": "act-1", "deviceFingerprint": "fp-x", "fingerprintSource": "derived",
        "token": activation_token_for(&key, &device_a()) });
    storage.set("activation", &entry.to_string()).await.unwrap();
    storage.set("revocation-fetched-at", &now_unix().to_string()).await.unwrap();
    let config = ClientConfig::new(stub.base_url(), "lic_test_key")
        .with_public_key(&trusted_jwks(&key))
        .with_encrypt_cache(false)
        .with_storage(authvon::Storage::Custom(Box::new(storage.clone())))
        .with_timeout(Duration::from_secs(5))
        .with_device_probe(probe);
    (stub, storage, mode, AuthvonClient::new(config).expect("client"))
}

async fn accepted_flag(storage: &SharedStorage) -> Option<bool> {
    let cached: Value = serde_json::from_str(&storage.get("activation").await.unwrap().unwrap()).unwrap();
    cached.get("deviceChangeAccepted").and_then(Value::as_bool)
}

fn soft_accept() -> Value {
    json!({ "valid": true, "code": "VALID", "deviceChanged": true, "deviceRebaselined": false })
}

#[tokio::test]
async fn a_soft_accept_of_a_changed_device_lets_the_cache_validate_offline_there() {
    let (_stub, storage, mode, client) = soft_client(machine("machine-B")).await;
    let err = client.validate().await.unwrap_err();
    assert!(format!("{err:?}").contains("FINGERPRINT_MISMATCH"), "never accepted yet: {err:?}");

    *mode.lock().unwrap() = Some(soft_accept());
    assert!(client.validate().await.expect("soft accept online").valid);
    assert_eq!(accepted_flag(&storage).await, Some(true));

    *mode.lock().unwrap() = None;
    let offline = client.validate().await.expect("offline after a soft accept");
    assert_eq!(offline.code, authvon::ValidationCode::OfflineValid);
}

#[tokio::test]
async fn the_soft_accept_flag_is_cleared_by_an_unchanged_validate_and_by_a_rebaseline() {
    for later in [
        json!({ "valid": true, "code": "VALID", "deviceChanged": false }),
        json!({ "valid": true, "code": "VALID", "deviceChanged": true, "deviceRebaselined": true }),
    ] {
        let (_stub, storage, mode, client) = soft_client(machine("machine-B")).await;
        *mode.lock().unwrap() = Some(soft_accept());
        client.validate().await.unwrap();
        assert_eq!(accepted_flag(&storage).await, Some(true));

        *mode.lock().unwrap() = Some(later);
        client.validate().await.unwrap();
        assert_eq!(accepted_flag(&storage).await, None);

        *mode.lock().unwrap() = None;
        let err = client.validate().await.unwrap_err();
        assert!(format!("{err:?}").contains("FINGERPRINT_MISMATCH"), "{err:?}");
    }
}

#[tokio::test]
async fn an_exact_or_rejected_result_never_sets_the_soft_accept_flag() {
    let (_stub, storage, mode, client) = soft_client(machine("machine-A")).await;
    *mode.lock().unwrap() = Some(json!({ "valid": true, "code": "VALID" }));
    client.validate().await.unwrap();
    assert_eq!(accepted_flag(&storage).await, None);
    *mode.lock().unwrap() = Some(json!({ "valid": false, "code": "DEVICE_BINDING_MISMATCH", "deviceChanged": true }));
    let _ = client.validate().await;
    assert_eq!(accepted_flag(&storage).await, None);
}

// ── the cache records where a fingerprint came from, and forgets a soft accept ──

async fn cached_entry(storage: &SharedStorage) -> Value {
    serde_json::from_str(&storage.get("activation").await.unwrap().unwrap()).unwrap()
}

#[tokio::test]
async fn transfer_to_records_the_fingerprint_source_and_drops_a_soft_accept() {
    let key = test_key();
    let stub = spawn_stub(transfer_handler(Arc::clone(&key))).await;
    let storage = SharedStorage::default();
    storage
        .set("activation", &json!({ "id": "act-1", "deviceFingerprint": "old-fp", "deviceChangeAccepted": true }).to_string())
        .await
        .unwrap();
    let client = client_with_probe(&stub, &storage, &trusted_jwks(&key), laptop());

    client.transfer_to(TransferOptions::default()).await.expect("transfer");
    let derived = cached_entry(&storage).await;
    assert_eq!(derived["fingerprintSource"], json!("derived"));
    assert!(derived.get("deviceChangeAccepted").is_none());

    let opts = TransferOptions { to_device_fingerprint: Some("target-fp".into()), ..Default::default() };
    client.transfer_to(opts).await.expect("transfer");
    assert_eq!(cached_entry(&storage).await["fingerprintSource"], json!("override"));
}

#[tokio::test]
async fn re_activation_clears_a_soft_accept_and_records_the_source() {
    let key = test_key();
    let stub = spawn_stub(identity_handler(Arc::clone(&key))).await;
    let storage = SharedStorage::default();
    storage
        .set("activation", &json!({ "id": "act-1", "deviceFingerprint": "old-fp", "deviceChangeAccepted": true }).to_string())
        .await
        .unwrap();
    let client = client_with_probe(&stub, &storage, &trusted_jwks(&key), laptop());

    client.activate(ActivateInput::default()).await.expect("activate");

    let entry = cached_entry(&storage).await;
    assert!(entry.get("deviceChangeAccepted").is_none(), "{entry}");
    assert_eq!(entry["fingerprintSource"], json!("derived"));
}

#[tokio::test]
async fn a_rebaseline_records_where_the_new_fingerprint_came_from() {
    let rebaselined = json!({ "valid": true, "code": "VALID", "deviceChanged": true, "deviceRebaselined": true });

    let (_stub, storage, mode, client) = soft_client(machine("machine-B")).await;
    let mut entry = cached_entry(&storage).await;
    entry["fingerprintSource"] = json!("override");
    storage.set("activation", &entry.to_string()).await.unwrap();
    *mode.lock().unwrap() = Some(rebaselined.clone());
    client.validate().await.unwrap();
    let derived = cached_entry(&storage).await;
    assert_eq!(derived["fingerprintSource"], json!("derived"));
    assert_eq!(derived["deviceFingerprint"], json!(authvon_core::device_fingerprint("machine-B", "prod-1")));

    let (_stub, storage, mode, client) = soft_client(machine("machine-B")).await;
    *mode.lock().unwrap() = Some(rebaselined);
    let opts = ValidateOptions { device_fingerprint: Some("custom".into()), ..Default::default() };
    client.validate_with(opts).await.unwrap();
    let explicit = cached_entry(&storage).await;
    assert_eq!(explicit["fingerprintSource"], json!("override"));
    assert_eq!(explicit["deviceFingerprint"], json!("custom"));
}

/// A 502 with an HTML body (a proxy error page) is a server error, not a parse failure:
/// it is retried, and `validate()` then falls back to the cached token. The TypeScript SDK
/// does the same (the TypeScript SDK's transport tests, the TypeScript SDK's client tests).
#[tokio::test]
async fn a_non_json_502_is_retried_and_validate_falls_back_offline() {
    let key = test_key();
    let handler: Handler = Arc::new(|_req: &Request| {
        let body = "<html><body>502 Bad Gateway</body></html>";
        format!(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    });
    let stub = spawn_stub(handler).await;
    let storage = SharedStorage::default();
    let entry = json!({ "id": "act-1", "deviceFingerprint": "fp-x", "token": activation_token_for(&key, &device_a()) });
    storage.set("activation", &entry.to_string()).await.unwrap();
    storage.set("revocation-fetched-at", &now_unix().to_string()).await.unwrap();
    let config = ClientConfig::new(stub.base_url(), "lic_test_key")
        .with_public_key(&trusted_jwks(&key))
        .with_encrypt_cache(false)
        .with_storage(authvon::Storage::Custom(Box::new(storage)))
        .with_timeout(Duration::from_secs(5))
        .with_device_probe(machine("machine-A"));
    let client = AuthvonClient::new(config).expect("client");

    let result = client.validate().await.expect("falls back to the cached token");
    assert_eq!(result.code, authvon::ValidationCode::OfflineValid);
    // One attempt plus three retries on the licence lookup.
    assert_eq!(stub.requests_to("/v1/licenses/me").len(), 4);
}

// ── activate keeps the offline token of the activation it re-confirms ─────────────────────────
//
// The server never sends a token with `activate`; the offline activation token arrives with a
// valid `validate()`, and the server limits how often it mints one per activation (1/24h by
// default). `activate()` used to rewrite the cached entry with no token, so activating again on a
// known device threw the token away and the next `validate()` could not bring it back for a day.

/// `/me` answers; every `/activate` answers with the next id in `ids` (the last one repeats),
/// optionally carrying a top-level `activationToken` next to the attested data.
fn activation_handler(key: Arc<KeyPair>, ids: Vec<&'static str>, server_token: Option<&'static str>) -> Handler {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    Arc::new(move |req: &Request| {
        if req.path.ends_with("/v1/licenses/me") {
            return http(200, &json!({ "success": true, "data": {
                "id": LICENSE_ID, "licenseKey": "lic_test_key", "productId": "prod-1", "policyId": "p",
                "customerExternalId": "c", "status": "active", "fingerprint": "lf" } }).to_string());
        }
        if req.path.ends_with("/activate") {
            let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let id = ids[n.min(ids.len() - 1)];
            let nonce = req.json()["nonce"].as_str().unwrap_or_default().to_string();
            let data = json!({ "id": id, "licenseId": LICENSE_ID, "deviceFingerprint": req.json()["deviceFingerprint"], "status": "active", "activatedAt": "2026-01-01T00:00:00Z" });
            let mut envelope: Value = serde_json::from_str(&attested(&key, data, &nonce)).unwrap();
            if let Some(token) = server_token {
                envelope["activationToken"] = json!(token);
            }
            return http(200, &envelope.to_string());
        }
        not_found()
    })
}

async fn seed_activation(storage: &SharedStorage, id: &str, token: Option<&str>) {
    let mut entry = json!({ "id": id, "deviceFingerprint": "fp-1" });
    if let Some(token) = token {
        entry["token"] = json!(token);
    }
    storage.set("activation", &entry.to_string()).await.unwrap();
}

#[tokio::test]
async fn activating_the_same_activation_again_keeps_the_cached_token() {
    let key = test_key();
    let stub = spawn_stub(activation_handler(Arc::clone(&key), vec!["act-1"], None)).await;
    let storage = SharedStorage::default();
    seed_activation(&storage, "act-1", Some("signed.offline.token")).await;
    let client = client_with_probe(&stub, &storage, &trusted_jwks(&key), laptop());

    client.activate(ActivateInput::default()).await.expect("activate");

    assert_eq!(client.activation_token().await.as_deref(), Some("signed.offline.token"));
}

#[tokio::test]
async fn activating_a_different_activation_does_not_keep_the_old_token() {
    let key = test_key();
    let stub = spawn_stub(activation_handler(Arc::clone(&key), vec!["act-2"], None)).await;
    let storage = SharedStorage::default();
    seed_activation(&storage, "act-1", Some("token.of.the.old.activation")).await;
    let client = client_with_probe(&stub, &storage, &trusted_jwks(&key), laptop());

    client.activate(ActivateInput::default()).await.expect("activate");

    assert_eq!(client.activation_token().await, None, "the old token belongs to another activation");
}

#[tokio::test]
async fn a_token_the_server_sends_with_activate_replaces_the_cached_one() {
    let key = test_key();
    let stub = spawn_stub(activation_handler(Arc::clone(&key), vec!["act-1"], Some("fresh.server.token"))).await;
    let storage = SharedStorage::default();
    seed_activation(&storage, "act-1", Some("signed.offline.token")).await;
    let client = client_with_probe(&stub, &storage, &trusted_jwks(&key), laptop());

    client.activate(ActivateInput::default()).await.expect("activate");

    assert_eq!(client.activation_token().await.as_deref(), Some("fresh.server.token"));
}

#[tokio::test]
async fn a_first_activation_has_no_token_yet() {
    let key = test_key();
    let stub = spawn_stub(activation_handler(Arc::clone(&key), vec!["act-1"], None)).await;
    let client = client_with_probe(&stub, &SharedStorage::default(), &trusted_jwks(&key), laptop());
    client.activate(ActivateInput::default()).await.expect("activate");
    assert_eq!(client.activation_token().await, None);
}

// ── max_retries ───────────────────────────────────────────────────────────────────────────────
//
// A device that is offline used to wait about 14 s before `validate()` fell back to its cached
// token: every request retries three times with a 1 s, 2 s and 4 s pause, and `validate()` makes two
// requests in a row. `with_max_retries(0)` is one attempt and no retry.

fn always_503() -> Handler {
    Arc::new(|_req: &Request| http(503, r#"{"success":false,"error":{"code":"DOWN","message":"down"}}"#))
}

fn retry_client(stub: &Stub, max_retries: u32) -> AuthvonClient {
    let config = ClientConfig::new(stub.base_url(), "lic_test_key")
        .with_public_key(JWKS_JSON)
        .with_encrypt_cache(false)
        .with_storage(authvon::Storage::Custom(Box::new(SharedStorage::default())))
        .with_timeout(Duration::from_secs(5))
        .with_max_retries(max_retries);
    AuthvonClient::new(config).expect("client")
}

#[test]
fn max_retries_defaults_to_three_and_is_limited_to_ten() {
    let new = || ClientConfig::new("http://127.0.0.1:9599", "lic_test_key");
    assert_eq!(new().max_retries, 3);
    assert_eq!(new().with_max_retries(0).max_retries, 0);
    assert_eq!(new().with_max_retries(7).max_retries, 7);
    assert_eq!(new().with_max_retries(99).max_retries, 10);
}

#[tokio::test]
async fn zero_max_retries_sends_one_request_and_does_not_pause() {
    let stub = spawn_stub(always_503()).await;
    let client = retry_client(&stub, 0);
    let started = std::time::Instant::now();
    assert!(client.ensure_license_id().await.is_err());
    assert_eq!(stub.requests_to("/v1/licenses/me").len(), 1);
    assert!(started.elapsed() < Duration::from_millis(900), "no 1 s pause before giving up");
}

#[tokio::test]
async fn one_max_retry_sends_two_requests() {
    let stub = spawn_stub(always_503()).await;
    let client = retry_client(&stub, 1);
    assert!(client.ensure_license_id().await.is_err());
    assert_eq!(stub.requests_to("/v1/licenses/me").len(), 2);
}
