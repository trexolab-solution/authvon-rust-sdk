//! Shared helpers for the core's integration tests that need a domain token
//! with claims the server-signed fixtures do not have (another `bind.enforcement`,
//! another licence status). Signs with an in-test Ed25519 key through
//! `ed25519-compact`, the library the core itself verifies with.

#![allow(dead_code)]

use authvon_core::crypto::b64url_encode;
use authvon_core::PublicKey;
use ed25519_compact::{KeyPair, Seed};
use serde_json::{json, Value};

/// Seconds since the epoch the minted tokens are valid around.
pub const MINT_NOW: i64 = 1_800_000_000;

/// The issuer every minted token carries, matching the fixtures.
pub const MINT_ISS: &str = "http://localhost:1360";

fn key_pair() -> KeyPair {
    KeyPair::from_seed(Seed::new([7u8; 32]))
}

/// The public key that verifies [`mint_domain_token`]'s tokens.
pub fn mint_public_key() -> PublicKey {
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(key_pair().pk.as_ref());
    PublicKey::from_bytes(bytes)
}

/// A domain token for `app.example.com` with feature `pro`, signed with the
/// in-test key, carrying the given `bind.enforcement` and `cur.status`.
pub fn mint_domain_token(enforcement: &str, status: &str) -> String {
    let header = json!({ "alg": "EdDSA", "typ": "JWT" });
    let payload = json!({
        "iss": MINT_ISS,
        "sub": "lic_test",
        "aud": "cust_test",
        "wmk": "cust_test",
        "jti": "jti_test",
        "exp": MINT_NOW + 3600,
        "iat": MINT_NOW,
        "nbf": MINT_NOW - 5,
        "pid": "prod_test",
        "fpr": "fingerprint_test",
        "immut": {
            "id": "lic_test",
            "product_id": "prod_test",
            "policy_id_at_creation": "pol_test",
            "customer_external_id": "cust_test",
            "created_at": "2026-01-01T00:00:00Z",
            "initial_features": ["pro"],
            "initial_expires_at": Value::Null,
            "initial_max_activations": 5,
        },
        "cur": {
            "status": status,
            "current_expires_at": Value::Null,
            "current_features": ["pro"],
        },
        "pol": {
            "type": "activation",
            "expires_at": Value::Null,
            "features": ["pro"],
        },
        "bind": {
            "type": "domain",
            "hosts": ["app.example.com"],
            "allow_localhost": false,
            "enforcement": enforcement,
        },
        "scope": "activation_domain",
    });
    let header_b64 = b64url_encode(header.to_string().as_bytes());
    let payload_b64 = b64url_encode(payload.to_string().as_bytes());
    let message = format!("{header_b64}.{payload_b64}");
    let signature = key_pair().sk.sign(message.as_bytes(), None);
    format!("{message}.{}", b64url_encode(signature.as_ref()))
}
