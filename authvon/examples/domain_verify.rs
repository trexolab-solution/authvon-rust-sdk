//! Real-world usage — Rust SDK (`authvon`)
//! Domain-bound license verification: same signed token, same Rust core as the
//! TS SDK — verified locally, no network at runtime, Ed25519-signed.
//!
//! Run:  cargo run -p authvon --example domain_verify

use authvon::{verify_domain_token, DomainVerifyOptions};

fn main() {
    // In production: token comes from your backend; the public key is baked in
    // or fetched once from /v1/.well-known/jwks.json. Here we use a signed fixture.
    let token = include_str!("../../fixtures/domain_token.jwt").trim();
    let raw_public_key = include_str!("../../fixtures/public_key.b64url.txt");

    // A fixed "now" (seconds) keeps the example deterministic; leave it `None` to use
    // the local clock.
    let now_unix = Some(1_800_000_000);

    // Token is bound to hosts ["app.example.com", "*.example.org"] + localhost.
    for host in ["app.example.com", "dash.example.org", "localhost", "attacker.com"] {
        let opts = DomainVerifyOptions {
            // A raw base64url key, a PEM SPKI key or a JWKS document — same as TypeScript.
            public_key: raw_public_key.trim().to_string(),
            host: host.to_string(),
            enforcement: None, // use the token's own mode (degraded → never errors)
            now_unix,
            expected_issuer: None,
        };
        let r = verify_domain_token(token, &opts).unwrap();
        let verdict = if r.licensed {
            "✓ licensed".to_string()
        } else {
            format!("✗ blocked ({})", r.reason.clone().unwrap_or_default())
        };
        // host / hosts / enforcement: what was checked, against which allow-list, in which mode.
        println!("  {:<20} → {}  enforcement={}  features={:?}", host, verdict, r.enforcement, r.features);
    }
}
