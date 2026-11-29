# authvon-core

Network-agnostic Ed25519 verification core for the
[Authvon](https://trexolab.com/products/authvon) licensing engine.

No networking, no filesystem, no clock access. Hand it bytes and a public key; it
tells you whether they verify. That constraint is the point of the crate: it is what
lets the same verification logic run natively, inside WebAssembly, and across an FFI
boundary without a second implementation drifting from the first.

**Most Rust applications want the `authvon` crate instead**: it is the SDK (activation,
validation, leases, downloads) and wraps this crate with an async HTTP transport.
Depend on `authvon-core` directly only when you need to verify something you
already hold.

## Install

Version 0.7.0 is not published to crates.io yet. Until it is, depend on a local
checkout of the repository by path:

```toml
[dependencies]
authvon-core = { path = "../sdk-rust/authvon-core" }
```

## Example

Verify a domain token (the browser-licensing token) against a host. The caller
supplies the key, the token and the current time; the crate reads nothing itself:

```rust,no_run
use authvon_core::{from_jwks_json, verify_domain_token, DomainVerifyOptions};

# fn run(jwks_json: &str, domain_token: &str, now_unix: i64) -> Result<(), authvon_core::AuthvonError> {
// The JSON from the server's /v1/.well-known/jwks.json, fetched by you.
let public_key = from_jwks_json(jwks_json)?;

let result = verify_domain_token(
    domain_token,
    &DomainVerifyOptions {
        public_key,
        host: "app.example.com".to_string(),
        enforcement: None, // follow the token's own mode
        now_unix,          // seconds since the Unix epoch, supplied by you
        expected_issuer: None,
    },
)?;
if !result.licensed {
    eprintln!("unlicensed: {:?}", result.reason);
}
# Ok(())
# }
```

## What it verifies

| Input | Function |
|---|---|
| Offline activation token | `verify_activation_token` |
| Floating-lease token | `verify_floating_lease_token` |
| Domain-bound token (browser licensing) | `verify_domain_token` |
| Signed revocation list | `parse_and_verify` |
| Signed response attestation | `verify_attestation` |

Plus the supporting pieces those need and callers often want directly:
`host_matches` for exact / `*.`-wildcard / loopback host matching,
`compute_fingerprint` for canonical licence fingerprints, `canonical_json` for
byte-stable serialisation, `generate_nonce` / `verify_echoed_nonce` for anti-replay,
and `skew_ms` for clock-skew checks.

Public keys come from `from_raw_b64url`, `from_spki_pem`, or `from_jwks_json` — the
last accepts a whole JWKS document and returns the key set, which is what makes
surviving a signing-key rotation possible rather than fatal.

## Why the canonical JSON is exact

Attested responses are verified against a digest of their own body, so this crate's
JSON serialisation has to reproduce the server's `JSON.stringify` byte for byte.
`serde_json` is therefore built with `arbitrary_precision`: without it a number
round-trips through `f64` and re-serialises in exponent notation (`1e-6` where the
engine wrote `0.000001`), and any attested payload echoing a client-supplied float
would fail verification permanently, with no offline fallback. The cross-language
golden vectors in `tests/t6_1c_canonical_json_vectors.rs` pin that down.

## Errors

One `AuthvonError` type, shared with the `authvon` crate, so a verification failure
reads the same whether the bytes arrived over the network or off a disk.

## Documentation

See [`docs/core.md`](https://github.com/trexolab-solution/authvon-rust-sdk/blob/main/docs/core.md) in the source repository for embedding, FFI and wasm notes.

## License

Apache-2.0.
