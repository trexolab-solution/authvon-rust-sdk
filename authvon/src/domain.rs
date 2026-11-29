//! Layer-5 domain binding: offline verification of a
//! signed `activation_domain` token, and the opt-in usage report.
//!
//! Both functions mirror the TypeScript SDK's `verifyDomainToken` and
//! `reportDomainUsage` (the TypeScript SDK's domain module, the TypeScript SDK's report module):
//! same inputs, same result, same endpoint.

use authvon_core::{
    from_raw_b64url, from_spki_pem, verify_domain_token as core_verify_domain_token, AuthvonError,
    DomainVerifyOptions as CoreDomainVerifyOptions, DomainVerifyResult, PublicKey,
};

use crate::attest;
use crate::client::now_unix;

/// Options for [`verify_domain_token`] — the same fields as the TypeScript SDK's
/// `DomainVerifyOptions`.
#[derive(Debug, Clone, Default)]
pub struct DomainVerifyOptions {
    /// Ed25519 key material: a base64url raw key, a PEM SPKI key, or a JWKS document
    /// (`{"keys":[...]}`, every key tried, so a token signed before a key rotation still
    /// verifies). Bake it into the app or fetch `/v1/.well-known/jwks.json` once.
    pub public_key: String,
    /// The host the app runs on (e.g. the page's hostname).
    pub host: String,
    /// `"degraded"` or `"hard_block"`; overrides the token's own `bind.enforcement`.
    /// `None` uses the token's mode, which defaults to `"degraded"`.
    pub enforcement: Option<String>,
    /// Current time, seconds since the Unix epoch. `None` uses the local clock
    /// (uncorrected — this standalone function has no client to measure skew with).
    pub now_unix: Option<i64>,
    /// The issuer the token must carry: the
    /// deployment's public origin, e.g. `https://licenses.example.com`. A token
    /// whose `iss` differs (ASCII case and one trailing slash ignored) fails with
    /// reason `ISSUER_MISMATCH` — `licensed: false` under `"degraded"`, an error
    /// under `"hard_block"` (the caller's or the token's own `bind.enforcement`). `None` or an empty string skips the check.
    pub expected_issuer: Option<String>,
}

/// Verifies a domain token offline: Ed25519 signature and expiry, scope
/// `activation_domain`, the issuer when [`DomainVerifyOptions::expected_issuer`] is set,
/// then the host against the token's `bind.hosts`. Under
/// `"degraded"` enforcement a failure returns `licensed: false` with a `reason`; under
/// `"hard_block"` it returns `Err(AuthvonError::DomainBlocked(reason))`. Unusable key
/// material is an error in both modes.
///
/// With a JWKS document listing several keys, each key is tried (the token's `kid`
/// first): a key whose signature does not match moves on to the next one; the first key
/// whose signature matches decides the result, under the caller's enforcement. When no
/// key matches, the result is the first key's "no match" answer. The TypeScript SDK
/// does the same (`verifyDomainTokenAcrossKeys`).
pub fn verify_domain_token(
    token: &str,
    opts: &DomainVerifyOptions,
) -> Result<DomainVerifyResult, AuthvonError> {
    let now = opts.now_unix.unwrap_or_else(now_unix);
    let template = CoreDomainVerifyOptions {
        public_key: PublicKey::from_bytes([0; 32]),
        host: opts.host.clone(),
        enforcement: opts.enforcement.clone(),
        now_unix: now,
        expected_issuer: opts.expected_issuer.clone(),
    };
    let trimmed = opts.public_key.trim();
    if !trimmed.starts_with('{') {
        // Not a JWKS document: exactly one key, no rotation ambiguity.
        let key = if trimmed.starts_with("-----BEGIN") {
            from_spki_pem(trimmed)?
        } else {
            from_raw_b64url(trimmed)?
        };
        return core_verify_domain_token(token, &retarget(&template, key));
    }

    let keys = attest::parse_jwks_keys(trimmed)?;
    let ordered = attest::order_keys(token, &keys);

    for k in &ordered {
        let key = match attest::key_material_to_public_key(&k.x) {
            Ok(key) => key,
            Err(_) => continue,
        };
        // Enforcement only decides how a failure is reported, never whether the check
        // passes, so forcing `hard_block` here tells "wrong key" (a signature error)
        // apart from "right key, genuine failure" (any other error).
        let forced = CoreDomainVerifyOptions {
            enforcement: Some("hard_block".to_string()),
            ..retarget(&template, key)
        };
        match core_verify_domain_token(token, &forced) {
            Ok(result) => return Ok(result),
            Err(err) if is_wrong_key(&err) => continue,
            Err(_) => return core_verify_domain_token(token, &retarget(&template, key)),
        }
    }

    // No key in the set verified this token's signature.
    let fallback_key = attest::key_material_to_public_key(&ordered[0].x)?;
    core_verify_domain_token(token, &retarget(&template, fallback_key))
}

/// `true` iff `err` is what a forced-`"hard_block"` verification returns for a signature
/// that does not match the key (the core re-wraps every failure as `DomainBlocked`).
fn is_wrong_key(err: &AuthvonError) -> bool {
    matches!(err, AuthvonError::DomainBlocked(reason) if reason == "INVALID_SIGNATURE")
}

fn retarget(template: &CoreDomainVerifyOptions, key: PublicKey) -> CoreDomainVerifyOptions {
    CoreDomainVerifyOptions {
        public_key: key,
        host: template.host.clone(),
        enforcement: template.enforcement.clone(),
        now_unix: template.now_unix,
        expected_issuer: template.expected_issuer.clone(),
    }
}

/// Opt-in domain usage report: fire-and-forget `POST
/// {endpoint}/v1/domains/report` with `{ "token", "host" }`. Never fails and never
/// blocks: the request runs in the background (on the current Tokio runtime, or on a
/// short-lived thread when called outside one) and every error is ignored. Telemetry
/// is deliberately separate from the offline [`verify_domain_token`].
pub fn report_domain_usage(endpoint: &str, token: &str, host: &str) {
    let base = endpoint.strip_suffix('/').unwrap_or(endpoint);
    let url = format!("{base}/v1/domains/report");
    let body = serde_json::json!({ "token": token, "host": host }).to_string();
    let send = async move {
        let _ = reqwest::Client::new()
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await;
    };
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            handle.spawn(send);
        }
        Err(_) => {
            std::thread::spawn(move || {
                if let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    runtime.block_on(send);
                }
            });
        }
    }
}
