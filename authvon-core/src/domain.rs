//! Domain (Layer-5) token verification: signature + scope + expiry +
//! host-match against `bind.hosts`, with `degraded` / `hard_block`
//! enforcement precedence (caller > `bind.enforcement` > `degraded`).
//!
//!
//! Mirrors the TypeScript SDK's domain module (`verifyDomainToken`)
//! field-for-field and outcome-for-outcome:
//!
//! - **`"degraded"` enforcement never errors.** Any failure — a bad
//!   signature, an expired/not-yet-valid token, the wrong `scope`, a
//!   suspended/revoked/expired license status, or a host that doesn't match
//!   `bind.hosts` — resolves to `Ok(DomainVerifyResult { licensed: false,
//!   reason: Some(..), .. })`. The caller reads `reason` and decides what to
//!   do (e.g. show a "grace period" banner instead of hard-failing).
//! - **`"hard_block"` enforcement always errors** on the same set of
//!   failures, via [`crate::error::AuthvonError::DomainBlocked`].
//! - **Enforcement precedence:** the caller's [`DomainVerifyOptions::enforcement`]
//!   override wins if present; otherwise the token's own `bind.enforcement`
//!   applies; otherwise `"degraded"`. A token that fails verification
//!   (bad signature/expired/wrong scope) never gets to supply its own
//!   `bind.enforcement` — those "pre-verification" failures use only the
//!   caller's override (falling back to the safe `"degraded"` default),
//!   exactly like the TypeScript SDK's `preFail` helper. An issuer
//!   mismatch is not one of them: it is compared after the signature has
//!   verified, so the token's `bind.enforcement` is trustworthy and applies,
//!   as for a host mismatch.

use crate::error::AuthvonError;
use crate::host_match::host_matches;
use crate::jwt::check_issuer;
use crate::jwks::PublicKey;
use crate::tokens::{verify_domain_token_raw, DomainTokenPayload};

/// The safe default enforcement mode when neither the caller nor the token
/// (because it failed to verify) can supply one.
const DEFAULT_ENFORCEMENT: &str = "degraded";
/// The enforcement mode that turns a verification/binding failure into an
/// `Err(AuthvonError::DomainBlocked(..))` instead of `Ok(licensed: false, ..)`.
const HARD_BLOCK: &str = "hard_block";

/// Options for [`verify_domain_token`].
#[derive(Debug, Clone)]
pub struct DomainVerifyOptions {
    /// The Ed25519 public key to verify the token's signature against
    /// (from the server's JWKS — see [`crate::jwks`]).
    pub public_key: PublicKey,
    /// The current origin host to check against the token's `bind.hosts`
    /// (e.g. `location.hostname` in a browser embedding, or a server's
    /// `Host` header).
    pub host: String,
    /// Overrides the token's `bind.enforcement`. If `None`, the effective
    /// mode is the token's own `bind.enforcement` (which itself comes from
    /// the policy at issue time), falling back to `"degraded"` only if the
    /// token never got far enough to be trusted (e.g. bad signature).
    /// Expected values: `"degraded"` or `"hard_block"` — any other value is
    /// treated as `"degraded"` (only exact-matches trigger hard blocking).
    pub enforcement: Option<String>,
    /// Current time (seconds since Unix epoch), injected by the caller —
    /// this crate never reads the system clock.
    pub now_unix: i64,
    /// The issuer the caller expects in the token's `iss` claim, e.g. `"https://licenses.example.com"`. `None`, an empty
    /// or a whitespace-only string means "not given" and `iss` is not checked.
    /// Otherwise the compare ignores ASCII case and one trailing slash on either
    /// side. A mismatch is reported with reason `"ISSUER_MISMATCH"` only after
    /// the signature, expiry and scope pass, so the token is trusted by then and
    /// its own `bind.enforcement` applies (caller override > token > degraded),
    /// exactly as for a host mismatch.
    pub expected_issuer: Option<String>,
}

/// Result of [`verify_domain_token`] — mirrors `DomainVerifyResult` in
/// the TypeScript SDK's domain module (`licensed`/`reason`/`features`/`expires_at`/
/// `status`), plus a few extra fields (`host`, `hosts`, `enforcement`) a
/// Rust caller needs to act without re-deriving them: which host was probed,
/// what the token's full allow-list was, and which enforcement mode was
/// actually applied (after resolving the caller > token > default
/// precedence).
///
/// In `"degraded"` enforcement this is always returned as `Ok(..)`, even
/// when `licensed` is `false` — that's the whole point of "degraded" mode.
/// `"hard_block"` enforcement returns `Err(AuthvonError::DomainBlocked(..))`
/// instead of ever constructing this struct with `licensed: false`.
#[derive(Debug, Clone, PartialEq)]
pub struct DomainVerifyResult {
    /// `true` iff the token verified, its license status is `"active"`, and
    /// `opts.host` matches `bind.hosts` (respecting `allow_localhost`).
    pub licensed: bool,
    /// Set whenever `licensed` is `false`; `None` when `licensed` is `true`.
    /// One of `"WRONG_TOKEN_SCOPE"`, `"INVALID_SIGNATURE"`,
    /// `"TOKEN_EXPIRED"`, `"TOKEN_NOT_YET_VALID"`, `"INVALID_TOKEN"`,
    /// `"ISSUER_MISMATCH"` (only with [`DomainVerifyOptions::expected_issuer`]),
    /// `"LICENSE_{STATUS}"` (e.g. `"LICENSE_SUSPENDED"`), or
    /// `"DOMAIN_NOT_ALLOWED"`.
    pub reason: Option<String>,
    /// The host that was checked (`opts.host`, unmodified).
    pub host: String,
    /// The token's `bind.hosts` allow-list. Empty when the token never
    /// verified far enough to expose it (a pre-verification failure).
    pub hosts: Vec<String>,
    /// The enforcement mode actually applied, after resolving caller
    /// override > token's `bind.enforcement` > `"degraded"`.
    pub enforcement: String,
    /// The license's `cur.status` at token-mint time. `Some("active")` only
    /// when `licensed` is `true`; always `None` when `licensed` is `false`, whatever the reason.
    pub status: Option<String>,
    /// The license's `cur.current_features` at token-mint time. Empty
    /// whenever `licensed` is `false`: a wrong host, a
    /// suspended licence or a token that failed verification gets no features.
    pub features: Vec<String>,
    /// The **domain token's own `exp` claim** (RFC 3339, UTC, second
    /// precision, e.g. `"2099-12-31T23:59:59Z"`), formatted via
    /// [`format_rfc3339_utc`] — `None` whenever `licensed` is `false`, never for a perpetual license that is licensed.
    ///
    /// **Deliberately NOT `payload.cur.current_expires_at`** (the
    /// *license's* expiry) — this mirrors the TypeScript SDK's
    /// `verifyDomainToken`, which derives `expiresAt` from the JWT's own
    /// `payload.exp`:
    /// ```ts
    /// const expiresAt = typeof payload.exp === "number"
    ///     ? new Date((payload.exp as number) * 1000).toISOString()
    ///     : null;
    /// ```
    /// A caller uses this field to know when to refresh the token itself —
    /// sourcing it from the license's (possibly perpetual, i.e. `None`)
    /// expiry instead would never signal a refresh for a perpetual license,
    /// silently flipping `licensed` to `false` once the token's `exp`
    /// actually passes.
    pub expires_at: Option<String>,
}

/// Formats `unix_seconds` as an RFC 3339 UTC timestamp with a literal `Z`
/// suffix and no fractional-second component (e.g. `"2099-12-31T23:59:59Z"`)
/// — matching what a JWT `exp` claim (whole seconds since the epoch, per
/// RFC 7519 §2) round-trips to via `new Date(exp * 1000).toISOString()`
/// with its `.000` milliseconds trimmed. `authvon-core` has no `chrono`
/// dependency (see the crate's "no I/O, no clock" design in `lib.rs`'s
/// module docs), so this hand-rolls the proleptic-Gregorian civil-calendar
/// conversion via Howard Hinnant's well-known `civil_from_days` algorithm
/// (public domain; see
/// <http://howardhinnant.github.io/date_algorithms.html#civil_from_days>)
/// rather than pulling in a date/time crate for one call site.
fn format_rfc3339_utc(unix_seconds: i64) -> String {
    let days = unix_seconds.div_euclid(86_400);
    let secs_of_day = unix_seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Howard Hinnant's `civil_from_days`: converts a day count since the Unix
/// epoch (1970-01-01) into a proleptic-Gregorian `(year, month, day)`
/// triple. See [`format_rfc3339_utc`]'s doc comment for why this is
/// hand-rolled here instead of shared/imported — `authvon`'s `client.rs`
/// and `usage_queue.rs` each independently reproduce the same public-domain
/// algorithm for their own single call site, for the same reason.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

/// Layer-5 domain verification.
///
/// Verifies the Ed25519 signature + `exp`/`nbf`/`iat` + requires scope
/// `activation_domain` (all via [`verify_domain_token_raw`]), then checks
/// the license's `cur.status` and the current host against the token's
/// `bind.hosts`. See the module docs above for the exact `degraded` vs.
/// `hard_block` outcome table — this mirrors the TypeScript SDK's
/// `verifyDomainToken` exactly.
pub fn verify_domain_token(
    token: &str,
    opts: &DomainVerifyOptions,
) -> Result<DomainVerifyResult, AuthvonError> {
    let caller_enforcement = opts.enforcement.as_deref();

    // Signature / scope / exp / nbf / iat all live behind one gate here
    // (unlike the TS reference, which checks scope as a separate step after
    // a generic `verifyJwt` — see `verify_domain_token_raw`'s doc comment).
    // Any failure here is a "pre-verification" failure: the token cannot be
    // trusted at all yet, so it cannot supply its own `bind.enforcement` —
    // only the caller's override (or the safe "degraded" default) governs
    // what happens next. Mirrors `preFail` in the TypeScript SDK's domain module.
    // The issuer is compared below, once the token is trusted, so that a
    // mismatch honours the token's own `bind.enforcement`.
    let payload = match verify_domain_token_raw(token, &opts.public_key, opts.now_unix, None) {
        Ok(payload) => payload,
        Err(err) => {
            return pre_fail(
                &opts.host,
                caller_enforcement,
                reason_for_verify_error(&err),
            )
        }
    };

    // Effective enforcement: caller override > the token's own policy value
    // > "degraded" (the token's `bind.enforcement` is always present once
    // it verifies, so no separate "degraded" fallback is needed here beyond
    // what `outcome` already does by only special-casing an exact
    // `"hard_block"` match).
    let enforcement = caller_enforcement.unwrap_or(payload.bind.enforcement.as_str());

    // the signature has verified, so a token naming another
    // issuer is reported like any other post-verification failure.
    if let Err(err) = check_issuer(&payload.iss, opts.expected_issuer.as_deref()) {
        return outcome(
            false,
            Some(reason_for_verify_error(&err)),
            opts,
            &payload,
            enforcement,
        );
    }

    if payload.cur.status != "active" {
        let reason = format!("LICENSE_{}", payload.cur.status.to_uppercase());
        return outcome(false, Some(&reason), opts, &payload, enforcement);
    }

    let host_ok = host_matches(
        &opts.host,
        &payload.bind.hosts,
        payload.bind.allow_localhost,
    );
    if !host_ok {
        return outcome(
            false,
            Some("DOMAIN_NOT_ALLOWED"),
            opts,
            &payload,
            enforcement,
        );
    }

    outcome(true, None, opts, &payload, enforcement)
}

/// Handles a failure that happened *before* the token's own claims (in
/// particular `bind.enforcement`) could be trusted — bad signature, expired,
/// not-yet-valid, implausible `iat`, or wrong `scope`. Only the caller's
/// enforcement override applies here (a token that fails verification can't
/// dictate the policy governing its own failure); absent an override, the
/// safe `"degraded"` default is used.
fn pre_fail(
    host: &str,
    caller_enforcement: Option<&str>,
    reason: &str,
) -> Result<DomainVerifyResult, AuthvonError> {
    if caller_enforcement == Some(HARD_BLOCK) {
        return Err(AuthvonError::DomainBlocked(reason.to_string()));
    }
    Ok(DomainVerifyResult {
        licensed: false,
        reason: Some(reason.to_string()),
        host: host.to_string(),
        hosts: Vec::new(),
        enforcement: caller_enforcement
            .unwrap_or(DEFAULT_ENFORCEMENT)
            .to_string(),
        status: None,
        features: Vec::new(),
        expires_at: None,
    })
}

/// Handles the post-verification checks (issuer, license status, host match)
/// and the final success case, once `payload` is trusted and `enforcement`
/// has been resolved. `"hard_block"` turns a `licensed: false` outcome into
/// `Err(AuthvonError::DomainBlocked(reason))`; every other enforcement value
/// (`"degraded"`, or anything else — only an exact `"hard_block"` match ever
/// blocks) returns `Ok(..)`.
fn outcome(
    licensed: bool,
    reason: Option<&str>,
    opts: &DomainVerifyOptions,
    payload: &DomainTokenPayload,
    enforcement: &str,
) -> Result<DomainVerifyResult, AuthvonError> {
    if !licensed && enforcement == HARD_BLOCK {
        // `reason` is always `Some` whenever `licensed` is `false`.
        return Err(AuthvonError::DomainBlocked(
            reason.unwrap_or_default().to_string(),
        ));
    }
    // nothing is licensed when `licensed` is false. A viewer that
    // forgets to test `licensed` must not find features on the wrong domain, so
    // the features, status and expiry are blank; `reason`, `host`, `hosts` and
    // `enforcement` still describe the outcome.
    let (status, features, expires_at) = if licensed {
        (
            Some(payload.cur.status.clone()),
            payload.cur.current_features.clone(),
            Some(format_rfc3339_utc(payload.exp)),
        )
    } else {
        (None, Vec::new(), None)
    };
    Ok(DomainVerifyResult {
        licensed,
        reason: reason.map(str::to_string),
        host: opts.host.clone(),
        hosts: payload.bind.hosts.clone(),
        enforcement: enforcement.to_string(),
        status,
        features,
        expires_at,
    })
}

/// Maps a [`verify_domain_token_raw`] failure to the `reason` string
/// [`verify_domain_token`] reports (in `degraded` mode) or blocks with (in
/// `hard_block` mode). Mirrors the codes the TypeScript SDK's
/// `verifyJwt` throws (`"INVALID_SIGNATURE"`, `"TOKEN_EXPIRED"`) and its own
/// `"WRONG_TOKEN_SCOPE"` check; `"TOKEN_NOT_YET_VALID"` / `"INVALID_TOKEN"`
/// (for an implausible `iat`) cover claim checks the Rust core makes that
/// the current TS SDK doesn't — a deliberate, documented superset, not a divergence in the
/// shared behavior.
fn reason_for_verify_error(err: &AuthvonError) -> &'static str {
    match err {
        AuthvonError::Signature => "INVALID_SIGNATURE",
        AuthvonError::Expired => "TOKEN_EXPIRED",
        AuthvonError::NotYetValid => "TOKEN_NOT_YET_VALID",
        AuthvonError::ScopeMismatch { .. } => "WRONG_TOKEN_SCOPE",
        // the caller named an issuer and the (validly signed)
        // token carries another one. Reached from the post-verification issuer
        // check in `verify_domain_token`, not from `verify_domain_token_raw`.
        AuthvonError::IssuerMismatch { .. } => "ISSUER_MISMATCH",
        // `verify_domain_token_raw` can only ever produce the crypto/claim
        // variants matched above — the transport/API variants
        // (`Network`/`Api`/`License`/`Storage`/`Download`, added with the request/response layer) are unreachable here, but a catch-all keeps this match
        // exhaustive (and future-proof) without enumerating every
        // non-domain variant by name.
        //
        // Known, deliberate divergence from the TypeScript SDK's domain module:
        // there, a token whose decoded payload has no usable `bind` (missing
        // entirely, or `hosts` not an array) short-circuits to a dedicated
        // `"NO_BINDING"` reason *before* any signature/claim check even
        // runs — `if (!bind || !Array.isArray(bind.hosts)) return
        // preFail("NO_BINDING")`. This crate can't reach that same
        // "structurally present but semantically absent" state: `bind` on
        // [`DomainTokenPayload`] (see `tokens.rs`) is a required, non-`Option`
        // field, so a token whose JSON lacks a well-formed `bind` object
        // fails to deserialize at all inside `verify_domain_token_raw` and
        // surfaces here as a generic decode failure — folded into this same
        // `"INVALID_TOKEN"` catch-all rather than a distinct `"NO_BINDING"`
        // reason. Splitting `"NO_BINDING"` out would require restructuring
        // `DomainTokenPayload::bind` to `Option<Bind>` (or a raw
        // pre-typed-deserialization inspection pass) purely to distinguish
        // one catch-all string from another that already produces the same
        // `licensed: false` / `hard_block`-blocks outcome — judged not
        // worth that structural change for a cosmetic reason-code split.
        _ => "INVALID_TOKEN",
    }
}
