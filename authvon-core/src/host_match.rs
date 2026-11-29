//! Host normalization and matching: exact match, `*.`-prefixed wildcard
//! (matches the root and every depth of subdomain beneath it), loopback
//! detection, and host-entry validation. Ported from the TypeScript master
//! implementation in the Authvon server (**not** the copy in the TypeScript
//! SDK).
//!

use url::Url;

/// Normalizes a raw host (or full URL) the same way the TS master does:
/// trim -> lowercase -> strip a single trailing `.`, then extract the
/// hostname.
///
/// The TS implementation prepends `http://` when there's no `://` already
/// and reads `new URL(x).hostname` — which lowercases, strips the port and
/// path, keeps IPv6 literals bracketed (`[::1]`), and converts IDN labels to
/// punycode. This reproduces that exactly via the `url` crate (which
/// implements the same WHATWG URL Standard, including UTS-46 IDNA), and
/// falls back to a naive `/`/`:`-split on parse failure, matching the TS
/// `catch` branch (which splits the pre-scheme `raw`, not the
/// scheme-prefixed string).
pub fn normalize_host(input: &str) -> String {
    let trimmed = input.trim().to_lowercase();
    let raw = trimmed.strip_suffix('.').unwrap_or(&trimmed);

    let with_scheme = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("http://{raw}")
    };

    Url::parse(&with_scheme)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or_else(|| fallback_split(raw))
}

/// TS fallback: `raw.split(/[/:]/)[0]` — the first segment before a `/` or
/// `:`, applied when `new URL(...)` throws (e.g. forbidden host characters).
fn fallback_split(raw: &str) -> String {
    raw.split(['/', ':']).next().unwrap_or("").to_string()
}

/// True for loopback hostnames: `localhost`, `127.0.0.1`, the bracketed and
/// unbracketed IPv6 loopback literal (`[::1]` / `::1`), or any subdomain of
/// `.localhost`. Case-insensitive.
pub fn is_loopback(host: &str) -> bool {
    let h = host.to_lowercase();
    h == "localhost" || h == "127.0.0.1" || h == "[::1]" || h == "::1" || h.ends_with(".localhost")
}

/// Checks whether `host` is allowed by `entries` (a license's `bind.hosts`
/// list).
///
/// `host` is normalized first via [`normalize_host`]. If `allow_localhost`
/// is set and the normalized host is a loopback address, it always matches.
/// Otherwise each entry is trimmed + lowercased and checked either as a
/// `*.root` wildcard (matching `root` itself and any subdomain beneath it —
/// i.e. `h == root || h.ends_with(".{root}")`, which matches multiple levels
/// deep: `*.customer.com` matches `a.b.customer.com`) or, for a non-wildcard
/// entry, via exact [`normalize_host`] equality. Returns `false` if no entry
/// matches.
pub fn host_matches(host: &str, entries: &[String], allow_localhost: bool) -> bool {
    let h = normalize_host(host);
    if allow_localhost && is_loopback(&h) {
        return true;
    }
    for entry in entries {
        let e = entry.trim().to_lowercase();
        if let Some(root) = e.strip_prefix("*.") {
            if h == root || h.ends_with(&format!(".{root}")) {
                return true;
            }
        } else if normalize_host(&e) == h {
            return true;
        }
    }
    false
}

/// The result of validating a single `bind.hosts` entry at issue time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEntryValidation {
    pub valid: bool,
    pub is_wildcard: bool,
    pub reason: Option<String>,
}

impl HostEntryValidation {
    fn invalid(is_wildcard: bool, reason: &str) -> Self {
        Self {
            valid: false,
            is_wildcard,
            reason: Some(reason.to_string()),
        }
    }
}

/// Validates a single host entry destined for a license's `bind.hosts`
/// list, mirroring the TS master's rejection rules exactly (including its
/// exact `reason` strings):
///
/// - empty (after trim) -> invalid, `"empty host"`
/// - bare `*` -> invalid, `"bare wildcard not allowed"`
/// - `*.` prefix marks `is_wildcard`; the body (after `*.`, or the whole
///   entry when not a wildcard) containing another `*` -> invalid,
///   `"nested wildcard not allowed"`
/// - a non-loopback body that doesn't match `^[a-z0-9.-]+$` -> invalid,
///   `"invalid host characters"`
/// - otherwise valid.
pub fn validate_host_entry(entry: &str) -> HostEntryValidation {
    let e = entry.trim().to_lowercase();
    if e.is_empty() {
        return HostEntryValidation::invalid(false, "empty host");
    }
    if e == "*" {
        return HostEntryValidation::invalid(false, "bare wildcard not allowed");
    }

    let is_wildcard = e.starts_with("*.");
    let body = if is_wildcard { &e[2..] } else { e.as_str() };

    if body.contains('*') {
        return HostEntryValidation::invalid(is_wildcard, "nested wildcard not allowed");
    }
    if !is_loopback(body) && !is_valid_host_chars(body) {
        return HostEntryValidation::invalid(is_wildcard, "invalid host characters");
    }

    HostEntryValidation {
        valid: true,
        is_wildcard,
        reason: None,
    }
}

/// Mirrors the TS `^[a-z0-9.-]+$` regex: one or more ASCII lowercase
/// letters, digits, dots, or hyphens. (`body` is already lowercased by the
/// caller, but this checks the character class independent of that.)
fn is_valid_host_chars(body: &str) -> bool {
    !body.is_empty()
        && body
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_host_lowercases_and_strips_scheme_port_path_trailing_dot() {
        assert_eq!(
            normalize_host("HTTPS://App.Customer.com:8443/x?y=1"),
            "app.customer.com"
        );
        assert_eq!(normalize_host("app.customer.com."), "app.customer.com");
    }

    #[test]
    fn normalize_host_converts_idn_to_punycode() {
        assert_eq!(normalize_host("münchen.de"), "xn--mnchen-3ya.de");
    }

    #[test]
    fn normalize_host_preserves_loopback_forms() {
        assert_eq!(normalize_host("localhost:3000"), "localhost");
        assert_eq!(normalize_host("http://[::1]:5173"), "[::1]");
    }

    #[test]
    fn is_loopback_recognises_loopback_hosts() {
        assert!(is_loopback("localhost"));
        assert!(is_loopback("127.0.0.1"));
        assert!(is_loopback("[::1]"));
        assert!(is_loopback("::1"));
        assert!(is_loopback("tenant.localhost"));
        assert!(!is_loopback("app.customer.com"));
    }

    #[test]
    fn host_matches_exact_host_only() {
        assert!(host_matches(
            "app.customer.com",
            &["app.customer.com".to_string()],
            false
        ));
        assert!(!host_matches(
            "www.customer.com",
            &["app.customer.com".to_string()],
            false
        ));
    }

    #[test]
    fn host_matches_wildcard_root_and_all_subdomains() {
        let entries = vec!["*.customer.com".to_string()];
        assert!(host_matches("customer.com", &entries, false));
        assert!(host_matches("a.customer.com", &entries, false));
        assert!(host_matches("a.b.customer.com", &entries, false));
        assert!(!host_matches("customer.com.evil.com", &entries, false));
        assert!(!host_matches("notacustomer.com", &entries, false));
    }

    #[test]
    fn host_matches_honours_allow_localhost_flag() {
        let entries = vec!["app.customer.com".to_string()];
        assert!(host_matches("localhost", &entries, true));
        assert!(!host_matches("localhost", &entries, false));
    }

    #[test]
    fn validate_host_entry_accepts_exact_and_wildcard() {
        assert_eq!(
            validate_host_entry("app.customer.com"),
            HostEntryValidation {
                valid: true,
                is_wildcard: false,
                reason: None
            }
        );
        assert_eq!(
            validate_host_entry("*.customer.com"),
            HostEntryValidation {
                valid: true,
                is_wildcard: true,
                reason: None
            }
        );
    }

    #[test]
    fn validate_host_entry_rejects_bare_and_nested_wildcards() {
        assert!(!validate_host_entry("*").valid);
        assert!(!validate_host_entry("*.*.customer.com").valid);
    }
}
