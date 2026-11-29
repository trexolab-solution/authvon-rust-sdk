//! Golden-behavior tests for the host-match port.
//!
//! Mirrors the Authvon server's host-match tests (the server's own
//! test suite) case-for-case, plus a few extra edge cases (bare `::1`,
//! `.localhost` subdomains, invalid-character rejection).

use authvon_core::host_match::{
    host_matches, is_loopback, normalize_host, validate_host_entry, HostEntryValidation,
};

fn entries(hosts: &[&str]) -> Vec<String> {
    hosts.iter().map(|h| h.to_string()).collect()
}

// ---------------------------------------------------------------------
// normalize_host
// ---------------------------------------------------------------------

#[test]
fn normalize_host_exact_lowercase_passthrough() {
    assert_eq!(normalize_host("app.customer.com"), "app.customer.com");
    assert_eq!(normalize_host("APP.CUSTOMER.COM"), "app.customer.com");
}

#[test]
fn normalize_host_strips_scheme() {
    assert_eq!(
        normalize_host("https://app.customer.com"),
        "app.customer.com"
    );
    assert_eq!(
        normalize_host("http://app.customer.com"),
        "app.customer.com"
    );
}

#[test]
fn normalize_host_strips_port() {
    assert_eq!(normalize_host("app.customer.com:8443"), "app.customer.com");
}

#[test]
fn normalize_host_strips_path_and_query() {
    assert_eq!(
        normalize_host("app.customer.com/some/path?x=1"),
        "app.customer.com"
    );
    assert_eq!(
        normalize_host("https://app.customer.com:8443/x?y=1"),
        "app.customer.com"
    );
}

#[test]
fn normalize_host_strips_single_trailing_dot() {
    assert_eq!(normalize_host("app.customer.com."), "app.customer.com");
}

#[test]
fn normalize_host_combined_scheme_case_port_path_trailing_dot() {
    assert_eq!(
        normalize_host("HTTPS://App.Customer.com:8443/x?y=1"),
        "app.customer.com"
    );
}

#[test]
fn normalize_host_converts_idn_to_punycode() {
    assert_eq!(normalize_host("münchen.de"), "xn--mnchen-3ya.de");
}

#[test]
fn normalize_host_preserves_bracketed_ipv6_loopback() {
    assert_eq!(normalize_host("localhost:3000"), "localhost");
    assert_eq!(normalize_host("http://[::1]:5173"), "[::1]");
}

// ---------------------------------------------------------------------
// is_loopback
// ---------------------------------------------------------------------

#[test]
fn is_loopback_matches_all_documented_forms() {
    assert!(is_loopback("localhost"));
    assert!(is_loopback("LOCALHOST"));
    assert!(is_loopback("127.0.0.1"));
    assert!(is_loopback("[::1]"));
    assert!(is_loopback("::1"));
    assert!(is_loopback("tenant.localhost"));
    assert!(is_loopback("a.b.localhost"));
}

#[test]
fn is_loopback_rejects_non_loopback_hosts() {
    assert!(!is_loopback("app.customer.com"));
    assert!(!is_loopback("127.0.0.2"));
    assert!(!is_loopback("notlocalhost"));
}

// ---------------------------------------------------------------------
// host_matches
// ---------------------------------------------------------------------

#[test]
fn host_matches_exact_only_not_subdomains() {
    let e = entries(&["app.customer.com"]);
    assert!(host_matches("app.customer.com", &e, false));
    assert!(!host_matches("www.customer.com", &e, false));
    assert!(!host_matches("sub.app.customer.com", &e, false));
}

#[test]
fn host_matches_is_case_insensitive_on_both_sides() {
    let e = entries(&["App.Customer.com"]);
    assert!(host_matches("APP.CUSTOMER.COM", &e, false));
}

#[test]
fn host_matches_normalizes_a_full_url_as_the_probe_host() {
    let e = entries(&["app.customer.com"]);
    assert!(host_matches(
        "https://App.Customer.com:8443/dashboard",
        &e,
        false
    ));
}

#[test]
fn host_matches_wildcard_matches_root_and_every_subdomain_depth() {
    // TS: `h === root || h.endsWith("." + root)` — this matches at *every*
    // depth beneath root, not just one level (verified against
    // the Authvon server's host-match tests, not invented).
    let e = entries(&["*.customer.com"]);
    assert!(host_matches("customer.com", &e, false));
    assert!(host_matches("a.customer.com", &e, false));
    assert!(host_matches("a.b.customer.com", &e, false));
    assert!(host_matches("a.b.c.customer.com", &e, false));
}

#[test]
fn host_matches_wildcard_does_not_match_suffix_or_unrelated_domains() {
    let e = entries(&["*.customer.com"]);
    assert!(!host_matches("customer.com.evil.com", &e, false));
    assert!(!host_matches("notacme.com", &e, false));
    assert!(!host_matches("notacustomer.com", &e, false));
}

#[test]
fn host_matches_no_entries_never_matches() {
    assert!(!host_matches("app.customer.com", &[], false));
}

#[test]
fn host_matches_loopback_forms_only_pass_when_allowed() {
    let e = entries(&["app.customer.com"]);
    for probe in ["localhost", "127.0.0.1", "[::1]", "x.localhost"] {
        assert!(
            host_matches(probe, &e, true),
            "{probe} should match with allow_localhost=true"
        );
        assert!(
            !host_matches(probe, &e, false),
            "{probe} should not match with allow_localhost=false"
        );
    }
}

// ---------------------------------------------------------------------
// validate_host_entry
// ---------------------------------------------------------------------

#[test]
fn validate_host_entry_accepts_exact_host() {
    assert_eq!(
        validate_host_entry("app.customer.com"),
        HostEntryValidation {
            valid: true,
            is_wildcard: false,
            reason: None,
        }
    );
}

#[test]
fn validate_host_entry_accepts_wildcard_host() {
    assert_eq!(
        validate_host_entry("*.customer.com"),
        HostEntryValidation {
            valid: true,
            is_wildcard: true,
            reason: None,
        }
    );
}

#[test]
fn validate_host_entry_rejects_empty() {
    let v = validate_host_entry("   ");
    assert!(!v.valid);
    assert!(!v.is_wildcard);
    assert_eq!(v.reason.as_deref(), Some("empty host"));
}

#[test]
fn validate_host_entry_rejects_bare_wildcard() {
    let v = validate_host_entry("*");
    assert!(!v.valid);
    assert!(!v.is_wildcard);
    assert_eq!(v.reason.as_deref(), Some("bare wildcard not allowed"));
}

#[test]
fn validate_host_entry_rejects_nested_wildcard() {
    let v = validate_host_entry("*.*.customer.com");
    assert!(!v.valid);
    assert!(v.is_wildcard);
    assert_eq!(v.reason.as_deref(), Some("nested wildcard not allowed"));
}

#[test]
fn validate_host_entry_rejects_invalid_characters() {
    let v = validate_host_entry("app_customer!.com");
    assert!(!v.valid);
    assert!(!v.is_wildcard);
    assert_eq!(v.reason.as_deref(), Some("invalid host characters"));
}

#[test]
fn validate_host_entry_allows_loopback_bodies_even_though_brackets_would_fail_char_class() {
    // `[::1]` fails the `^[a-z0-9.-]+$` character class, but is_loopback
    // exempts it from that check — mirrors the TS `!isLoopback(body) && ...`
    // short-circuit exactly.
    let v = validate_host_entry("[::1]");
    assert!(v.valid);
    assert!(!v.is_wildcard);
    assert_eq!(v.reason, None);
}
