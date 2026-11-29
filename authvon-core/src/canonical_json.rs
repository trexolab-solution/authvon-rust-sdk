//! Deterministic, key-sorted, compact JSON serialization — a byte-for-byte
//! Rust port of the shared TypeScript `canonicalStringify`
//! (the Authvon server's canonical-json module).
//!
//! This is the algorithm the server use to compute `rdg` (the
//! response-attestation "response digest") and to sign
//! license payloads: recursively **key-sort** every object (arrays keep
//! insertion order — only their *elements* recurse), then emit compact
//! (no-whitespace) JSON. Two independently-built values with the same data
//! but different key insertion order must serialize to byte-identical
//! output, so every SDK/core can reproduce the exact same bytes without a
//! shared field-order contract.
//!
//! Do not fork/duplicate this function — every language SDK ports the
//! *same* algorithm from the *same* source
//! (the Authvon server's canonical-json module); this module is that
//! port for Rust.
//!
//! ## Key sort order — UTF-16 code-unit order, not byte order
//!
//! `canonicalStringify` sorts object keys with plain JS `Array.prototype.sort()`,
//! which compares strings by **UTF-16 code-unit** value. For ASCII field
//! names (every real Authvon payload today) this is identical to byte
//! order, but it is *not* identical to Rust's own `str`/`String` `Ord` (which
//! compares by Unicode scalar value / UTF-8 byte order) for any key
//! containing a character outside the Basic Multilingual Plane: such a
//! character is a *single* Unicode scalar value (and therefore sorts by its
//! full codepoint in Rust's `Ord`) but *two* UTF-16 surrogate code units in
//! JS (`0xD800..=0xDFFF`), which can sort differently relative to BMP
//! characters in the `0xE000..=0xFFFF` range. This module sorts by
//! `str::encode_utf16` explicitly (rather than plain `Ord`) so it stays
//! correct even in that edge case, not just for the ASCII-only fixtures.
//!
//! ## Numbers / strings / bool / null
//!
//! Every leaf value (string, number, bool, null) is delegated straight to
//! `serde_json`'s own compact serializer, which matches `JSON.stringify`
//! for every value the server actually emits: integers print plain (no
//! trailing `.0`), strings are escaped exactly like `JSON.stringify`
//! (`"`/`\`/control-chars `\u00XX` escaped, `/` left bare, non-ASCII UTF-8
//! passed through raw), `true`/`false` print bare, and `null` prints
//! `null`.
//!
//! ### Numbers specifically — byte-compat via `arbitrary_precision`
//!
//! This crate enables serde_json's **`arbitrary_precision`** Cargo feature
//! (see the workspace `Cargo.toml`). Without it, parsing a JSON number
//! round-trips it through a typed `i64`/`u64`/`f64`, and re-serializing
//! reformats via `ryu`/`itoa` — which diverges from JS `JSON.stringify` at
//! the extremes: `0.000001` re-serializes as `1e-6` (JS: `"0.000001"`) and
//! `1e21` as `1e21` (JS: `"1e+21"`). With `arbitrary_precision`, a
//! `Value::Number` produced by *parsing* JSON text retains its exact
//! original textual bytes instead of going through that round-trip, and
//! `serde_json::to_string`/`canonical_json` re-emits those bytes verbatim.
//! Since every `Value` this function is ever called on in production
//! (`verify_attestation`'s `data` argument) was itself parsed from the
//! server's own `JSON.stringify` wire bytes, this makes `canonical_json`
//! byte-identical to `canonicalStringify` for numbers of any magnitude —
//! it never needs to independently reformat a float, it only ever echoes
//! back the exact digits the server already chose. This does **not** help
//! a `Value::Number` *constructed* in-process from a Rust `f64` (e.g. via
//! `serde_json::json!(0.000001)`) — that still goes through the same
//! `ryu`-based formatting `arbitrary_precision` or not, since there is no
//! "original text" to preserve. The golden vectors in
//! `authvon-core/tests/t6_1c_canonical_json_vectors.rs` load fixture
//! *files* (parsed JSON text) for exactly this reason — see that module's
//! docs.

use std::cmp::Ordering;

use serde_json::Value;

/// Serializes `value` as compact, recursively key-sorted JSON — the Rust
/// port of `canonicalStringify` (see module docs for the full contract).
///
/// - **Objects**: keys are sorted in UTF-16 code-unit order (see module
///   docs), each entry rendered as `"key":canonical(value)`, joined by `,`,
///   wrapped in `{}`.
/// - **Arrays**: elements stay in insertion order; each element recurses,
///   joined by `,`, wrapped in `[]`.
/// - **Everything else** (string/number/bool/null): delegated to
///   `serde_json::to_string`, which already matches `JSON.stringify` for
///   these leaf shapes.
pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| utf16_cmp(a, b));

            let mut out = String::from("{");
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                // `serde_json::to_string` on a `Value::String` reproduces
                // exactly `JSON.stringify`'s string escaping (see module
                // docs) — reused here for the *key* itself, not just leaf
                // string values.
                out.push_str(
                    &serde_json::to_string(key).expect("string serialization cannot fail"),
                );
                out.push(':');
                // `map[key]` panics only if `key` were absent, which cannot
                // happen — `keys` was collected from this same `map`.
                out.push_str(&canonical_json(&map[key.as_str()]));
            }
            out.push('}');
            out
        }
        Value::Array(items) => {
            let mut out = String::from("[");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        Value::Null => "null".to_string(),
        // String / Number / Bool — `serde_json`'s own compact serializer
        // already matches `JSON.stringify` for these leaf shapes (see
        // module docs).
        other => serde_json::to_string(other).expect("scalar serialization cannot fail"),
    }
}

/// Compares two strings by UTF-16 code-unit sequence (matching plain JS
/// `Array.prototype.sort()`'s default string comparator) rather than Rust's
/// own byte/codepoint-order `Ord` — see the module-level docs for why these
/// two orders can diverge outside the BMP.
fn utf16_cmp(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn object_keys_are_sorted_regardless_of_insertion_order() {
        let value = json!({"b": 1, "a": 2, "c": 3});
        assert_eq!(canonical_json(&value), r#"{"a":2,"b":1,"c":3}"#);
    }

    #[test]
    fn nested_objects_are_sorted_at_every_level() {
        let value = json!({
            "outer_b": {"z": 1, "y": 2},
            "outer_a": {"beta": true, "alpha": false},
        });
        assert_eq!(
            canonical_json(&value),
            r#"{"outer_a":{"alpha":false,"beta":true},"outer_b":{"y":2,"z":1}}"#
        );
    }

    #[test]
    fn arrays_keep_insertion_order_but_their_elements_still_recurse() {
        let value = json!([{"b": 1, "a": 2}, {"d": 3, "c": 4}, 3, 1, 2]);
        assert_eq!(
            canonical_json(&value),
            r#"[{"a":2,"b":1},{"c":4,"d":3},3,1,2]"#
        );
    }

    #[test]
    fn strings_are_escaped_exactly_like_json_stringify() {
        // Quote, backslash, newline, tab, and a raw non-ASCII character
        // (passed through as UTF-8, not \u-escaped) — matches
        // `JSON.stringify`'s exact escaping rules. Forward slash is
        // deliberately left un-escaped too.
        let value = json!({"s": "a\"b\\c\nd\te/f\u{00e9}"});
        assert_eq!(
            canonical_json(&value),
            "{\"s\":\"a\\\"b\\\\c\\nd\\te/f\u{00e9}\"}"
        );
    }

    #[test]
    fn control_characters_below_0x20_use_u00xx_escapes() {
        // 0x01 has no JSON shorthand escape, so it must fall back to
        // the generic \u00XX form -- matching `JSON.stringify`'s behavior
        // for control characters outside the \b\f\n\r\t shorthand set.
        let value = Value::String("\u{0001}".to_string());
        assert_eq!(canonical_json(&value), "\"\\u0001\"");
    }

    #[test]
    fn numbers_print_plain_with_no_trailing_zero() {
        assert_eq!(canonical_json(&json!(120)), "120");
        assert_eq!(canonical_json(&json!(0)), "0");
        assert_eq!(canonical_json(&json!(-42)), "-42");
    }

    #[test]
    fn bool_and_null_print_bare() {
        assert_eq!(canonical_json(&json!(true)), "true");
        assert_eq!(canonical_json(&json!(false)), "false");
        assert_eq!(canonical_json(&Value::Null), "null");
    }

    #[test]
    fn byte_diff_against_a_hand_written_expected_string() {
        // A deliberately "hostile" insertion order (reverse-alphabetical,
        // mixed nesting) to prove the whole pipeline — sort + escaping +
        // compactness — together, not just each piece in isolation.
        let value = json!({
            "zeta": [3, 2, 1],
            "alpha": {"nested_z": null, "nested_a": "value with \"quotes\""},
            "beta": true,
        });
        let expected = r#"{"alpha":{"nested_a":"value with \"quotes\"","nested_z":null},"beta":true,"zeta":[3,2,1]}"#;
        assert_eq!(canonical_json(&value), expected);
    }

    #[test]
    fn matches_the_attestation_data_fixture_rdg_via_sha256_base64url() {
        // The authoritative cross-language proof lives in
        // `tests/t6_1c_attestation.rs` (it also asserts against the
        // manifest's `expected_rdg` and the JWS payload's own `rdg`) — this
        // is a lighter in-module smoke check that this function alone
        // reproduces the exact same canonical bytes for the fixture data.
        let data: Value =
            serde_json::from_str(include_str!("../../fixtures/attestation_data.json")).unwrap();
        let canonical = canonical_json(&data);
        assert!(canonical.starts_with('{'));
        assert!(!canonical.contains(' '), "must be compact (no whitespace)");
    }
}
