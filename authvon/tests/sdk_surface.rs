//! The Rust SDK's public surface must equal the manifest the TypeScript SDK is checked
//! against: operations and their parameters, option and result
//! fields, defaults, error codes and root exports.
//!
//! Field types: `fieldTypes` in the manifest names a category per field (see its
//! `fieldTypesNote`). This test reads each field's declared type text from the struct
//! source, checks one `Option<...>` wrapper against a trailing `?`, and maps the rest
//! with `rust_matches`:
//!
//! | category    | Rust type text                                                         |
//! |-------------|------------------------------------------------------------------------|
//! | `string`    | `String`                                                               |
//! | `path`      | `PathBuf`                                                              |
//! | `number`    | `i8`..`i64`, `u8`..`u64`, `isize`, `usize`, `f32`, `f64`               |
//! | `duration`  | `Duration`                                                             |
//! | `boolean`   | `bool`                                                                 |
//! | `bytes`     | `Vec<u8>`, `Bytes`                                                     |
//! | `json`      | `Value`, `serde_json::Value`, `Map<String, Value>`                     |
//! | `callback`  | anything containing `dyn `, or a `pub type X = ...dyn Fn...` alias     |
//! | `enum<N>`   | `String` (a wire set kept open), or a type declared `pub enum T {`     |
//! | `struct<N>` | the type named by `results.N.rust` (else `N` itself)                   |
//! | `array<C>`  | `Vec<T>` with `T` matching `C`                                         |
//!
//! A trailing `?` on a category means optional / nullable and requires `Option<...>`;
//! without it the type must not be an `Option`.
//!
//! Limits: a field's type must sit on its line; generic types other than `Option`, `Vec`
//! and `Arc<dyn ...>` fail the test.
//!
//! The sources are read from disk (every file under `authvon/src`, plus the two
//! `authvon-core` files that define wire types) and `#[cfg(test)]` items are dropped before
//! anything is scanned. Code is expected to be `rustfmt`-formatted: items sit at fixed
//! indentation and a block ends at the first `}` in column 0.

use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const MANIFEST: &str = include_str!("../../fixtures/sdk_surface.json");

fn manifest() -> Value {
    serde_json::from_str(MANIFEST).unwrap()
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
    out.sort();
}

/// Drops every `#[cfg(test)]` item: the attribute, any attributes after it, and the item
/// (a block ending at the first `}` in column 0, or a single line otherwise).
fn strip_tests(src: &str) -> String {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].starts_with("#[cfg(test)]") {
            let mut j = i + 1;
            while j < lines.len() && lines[j].starts_with("#[") {
                j += 1;
            }
            if lines[j].trim_end().ends_with('{') {
                while lines[j] != "}" {
                    j += 1;
                }
            }
            i = j + 1;
            continue;
        }
        out.push(lines[i]);
        i += 1;
    }
    out.join("\n")
}

fn load(path: &Path) -> String {
    strip_tests(&fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
}

/// Every non-test source file of the `authvon` crate.
fn sdk_sources() -> Vec<(PathBuf, String)> {
    let mut files = Vec::new();
    rs_files(&root().join("src"), &mut files);
    files.into_iter().map(|p| { let s = load(&p); (p, s) }).collect()
}

fn core_file(name: &str) -> String {
    load(&root().join("../authvon-core/src").join(name))
}

/// Source in which option and result structs are looked up.
fn struct_sources() -> String {
    let mut all: String = sdk_sources().into_iter().map(|(_, s)| s).collect::<Vec<_>>().join("\n");
    for f in ["wire.rs", "domain.rs"] {
        all.push('\n');
        all.push_str(&core_file(f));
    }
    all
}

fn snake(camel: &str) -> String {
    let mut out = String::new();
    for ch in camel.chars() {
        if ch.is_ascii_uppercase() {
            out.push('_');
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect()
}

fn set(v: &Value) -> BTreeSet<String> {
    strings(v).into_iter().collect()
}

// ── operations ─────────────────────────────────────────────────────────────

struct Method {
    hidden: bool,
    params: Vec<String>,
}

/// Parameter names of the signature whose `(` is at `open`; `self` forms are dropped.
fn params_at(text: &str, open: usize) -> Vec<String> {
    let b = text.as_bytes();
    let (mut depth, mut cur, mut parts) = (0i32, String::new(), Vec::<String>::new());
    let mut i = open;
    while i < b.len() {
        let ch = b[i] as char;
        match ch {
            '(' | '[' | '{' | '<' => {
                depth += 1;
                if depth > 1 { cur.push(ch); }
            }
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 { break; }
                cur.push(ch);
            }
            '>' => {
                if b[i - 1] != b'-' { depth -= 1; }
                cur.push(ch);
            }
            ',' if depth == 1 => parts.push(std::mem::take(&mut cur)),
            _ => if depth >= 1 { cur.push(ch) },
        }
        i += 1;
    }
    parts.push(cur);
    parts
        .into_iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .filter(|p| !(p.ends_with("self") || p.contains("self:")))
        .map(|p| p.split(':').next().unwrap().trim().to_string())
        .collect()
}

/// An inherent `impl AuthvonClient {` header, however the type is spelled
/// (`crate::client::AuthvonClient`, generics on the impl); trait impls are not surface.
fn is_client_impl(line: &str) -> bool {
    line.starts_with("impl") && !line.contains(" for ") && line.ends_with("AuthvonClient {")
}

/// Every `pub` method of every inherent `impl AuthvonClient` block in the crate, `#[doc(hidden)]`
/// ones flagged. The attribute counts only when it sits in the attribute/comment block
/// directly above the item.
fn methods() -> Vec<(String, Method)> {
    let mut out = Vec::new();
    for (_, src) in sdk_sources() {
        let lines: Vec<&str> = src.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            if !is_client_impl(lines[i]) {
                i += 1;
                continue;
            }
            let mut end = i + 1;
            while lines[end] != "}" {
                end += 1;
            }
            let block = lines[i..end].join("\n");
            for k in i + 1..end {
                let Some(rest) = lines[k].strip_prefix("    pub ") else { continue };
                let mut rest = rest;
                loop {
                    let mut next = rest;
                    for m in ["const ", "async ", "unsafe "] {
                        next = next.strip_prefix(m).unwrap_or(next);
                    }
                    if let Some(ext) = next.strip_prefix("extern ") {
                        next = ext.split_once(' ').map(|x| x.1).unwrap_or(ext);
                    }
                    if next == rest { break; }
                    rest = next;
                }
                let Some(rest) = rest.strip_prefix("fn ") else { continue };
                let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
                let mut hidden = false;
                let mut j = k;
                while j > i + 1 {
                    let above = lines[j - 1].trim();
                    if above.starts_with("#[") || above.starts_with("//") {
                        hidden |= above == "#[doc(hidden)]";
                        j -= 1;
                    } else {
                        break;
                    }
                }
                let line_start: usize = lines[i..k].iter().map(|l| l.len() + 1).sum();
                let fn_pos = lines[k].find(&format!("fn {name}")).unwrap();
                let paren = line_start + fn_pos + lines[k][fn_pos..].find('(').unwrap();
                let params = params_at(&block, paren);
                out.push((name, Method { hidden, params }));
            }
            i = end + 1;
        }
    }
    out
}

fn public_methods() -> Vec<(String, Method)> {
    methods().into_iter().filter(|(_, m)| !m.hidden).collect()
}

#[test]
fn operations_match_the_manifest() {
    let m = manifest();
    let ignored = set(&m["ignored"]["rust"]);
    let want: BTreeSet<String> = m["operations"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|o| strings(&o["rust"]))
        .collect();
    let got: BTreeSet<String> =
        public_methods().into_iter().map(|(n, _)| n).filter(|n| !ignored.contains(n)).collect();
    assert_eq!(got, want);
}

#[test]
fn operation_parameters_match_the_manifest() {
    let m = manifest();
    let methods = public_methods();
    for op in m["operations"].as_array().unwrap() {
        for rust in strings(&op["rust"]) {
            let want = strings(&op["rustParams"][&rust]);
            let got = &methods.iter().find(|(n, _)| *n == rust).unwrap().1.params;
            assert_eq!(*got, want, "parameters of {rust}");
        }
    }
}

#[test]
fn a_doc_hidden_method_is_not_public_surface() {
    let hidden: BTreeSet<String> =
        methods().into_iter().filter(|(_, m)| m.hidden).map(|(n, _)| n).collect();
    assert_eq!(
        hidden,
        ["refresh_revocation_cache", "refresh_revocation_if_stale"].map(String::from).into_iter().collect()
    );
}

// ── options and results ────────────────────────────────────────────────────

/// Names of the `pub` fields of `pub struct <name> { ... }`.
fn struct_fields(src: &str, name: &str) -> BTreeSet<String> {
    let head = format!("pub struct {name} {{");
    let lines: Vec<&str> = src.lines().collect();
    let start = lines.iter().position(|l| *l == head).unwrap_or_else(|| panic!("struct {name}"));
    let mut out = BTreeSet::new();
    for l in &lines[start + 1..] {
        if *l == "}" {
            break;
        }
        if let Some(f) = l.strip_prefix("    pub ") {
            if !f.starts_with("fn ") {
                out.insert(f.split(':').next().unwrap().trim().to_string());
            }
        }
    }
    out
}

#[test]
fn option_structs_match_the_manifest() {
    let m = manifest();
    let src = struct_sources();
    for (name, fields) in m["options"].as_object().unwrap() {
        let renames = m["renames"][name].as_object();
        let want: BTreeSet<String> = strings(fields)
            .iter()
            .map(|ts| {
                renames
                    .and_then(|r| r.get(ts))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| snake(ts))
            })
            .collect();
        assert_eq!(struct_fields(&src, name), want, "{name}");
    }
}

#[test]
fn result_structs_match_the_manifest() {
    let m = manifest();
    let src = struct_sources();
    for (name, def) in m["results"].as_object().unwrap() {
        let mut want: BTreeSet<String> = strings(&def["fields"]).iter().map(|f| snake(f)).collect();
        if let Some(extra) = def.get("rustOnly") {
            want.extend(extra.as_array().unwrap().iter().map(|o| o["name"].as_str().unwrap().to_string()));
        }
        let rust = def["rust"].as_str().unwrap();
        assert_eq!(struct_fields(&src, rust), want, "{name} -> {rust}");
    }
}

// ── field types ────────────────────────────────────────────────────────────

/// Field name -> declared type text of `pub struct <name> { ... }`.
fn struct_field_types(src: &str, name: &str) -> std::collections::BTreeMap<String, String> {
    let head = format!("pub struct {name} {{");
    let lines: Vec<&str> = src.lines().collect();
    let start = lines.iter().position(|l| *l == head).unwrap_or_else(|| panic!("struct {name}"));
    let mut out = std::collections::BTreeMap::new();
    for l in &lines[start + 1..] {
        if *l == "}" {
            break;
        }
        if let Some(f) = l.strip_prefix("    pub ") {
            if f.starts_with("fn ") {
                continue;
            }
            let (field, ty) = f.split_once(':').unwrap();
            out.insert(field.trim().to_string(), ty.trim().trim_end_matches(',').trim().to_string());
        }
    }
    out
}

/// `Inner` of `Wrapper<Inner>`, if `text` is exactly that.
fn generic_arg<'a>(text: &'a str, wrapper: &str) -> Option<&'a str> {
    text.strip_prefix(wrapper)?.strip_prefix('<')?.strip_suffix('>')
}

/// Does the Rust field type satisfy the manifest category? A trailing `?` on the category
/// requires `Option<...>`; without it the type must not be an `Option`.
fn rust_matches(category: &str, text: &str, src: &str, m: &Value) -> bool {
    let inner = generic_arg(text.trim(), "Option");
    let want_option = category.ends_with('?');
    if inner.is_some() != want_option {
        return false;
    }
    let base = category.strip_suffix('?').unwrap_or(category);
    rust_base_matches(base, inner.unwrap_or(text).trim(), src, m)
}

/// The category without nullability against the type text. The table is in the file header.
fn rust_base_matches(category: &str, t: &str, src: &str, m: &Value) -> bool {
    if let Some(inner) = category.strip_prefix("array<").and_then(|c| c.strip_suffix('>')) {
        return generic_arg(t, "Vec").is_some_and(|el| rust_base_matches(inner, el, src, m));
    }
    if let Some(name) = category.strip_prefix("struct<").and_then(|c| c.strip_suffix('>')) {
        let rust = m["results"][name]["rust"].as_str().unwrap_or(name);
        return t == rust;
    }
    if category.starts_with("enum<") {
        return t == "String" || src.contains(&format!("pub enum {t} {{"));
    }
    match category {
        "string" => t == "String",
        "path" => t == "PathBuf" || t == "std::path::PathBuf",
        "number" => ["i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64", "isize", "usize", "f32", "f64"].contains(&t),
        "duration" => t == "Duration" || t == "std::time::Duration",
        "boolean" => t == "bool",
        "bytes" => t == "Vec<u8>" || t == "Bytes",
        "json" => ["Value", "serde_json::Value", "Map<String, Value>"].contains(&t),
        "callback" => {
            t.contains("dyn ")
                || src
                    .lines()
                    .find_map(|l| l.strip_prefix(&format!("pub type {t} = ")))
                    .is_some_and(|rhs| rhs.contains("dyn Fn"))
        }
        other => panic!("unknown type category {other}"),
    }
}

/// The Rust struct and Rust field name each manifest entry refers to.
fn typed_fields(m: &Value) -> Vec<(String, String, String, String)> {
    let mut out = Vec::new();
    for (name, fields) in m["fieldTypes"].as_object().unwrap() {
        let rust_struct = m["results"][name]["rust"].as_str().unwrap_or(name).to_string();
        for (ts, entry) in fields.as_object().unwrap() {
            let category = entry.as_str().or_else(|| entry["rust"].as_str()).unwrap().to_string();
            let rust_field = m["renames"][name][ts].as_str().map(str::to_string).unwrap_or_else(|| snake(ts));
            out.push((rust_struct.clone(), format!("{name}.{ts}"), rust_field, category));
        }
    }
    out
}

#[test]
fn every_option_and_result_field_is_typed() {
    let m = manifest();
    let mut want: BTreeSet<String> = BTreeSet::new();
    for (name, fields) in m["options"].as_object().unwrap() {
        want.extend(strings(fields).into_iter().map(|f| format!("{name}.{f}")));
    }
    for (name, def) in m["results"].as_object().unwrap() {
        want.extend(strings(&def["fields"]).into_iter().map(|f| format!("{name}.{f}")));
    }
    let got: BTreeSet<String> = typed_fields(&m).into_iter().map(|(_, label, _, _)| label).collect();
    assert_eq!(got, want);
}

#[test]
fn field_types_match_the_manifest() {
    let m = manifest();
    let src = struct_sources();
    let mut mismatches = Vec::new();
    for (rust_struct, label, field, category) in typed_fields(&m) {
        let types = struct_field_types(&src, &rust_struct);
        match types.get(&field) {
            Some(text) if rust_matches(&category, text, &src, &m) => {}
            other => mismatches.push(format!("{label} ({rust_struct}.{field}): manifest {category}, source {other:?}")),
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}

#[test]
fn the_type_mapping_rejects_what_it_should() {
    let m = manifest();
    let src = struct_sources();
    let no = |c: &str, t: &str| assert!(!rust_matches(c, t, &src, &m), "{c} should not accept {t}");
    no("string", "i64");
    no("number", "String");
    no("array<string>", "String");
    no("array<string>", "Vec<i64>");
    no("struct<Activation>", "Artifact");
    no("struct<DownloadUrlResult>", "DownloadUrlResult");
    no("json", "String");
    no("callback", "HostFacts");
    no("enum<X>", "i64");
    no("duration", "u64");
    no("string", "Option<String>");
    no("string?", "String");
    assert!(rust_matches("string?", "Option<String>", &src, &m));
    assert!(rust_matches("callback?", "Option<DownloadProgress>", &src, &m));
    assert!(rust_matches("enum<ValidationCode>", "ValidationCode", &src, &m));
}

// ── defaults ───────────────────────────────────────────────────────────────

#[test]
fn defaults_match_the_manifest() {
    let m = manifest();
    let config = load(&root().join("src/config.rs"));
    let timeout_secs: u64 = config
        .lines()
        .find(|l| l.starts_with("pub const DEFAULT_TIMEOUT"))
        .and_then(|l| l.split("from_secs(").nth(1))
        .and_then(|r| r.split(')').next())
        .unwrap()
        .parse()
        .unwrap();
    let start = config.find("pub fn new(").unwrap();
    let body = &config[start..config[start..].find("\n    }").map(|i| start + i).unwrap()];
    let mut found = serde_json::Map::new();
    for line in body.lines() {
        let Some((name, value)) = line.trim().trim_end_matches(',').split_once(": ") else { continue };
        let v = if value.chars().all(|c| c.is_ascii_digit() || c == '_') { value.replace('_', "") } else { value.to_string() };
        let json = if name == "timeout" {
            assert_eq!(v, "DEFAULT_TIMEOUT");
            Value::from(timeout_secs * 1000)
        } else if let Ok(n) = v.parse::<u64>() {
            Value::from(n)
        } else if let Ok(b) = v.parse::<bool>() {
            Value::from(b)
        } else {
            continue;
        };
        found.insert(name.to_string(), json);
    }
    let renames = m["renames"]["ClientConfig"].as_object().unwrap();
    for (ts, want) in m["defaults"]["ClientConfig"].as_object().unwrap() {
        let rust = renames.get(ts).and_then(|v| v.as_str()).map(str::to_string).unwrap_or_else(|| snake(ts));
        assert_eq!(found.get(&rust), Some(want), "default of ClientConfig.{ts} ({rust})");
    }
    let request = core_file("request.rs");
    let channel = request.split("channel.unwrap_or(\"").nth(1).unwrap().split('"').next().unwrap();
    assert_eq!(Value::from(channel), m["defaults"]["CheckUpdateOptions"]["channel"]);
}

// ── exports ────────────────────────────────────────────────────────────────

struct RootItems {
    names: BTreeSet<String>,
    /// Root items whose declaration sits directly under `#[doc(hidden)]`: not public surface.
    hidden: BTreeSet<String>,
    modules: BTreeSet<String>,
}

fn root_items() -> RootItems {
    let src = load(&root().join("src/lib.rs"));
    let (mut names, mut hidden, mut modules) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i];
        let is_hidden = i > 0 && lines[i - 1].trim() == "#[doc(hidden)]";
        let target = if is_hidden { &mut hidden } else { &mut names };
        if let Some(rest) = l.strip_prefix("pub use ") {
            let mut stmt = rest.to_string();
            while !stmt.contains(';') {
                i += 1;
                stmt.push_str(lines[i].trim());
            }
            let stmt = stmt.split(';').next().unwrap();
            let items: Vec<&str> = match stmt.split_once('{') {
                Some((_, inner)) => inner.trim_end_matches('}').split(',').collect(),
                None => vec![stmt],
            };
            for it in items {
                let it = it.trim();
                if it.is_empty() { continue; }
                let it = it.split(" as ").last().unwrap();
                target.insert(it.rsplit("::").next().unwrap().trim().to_string());
            }
        } else if let Some(rest) = l.strip_prefix("pub mod ") {
            modules.insert(rest.trim_end_matches(';').to_string());
        } else {
            for kw in ["pub fn ", "pub const ", "pub struct ", "pub enum ", "pub trait "] {
                if let Some(rest) = l.strip_prefix(kw) {
                    target.insert(rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect());
                }
            }
        }
        i += 1;
    }
    RootItems { names, hidden, modules }
}

#[test]
fn exports_match_the_manifest() {
    let m = manifest();
    let ex = &m["exports"];
    let wire = core_file("wire.rs");
    let error = core_file("error.rs");
    let mut root_names = BTreeSet::new();
    for group in ["values", "types", "rustOnly"] {
        for e in ex[group].as_array().unwrap() {
            let Some(r) = e["rust"].as_str() else { continue };
            if let Some(name) = r.strip_prefix("wire::") {
                assert!(wire.contains(&format!("pub struct {name} {{")), "wire::{name}");
            } else if let Some(path) = r.strip_prefix("error::") {
                let mut parts = path.split("::");
                let ty = parts.next().unwrap();
                assert!(error.contains(&format!("pub enum {ty} {{")), "error::{ty}");
                if let Some(variant) = parts.next() {
                    assert!(has_variant(&error, variant), "error::{ty}::{variant}");
                }
            } else {
                root_names.insert(r.to_string());
            }
        }
    }
    let items = root_items();
    assert_eq!(items.names, root_names);
    assert_eq!(items.modules, set(&ex["rustModules"]));
    let hidden: BTreeSet<String> = ex["rustHidden"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            assert!(!e["reason"].as_str().unwrap_or("").is_empty(), "rustHidden {e} needs a reason");
            e["rust"].as_str().unwrap().to_string()
        })
        .collect();
    assert_eq!(items.hidden, hidden, "#[doc(hidden)] root items");
}

/// Every difference left between the SDKs is language idiom with a written reason: no other `kind` — `pending-ruling` included — may appear.
#[test]
fn every_difference_is_an_idiom_with_a_reason() {
    fn walk(v: &Value, path: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(map) => {
                if let Some(kind) = map.get("kind") {
                    let reason = map.get("reason").and_then(Value::as_str).unwrap_or("");
                    if kind != "idiom" || reason.trim().is_empty() {
                        out.push(format!("{path}: kind {kind}, reason {reason:?}"));
                    }
                }
                for (k, x) in map {
                    walk(x, &format!("{path}/{k}"), out);
                }
            }
            Value::Array(items) => {
                for (i, x) in items.iter().enumerate() {
                    walk(x, &format!("{path}/{i}"), out);
                }
            }
            _ => {}
        }
    }
    let mut bad = Vec::new();
    // Every entry of the idiom list states its kind and a reason, not only the ones elsewhere.
    for (i, e) in manifest()["idiom"].as_array().unwrap().iter().enumerate() {
        if e.get("kind").is_none() {
            bad.push(format!("/idiom/{i}: no kind"));
        }
        if e["reason"].as_str().unwrap_or("").trim().is_empty() {
            bad.push(format!("/idiom/{i}: no reason"));
        }
    }
    walk(&manifest(), "", &mut bad);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// A variant line of the enum body: `    Name`, `    Name(`, `    Name {` or `    Name,`.
fn has_variant(error_src: &str, variant: &str) -> bool {
    error_src.lines().any(|l| {
        l.strip_prefix("    ").is_some_and(|r| {
            r.strip_prefix(variant)
                .is_some_and(|t| t.is_empty() || t.starts_with(['(', ' ', '{', ',']))
        })
    })
}

// ── error codes ────────────────────────────────────────────────────────────

fn code_literals(src: &str, ignored: &BTreeSet<String>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in src.lines() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        let mut parts = line.split('"');
        parts.next();
        for (i, p) in parts.enumerate() {
            let is_literal = i % 2 == 0;
            if is_literal
                && p.len() >= 4
                && p.chars().next().unwrap().is_ascii_uppercase()
                && p.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                && !ignored.contains(p)
            {
                out.insert(p.to_string());
            }
        }
    }
    out
}

#[test]
fn error_codes_match_the_manifest() {
    let m = manifest();
    let ignored = set(&m["errorCodesIgnored"]);
    let sdk: BTreeSet<String> = sdk_sources().iter().flat_map(|(_, s)| code_literals(s, &ignored)).collect();
    let mut core = BTreeSet::new();
    let mut files = Vec::new();
    rs_files(&root().join("../authvon-core/src"), &mut files);
    for f in files.iter().filter(|f| !f.ends_with("wire.rs")) {
        core.extend(code_literals(&load(f), &ignored));
    }
    let error = core_file("error.rs");
    let wire = core_file("wire.rs");

    let mut declared_sdk = BTreeSet::new();
    let mut declared_core = BTreeSet::new();
    for e in m["errorCodes"].as_array().unwrap() {
        let code = e["code"].as_str().unwrap().to_string();
        if e["ts"] == "core" {
            assert_eq!(e["rust"], "core", "{code}: a core code is shared by both SDKs");
        }
        match &e["rust"] {
            Value::Bool(true) => {
                declared_sdk.insert(code);
            }
            Value::String(s) if s == "core" => {
                declared_core.insert(code);
            }
            Value::String(s) if s.starts_with("variant:") => {
                for v in s["variant:".len()..].split('|') {
                    assert!(has_variant(&error, v), "{code}: AuthvonError::{v}");
                }
            }
            Value::String(s) if s.starts_with("validation-code:") => {
                let v = &s["validation-code:".len()..];
                assert!(
                    wire.contains(&format!("ValidationCode::{v} => \"{code}\"")),
                    "{code}: ValidationCode::{v}"
                );
            }
            Value::Null | Value::Bool(false) => {}
            other => panic!("{code}: unknown rust value {other}"),
        }
    }
    assert_eq!(sdk, declared_sdk, "codes in authvon/src");
    let core_only: BTreeSet<String> = core.difference(&sdk).cloned().collect();
    assert_eq!(core_only, declared_core, "codes only in authvon-core");
}
