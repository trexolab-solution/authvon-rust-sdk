//! SDK-side device identity: the device fingerprint and the
//! hashed hardware components. Pure and stateless — the platform reads
//! (machine id, hardware parts, host name) are the host SDK's job; this module
//! only turns what they found into the values sent to the server.
//!
//! The normalisation here mirrors the server's `normalizeComponents`
//! (the Authvon server's fingerprint module): JavaScript's `trim`
//! (see `is_js_trim_char`; not Rust's `str::trim`, whose set differs), lower-case,
//! and for `macAddress` drop `:` and `-`; an empty result is `None`. The server
//! compares components by equality after that step, so hashing the *normalised*
//! value keeps matching exact.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// The three scored component keys, in the server's order. There is no CPU component: a CPU model is shared by every machine of that model.
pub const COMPONENT_KEYS: [&str; 3] = ["motherboardUuid", "diskSerial", "macAddress"];

fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// `sha256_hex("authvon:device:v1:" + machine_id + ":" + product_id)`.
pub fn device_fingerprint(machine_id: &str, product_id: &str) -> String {
    sha256_hex(&format!("authvon:device:v1:{machine_id}:{product_id}"))
}

/// The characters JavaScript's `String.prototype.trim` strips (ECMAScript
/// WhiteSpace + LineTerminator), which is what the server's `normalizeComponents`
/// uses. Rust's `str::trim` strips Unicode `White_Space` instead: the same set except
/// that it also strips U+0085 (NEL), which JS keeps, and keeps U+FEFF (BOM), which JS
/// strips. The server is the reference, so the SDKs use this set.
fn is_js_trim_char(c: char) -> bool {
    (c.is_whitespace() && c != '\u{0085}') || c == '\u{FEFF}'
}

/// The server's component normalisation. `None` for an unknown key or an empty value.
pub fn normalize_component(key: &str, raw: &str) -> Option<String> {
    if !COMPONENT_KEYS.contains(&key) {
        return None;
    }
    let mut value = raw.trim_matches(is_js_trim_char).to_lowercase();
    if key == "macAddress" {
        value = value.replace([':', '-'], "");
    }
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

/// `sha256_hex("authvon:component:v1:" + key + ":" + product_id + ":" + normalised)`.
pub fn hash_component(key: &str, raw: &str, product_id: &str) -> Option<String> {
    let normalised = normalize_component(key, raw)?;
    Some(sha256_hex(&format!("authvon:component:v1:{key}:{product_id}:{normalised}")))
}

/// What a platform probe found, before hashing. Also the JSON shape the wasm export accepts.
///
/// As JSON every field is optional and `null` means "not known", the same as absent:
/// a `null` component is `None`, a `null` flag is `false`. A value of the wrong type
/// (a number for a component, a string for a flag) is rejected. An unknown key (such
/// as a `cpuId` from an older caller) is ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeviceProbeResult {
    pub motherboard_uuid: Option<String>,
    pub disk_serial: Option<String>,
    pub mac_address: Option<String>,
    #[serde(deserialize_with = "null_as_false")]
    pub is_container: bool,
    #[serde(deserialize_with = "null_as_false")]
    pub is_virtual_machine: bool,
}

impl DeviceProbeResult {
    /// Parses the camelCase JSON shape (what the wasm export receives). The top level
    /// must be an object — serde alone would also take a positional array.
    pub fn from_json(json: &str) -> Result<Self, String> {
        let value: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
        if !value.is_object() {
            return Err("expected a JSON object".to_string());
        }
        serde_json::from_value(value).map_err(|e| e.to_string())
    }
}

/// A JSON `null` flag reads as `false`, as an absent one does.
fn null_as_false<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or(false))
}

/// The `deviceMetadata` object an SDK sends: each readable component hashed, plus
/// the `isContainer` / `isVirtualMachine` flags when `true`. Never invents a value.
pub fn build_device_metadata(product_id: &str, probe: &DeviceProbeResult) -> Value {
    let mut map = Map::new();
    let parts = [
        ("motherboardUuid", &probe.motherboard_uuid),
        ("diskSerial", &probe.disk_serial),
        ("macAddress", &probe.mac_address),
    ];
    for (key, raw) in parts {
        if let Some(hash) = raw.as_deref().and_then(|r| hash_component(key, r, product_id)) {
            map.insert(key.to_string(), Value::String(hash));
        }
    }
    if probe.is_container {
        map.insert("isContainer".to_string(), Value::Bool(true));
    }
    if probe.is_virtual_machine {
        map.insert("isVirtualMachine".to_string(), Value::Bool(true));
    }
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::is_js_trim_char;

    /// ECMAScript WhiteSpace (TAB, VT, FF, SP, NBSP, ZWNBSP, every `Zs`) plus
    /// LineTerminator (LF, CR, LS, PS) — the ECMAScript list, written out.
    const JS_TRIM: &[u32] = &[
        0x0009, 0x000A, 0x000B, 0x000C, 0x000D, 0x0020, 0x00A0, 0x1680, 0x2000, 0x2001, 0x2002,
        0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A, 0x2028, 0x2029, 0x202F,
        0x205F, 0x3000, 0xFEFF,
    ];

    #[test]
    fn the_trim_set_is_exactly_javascripts() {
        for cp in 0..=0x10FFFFu32 {
            let Some(c) = char::from_u32(cp) else { continue };
            assert_eq!(is_js_trim_char(c), JS_TRIM.contains(&cp), "U+{cp:04X}");
        }
    }
}
