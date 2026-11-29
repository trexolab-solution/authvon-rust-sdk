use authvon_core::{
    build_device_metadata, device_fingerprint, hash_component, normalize_component, DeviceProbeResult,
    COMPONENT_KEYS,
};
use serde_json::{json, Value};

const VECTORS: &str = include_str!("../../fixtures/device_identity_vectors.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

#[test]
fn fingerprint_matches_the_independent_vectors() {
    for v in vectors()["fingerprints"].as_array().unwrap() {
        let got = device_fingerprint(v["machineId"].as_str().unwrap(), v["productId"].as_str().unwrap());
        assert_eq!(got, v["expected"].as_str().unwrap());
    }
}

#[test]
fn the_same_machine_has_a_different_fingerprint_per_product() {
    assert_ne!(device_fingerprint("m", "prod-1"), device_fingerprint("m", "prod-2"));
}

#[test]
fn normalisation_matches_the_vectors() {
    for v in vectors()["normalize"].as_array().unwrap() {
        let got = normalize_component(v["key"].as_str().unwrap(), v["raw"].as_str().unwrap());
        assert_eq!(got.as_deref(), v["normalized"].as_str(), "{v}");
    }
}

#[test]
fn component_hashes_match_the_vectors() {
    for v in vectors()["components"].as_array().unwrap() {
        let got = hash_component(v["key"].as_str().unwrap(), v["raw"].as_str().unwrap(), v["productId"].as_str().unwrap());
        assert_eq!(got.as_deref(), v["expected"].as_str(), "{v}");
    }
}

#[test]
fn a_separator_style_does_not_change_the_hash() {
    assert_eq!(hash_component("macAddress", " AA-BB:cc ", "p"), hash_component("macAddress", "aabbcc", "p"));
}

#[test]
fn metadata_has_only_readable_components_and_true_flags() {
    let probe = DeviceProbeResult {
        mac_address: Some("AA:BB".into()),
        disk_serial: Some("   ".into()),
        is_container: true,
        ..Default::default()
    };
    let md = build_device_metadata("prod-1", &probe);
    let obj = md.as_object().unwrap();
    assert_eq!(obj.len(), 2, "{md}");
    assert_eq!(obj["macAddress"], json!(hash_component("macAddress", "AA:BB", "prod-1").unwrap()));
    assert_eq!(obj["isContainer"], json!(true));
    assert!(!obj.contains_key("diskSerial"), "an empty component is omitted, not invented");
    assert!(!obj.contains_key("isVirtualMachine"), "a false flag is omitted");
}

#[test]
fn empty_probe_gives_an_empty_object() {
    assert_eq!(build_device_metadata("p", &DeviceProbeResult::default()), json!({}));
}

// ── DeviceProbeResult as JSON (the wasm export's input) ─────────────────────
//
// Every field is optional and `null` means "not known", the same as absent; a
// value of the wrong type is rejected. The TS SDK's adapter test
// (the TypeScript SDK's device-metadata-json tests) checks the same
// rules through the wasm export.

#[test]
fn probe_json_null_fields_read_as_absent() {
    let probe = DeviceProbeResult::from_json(
        r#"{"motherboardUuid":null,"diskSerial":null,"macAddress":null,"isContainer":null,"isVirtualMachine":null}"#,
    )
    .expect("null fields are accepted");
    assert_eq!(probe, DeviceProbeResult::default());
    assert_eq!(build_device_metadata("p", &probe), json!({}));
}

#[test]
fn probe_json_missing_fields_read_as_absent() {
    let probe = DeviceProbeResult::from_json("{}").unwrap();
    assert_eq!(probe, DeviceProbeResult::default());
}

#[test]
fn probe_json_flags_and_components_round_trip() {
    let probe =
        DeviceProbeResult::from_json(r#"{"macAddress":"AA:BB","isContainer":true,"isVirtualMachine":false}"#).unwrap();
    assert_eq!(probe.mac_address.as_deref(), Some("AA:BB"));
    assert!(probe.is_container);
    assert!(!probe.is_virtual_machine);
}

#[test]
fn probe_json_cpu_id_is_ignored_not_hashed() {
    // There is no CPU component. An older caller's `cpuId`, of any
    // type, is an unknown key: accepted and dropped, never in the metadata.
    for json in [r#"{"cpuId":"BFEBFBFF000906EA","macAddress":"AA:BB"}"#, r#"{"cpuId":5,"macAddress":"AA:BB"}"#] {
        let probe = DeviceProbeResult::from_json(json).expect("an unknown key is ignored");
        let md = build_device_metadata("p", &probe);
        assert!(md.get("cpuId").is_none(), "{json}");
        assert!(md.get("macAddress").is_some(), "{json}");
    }
    assert_eq!(normalize_component("cpuId", "BFEBFBFF000906EA"), None);
    assert_eq!(hash_component("cpuId", "BFEBFBFF000906EA", "p"), None);
    assert_eq!(COMPONENT_KEYS, ["motherboardUuid", "diskSerial", "macAddress"]);
}

#[test]
fn probe_json_of_the_wrong_type_is_rejected() {
    for bad in [
        r#"{"isContainer":"yes"}"#,
        r#"{"isVirtualMachine":1}"#,
        r#"{"diskSerial":5}"#,
        r#"{"macAddress":true}"#,
        r#"[]"#,
        r#"null"#,
        r#""{}""#,
        r#"not json"#,
    ] {
        assert!(DeviceProbeResult::from_json(bad).is_err(), "{bad} should be rejected");
    }
}
