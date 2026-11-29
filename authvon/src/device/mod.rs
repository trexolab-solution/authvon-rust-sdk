//! Device identity. The SDK reads the platform itself — a
//! [`HostProbe`] returns what it finds, [`resolve_identity`] turns that into the
//! fingerprint, hashed components and name the client sends. The caller can still
//! override each value through the option structs in [`crate::client`].

pub(crate) mod command;
mod linux;
mod macos;
pub(crate) mod parse;
mod windows;

use std::sync::Arc;

use authvon_core::{build_device_metadata, device_fingerprint, AuthvonError, DeviceProbeResult};
use serde_json::Value;

use crate::storage::StorageAdapter;

/// Storage key of the random id used instead of the machine id inside a container.
pub(crate) const DEVICE_ID_KEY: &str = "device-id";

/// What a probe found on this host. Raw, unhashed values; the same
/// fields as the TypeScript SDK's `HostFacts`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostFacts {
    /// The OS machine id (`/etc/machine-id`, `IOPlatformUUID`, `MachineGuid`).
    pub machine_id: Option<String>,
    pub host_name: Option<String>,
    pub motherboard_uuid: Option<String>,
    pub disk_serial: Option<String>,
    pub mac_address: Option<String>,
    pub is_container: bool,
    pub is_virtual_machine: bool,
}

/// Reads the host. Blocking and cheap enough to run once per process; the client
/// calls it on a blocking thread. Implement it to supply identity on a platform
/// the SDK cannot read, or to make tests deterministic.
pub trait HostProbe: Send + Sync {
    fn read(&self) -> HostFacts;
}

/// The real probe: Linux, macOS and Windows readers; an empty [`HostFacts`] elsewhere.
/// The default when `ClientConfig::device_probe` is `None`; not exported (the TypeScript
/// SDK does not export its platform probe either).
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct SystemProbe;

impl HostProbe for SystemProbe {
    fn read(&self) -> HostFacts {
        #[cfg(target_os = "linux")]
        {
            linux::read()
        }
        #[cfg(target_os = "macos")]
        {
            macos::read()
        }
        #[cfg(target_os = "windows")]
        {
            windows::read()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            HostFacts::default()
        }
    }
}

/// Fingerprint, hashed components and name for this device.
#[derive(Debug, Clone)]
pub(crate) struct DeviceIdentity {
    pub fingerprint: String,
    pub metadata: Value,
    pub name: Option<String>,
}

fn fingerprint_required() -> AuthvonError {
    AuthvonError::License {
        code: "DEVICE_FINGERPRINT_REQUIRED".to_string(),
        message: "this platform exposes no machine id: pass device_fingerprint".to_string(),
        details: None,
    }
}

/// In a container the machine id may be baked into the image, so it is ignored; a
/// random id created once and kept in storage stands in (stable only if the
/// storage folder is a mounted volume).
async fn container_device_id(storage: &dyn StorageAdapter) -> Result<String, AuthvonError> {
    let stored = |raw: Option<String>| raw.map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    if let Some(existing) = stored(storage.get(DEVICE_ID_KEY).await?) {
        return Ok(existing);
    }
    let id = uuid::Uuid::new_v4().to_string();
    // A failed write must not fail the call: this process still gets an id.
    if storage.set(DEVICE_ID_KEY, &id).await.is_err() {
        return Ok(id);
    }
    // Re-read so two processes racing on one volume converge on the winner's id.
    Ok(stored(storage.get(DEVICE_ID_KEY).await.ok().flatten()).unwrap_or(id))
}

/// Reads the host once and derives the identity for the product `product_id`
/// resolves to. The product id is awaited only after a machine id was found, so a
/// host that exposes none fails locally without any network lookup.
pub(crate) async fn resolve_identity(
    probe: &Arc<dyn HostProbe>,
    storage: &dyn StorageAdapter,
    product_id: impl std::future::Future<Output = Result<String, AuthvonError>>,
) -> Result<DeviceIdentity, AuthvonError> {
    let reader = Arc::clone(probe);
    let facts = tokio::task::spawn_blocking(move || reader.read())
        .await
        .map_err(|e| AuthvonError::License {
            code: "DEVICE_PROBE_FAILED".to_string(),
            message: format!("the device probe failed: {e}"),
            // Same shape as the TypeScript SDK's `details: { cause }`.
            details: Some(serde_json::json!({ "cause": e.to_string() })),
        })?;

    let machine_id = if facts.is_container {
        Some(container_device_id(storage).await?)
    } else {
        facts.machine_id.as_deref().map(str::trim).filter(|id| !id.is_empty()).map(str::to_string)
    };
    let machine_id = machine_id.ok_or_else(fingerprint_required)?;
    let product_id = product_id.await?;
    let components = if facts.is_container {
        DeviceProbeResult {
            is_container: true,
            is_virtual_machine: facts.is_virtual_machine,
            ..Default::default()
        }
    } else {
        // No CPU component: a CPU model string or Windows ProcessorId is shared
        // by every machine of that model.
        DeviceProbeResult {
            motherboard_uuid: facts.motherboard_uuid.clone(),
            disk_serial: facts.disk_serial.clone(),
            mac_address: facts.mac_address.clone(),
            is_container: false,
            is_virtual_machine: facts.is_virtual_machine,
        }
    };

    Ok(DeviceIdentity {
        fingerprint: device_fingerprint(&machine_id, &product_id),
        // In a container the hardware parts belong to the host: sibling containers would share
        // them, so only the flags are sent and the random id alone identifies the container.
        metadata: build_device_metadata(&product_id, &components),
        name: facts.host_name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::MemoryAdapter;

    struct Fixed(HostFacts);
    impl HostProbe for Fixed {
        fn read(&self) -> HostFacts {
            self.0.clone()
        }
    }

    fn probe(facts: HostFacts) -> Arc<dyn HostProbe> {
        Arc::new(Fixed(facts))
    }

    fn laptop() -> HostFacts {
        HostFacts {
            machine_id: Some("machine-1".into()),
            host_name: Some("alice-laptop".into()),
            mac_address: Some("AA:BB:CC".into()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn resolver_uses_the_machine_id_and_hashes_components() {
        let storage = MemoryAdapter::new();
        let id = resolve_identity(&probe(laptop()), &storage, async { Ok("prod-1".to_string()) }).await.unwrap();
        assert_eq!(id.fingerprint, device_fingerprint("machine-1", "prod-1"));
        assert_eq!(id.name.as_deref(), Some("alice-laptop"));
        let components = DeviceProbeResult { mac_address: Some("AA:BB:CC".into()), ..Default::default() };
        assert_eq!(id.metadata, build_device_metadata("prod-1", &components));
        assert!(storage.get(DEVICE_ID_KEY).await.unwrap().is_none(), "no stored id outside a container");
    }

    #[tokio::test]
    async fn the_machine_id_is_trimmed_before_it_is_hashed() {
        let mut facts = laptop();
        facts.machine_id = Some(" abc ".into());
        let id = resolve_identity(&probe(facts), &MemoryAdapter::new(), async { Ok("prod-1".to_string()) }).await.unwrap();
        assert_eq!(id.fingerprint, device_fingerprint("abc", "prod-1"));
    }

    #[tokio::test]
    async fn resolver_ignores_machine_id_in_a_container() {
        let mut facts = laptop();
        facts.is_container = true;
        let a = MemoryAdapter::new();
        let b = MemoryAdapter::new();
        let ia = resolve_identity(&probe(facts.clone()), &a, async { Ok("prod-1".to_string()) }).await.unwrap();
        let ib = resolve_identity(&probe(facts), &b, async { Ok("prod-1".to_string()) }).await.unwrap();
        assert_ne!(ia.fingerprint, device_fingerprint("machine-1", "prod-1"), "the baked-in machine id is not used");
        assert_ne!(ia.fingerprint, ib.fingerprint, "two containers from one image are two devices");
        assert_eq!(ia.metadata["isContainer"], Value::Bool(true));
    }

    #[tokio::test]
    async fn a_container_sends_the_flags_only_and_siblings_differ_by_id_alone() {
        let mut facts = laptop();
        facts.motherboard_uuid = Some("UUID1".into());
        facts.disk_serial = Some("DISK1".into());
        facts.is_container = true;
        facts.is_virtual_machine = true;
        let a = resolve_identity(&probe(facts.clone()), &MemoryAdapter::new(), async { Ok("prod-1".to_string()) }).await.unwrap();
        let b = resolve_identity(&probe(facts), &MemoryAdapter::new(), async { Ok("prod-1".to_string()) }).await.unwrap();
        for id in [&a, &b] {
            assert_eq!(id.metadata["isContainer"], Value::Bool(true));
            assert_eq!(id.metadata["isVirtualMachine"], Value::Bool(true));
            for key in ["motherboardUuid", "diskSerial", "macAddress"] {
                assert!(id.metadata.get(key).is_none(), "{key} must not be sent from a container");
            }
        }
        assert_ne!(a.fingerprint, b.fingerprint);
        assert_eq!(a.metadata, b.metadata);
    }

    #[tokio::test]
    async fn the_container_id_is_stable_while_storage_survives() {
        let mut facts = laptop();
        facts.is_container = true;
        let storage = MemoryAdapter::new();
        let first = resolve_identity(&probe(facts.clone()), &storage, async { Ok("prod-1".to_string()) }).await.unwrap();
        let second = resolve_identity(&probe(facts), &storage, async { Ok("prod-1".to_string()) }).await.unwrap();
        assert_eq!(first.fingerprint, second.fingerprint);
    }

    #[tokio::test]
    async fn no_machine_id_and_no_container_is_fingerprint_required() {
        let storage = MemoryAdapter::new();
        let err = resolve_identity(&probe(HostFacts::default()), &storage, async { Ok("prod-1".to_string()) }).await.unwrap_err();
        match err {
            AuthvonError::License { code, .. } => assert_eq!(code, "DEVICE_FINGERPRINT_REQUIRED"),
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[tokio::test]
    async fn container_fingerprint_is_the_stored_id_exactly() {
        let mut facts = laptop();
        facts.is_container = true;
        let storage = MemoryAdapter::new();
        let id = resolve_identity(&probe(facts), &storage, async { Ok("prod-1".to_string()) }).await.unwrap();
        let stored = storage.get(DEVICE_ID_KEY).await.unwrap().unwrap();
        assert_eq!(id.fingerprint, device_fingerprint(&stored, "prod-1"));
    }

    #[tokio::test]
    async fn whitespace_only_stored_id_is_regenerated() {
        let mut facts = laptop();
        facts.is_container = true;
        let storage = MemoryAdapter::new();
        storage.set(DEVICE_ID_KEY, "  \n").await.unwrap();
        let id = resolve_identity(&probe(facts), &storage, async { Ok("prod-1".to_string()) }).await.unwrap();
        let stored = storage.get(DEVICE_ID_KEY).await.unwrap().unwrap();
        assert!(!stored.trim().is_empty());
        assert_eq!(id.fingerprint, device_fingerprint(&stored, "prod-1"));
    }

    #[tokio::test]
    async fn stored_id_with_trailing_newline_is_reused_trimmed() {
        let mut facts = laptop();
        facts.is_container = true;
        let storage = MemoryAdapter::new();
        storage.set(DEVICE_ID_KEY, "abc-123\n").await.unwrap();
        let id = resolve_identity(&probe(facts), &storage, async { Ok("prod-1".to_string()) }).await.unwrap();
        assert_eq!(id.fingerprint, device_fingerprint("abc-123", "prod-1"));
    }

    struct Panicking;
    impl HostProbe for Panicking {
        fn read(&self) -> HostFacts {
            panic!("probe exploded")
        }
    }

    #[tokio::test]
    async fn a_failing_probe_is_device_probe_failed_with_its_cause() {
        let probe: Arc<dyn HostProbe> = Arc::new(Panicking);
        let err = resolve_identity(&probe, &MemoryAdapter::new(), async { Ok("prod-1".to_string()) })
            .await
            .unwrap_err();
        match err {
            AuthvonError::License { code, details, .. } => {
                assert_eq!(code, "DEVICE_PROBE_FAILED");
                // `details.cause` carries the failure, as in the TypeScript SDK.
                let cause = details.and_then(|d| d["cause"].as_str().map(str::to_string)).unwrap_or_default();
                assert!(cause.contains("probe exploded"), "{cause}");
            }
            other => panic!("unexpected error {other:?}"),
        }
    }

    struct FailingSet;
    #[async_trait::async_trait]
    impl StorageAdapter for FailingSet {
        async fn get(&self, _key: &str) -> Result<Option<String>, AuthvonError> {
            Ok(None)
        }
        async fn set(&self, _key: &str, _value: &str) -> Result<(), AuthvonError> {
            Err(AuthvonError::License { code: "STORAGE".into(), message: "read-only".into(), details: None })
        }
        async fn delete(&self, _key: &str) -> Result<(), AuthvonError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_failing_storage_write_still_yields_a_fingerprint() {
        let mut facts = laptop();
        facts.is_container = true;
        let id = resolve_identity(&probe(facts), &FailingSet, async { Ok("prod-1".to_string()) }).await.unwrap();
        assert!(!id.fingerprint.is_empty());
    }
}
