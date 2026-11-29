//! Linux reader. Everything here works without root: `product_uuid` is
//! root-only on most distributions, so it is simply omitted when unreadable.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::Path;

use super::{parse, HostFacts};

fn read_trimmed(path: impl AsRef<Path>) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn sorted_names(dir: &str) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .map(|entries| entries.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    names.sort();
    names
}

fn disk_serial() -> Option<String> {
    sorted_names("/sys/block")
        .into_iter()
        .filter(|n| !["loop", "ram", "dm-", "zram", "md", "sr"].iter().any(|p| n.starts_with(p)))
        .find_map(|n| read_trimmed(format!("/sys/block/{n}/device/serial")).and_then(|v| parse::usable_hardware_id(&v)))
}

fn mac_address() -> Option<String> {
    let addresses: Vec<String> = sorted_names("/sys/class/net")
        .into_iter()
        .filter(|n| n != "lo" && Path::new(&format!("/sys/class/net/{n}/device")).exists())
        .filter_map(|n| read_trimmed(format!("/sys/class/net/{n}/address")))
        .collect();
    parse::first_usable_mac(addresses)
}

pub(super) fn read() -> HostFacts {
    let cgroup = fs::read_to_string("/proc/1/cgroup").unwrap_or_default();
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let is_container = Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
        || std::env::var_os("KUBERNETES_SERVICE_HOST").is_some()
        || parse::cgroup_is_container(&cgroup);

    HostFacts {
        machine_id: ["/etc/machine-id", "/var/lib/dbus/machine-id"]
            .iter()
            .find_map(|p| fs::read_to_string(p).ok().and_then(|raw| parse::machine_id_linux(&raw))),
        host_name: read_trimmed("/proc/sys/kernel/hostname").or_else(|| read_trimmed("/etc/hostname")),
        motherboard_uuid: read_trimmed("/sys/class/dmi/id/product_uuid").and_then(|v| parse::usable_hardware_id(&v)),
        disk_serial: disk_serial(),
        mac_address: mac_address(),
        is_container,
        is_virtual_machine: parse::cpuinfo_has_hypervisor(&cpuinfo),
    }
}
