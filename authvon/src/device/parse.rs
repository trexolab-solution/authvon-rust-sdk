//! Pure parsers for what the platform readers capture. No I/O: the per-OS
//! modules run the commands / read the files and hand the text here, so every
//! parser is tested on any host against `fixtures/host_samples.json`, which the
//! TypeScript SDK's parsers are tested against too.

#![allow(dead_code)] // each platform module uses a subset; all are tested on every host

use std::collections::HashMap;

const PLACEHOLDER_TEXT: [&str; 13] = [
    "to be filled by o.e.m.", "to be filled by oem", "default string", "none", "not specified", "not applicable",
    "n/a", "unknown", "system serial number", "system product name", "0", "o.e.m.", "oem",
];
const PLACEHOLDER_UUIDS: [&str; 1] = ["03000200-0400-0500-0006-000700080009"];

/// A hardware id (SMBIOS UUID, disk serial) the firmware did not really set: `None` for blank,
/// all-zero, all-F, the well-known AMI/Phoenix dummy UUID and strings such as "To Be Filled By
/// O.E.M.", otherwise the trimmed value. The same list is used by the TypeScript SDK.
pub fn usable_hardware_id(raw: &str) -> Option<String> {
    let value = clean(raw);
    let lower = value.to_lowercase();
    if value.is_empty() || PLACEHOLDER_TEXT.contains(&lower.as_str()) || PLACEHOLDER_UUIDS.contains(&lower.as_str()) {
        return None;
    }
    // Separators are ignored for the all-zero / all-F test, so a Windows NVMe serial such as
    // `0000_0000_0000_0000.` (an unset EUI-64) counts as unset.
    let digits: String = lower.chars().filter(|c| !matches!(c, '-' | '_' | '.' | ':' | ' ')).collect();
    if digits.chars().all(|c| c == '0') || digits.chars().all(|c| c == 'f') {
        return None;
    }
    Some(value.to_string())
}

/// Trims whitespace and byte-order marks (U+FEFF) from both ends, as JavaScript's `trim()`
/// does: Rust's `trim()` alone keeps a BOM, which PowerShell can put before its first line.
fn clean(raw: &str) -> &str {
    raw.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
}

/// `/etc/machine-id` content: trimmed, `None` when empty or `uninitialized`.
pub fn machine_id_linux(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("uninitialized") {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// `/proc/1/cgroup` text that names a container runtime.
pub fn cgroup_is_container(raw: &str) -> bool {
    ["docker", "kubepods", "containerd", "libpod", "/lxc/"].iter().any(|marker| raw.contains(marker))
}

/// `/proc/cpuinfo` text whose `flags` line carries the `hypervisor` flag (a virtual machine).
pub fn cpuinfo_has_hypervisor(raw: &str) -> bool {
    raw.lines()
        .any(|line| line.starts_with("flags") && line.split_whitespace().any(|word| word == "hypervisor"))
}

/// `"Key" = "value"` out of `ioreg` output.
pub fn ioreg_value(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\" = \"");
    raw.lines().find_map(|line| {
        let start = line.find(&needle)? + needle.len();
        let rest = &line[start..];
        let end = rest.find('"')?;
        Some(rest[..end].to_string())
    })
}

/// The value of `MachineGuid` out of `reg query ... /v MachineGuid` output.
pub fn reg_machine_guid(raw: &str) -> Option<String> {
    raw.lines().find_map(|line| {
        let parts: Vec<&str> = clean(line).split_whitespace().collect();
        if parts.len() >= 3 && parts[0] == "MachineGuid" {
            Some(parts[2].to_string())
        } else {
            None
        }
    })
}

/// `key=value` lines (the PowerShell one-shot output); lines with an empty value are dropped.
pub fn kv_lines(raw: &str) -> HashMap<String, String> {
    raw.lines()
        .filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            let value = clean(value);
            if value.is_empty() {
                None
            } else {
                Some((clean(key).to_string(), value.to_string()))
            }
        })
        .collect()
}

/// The first usable `Serial Number:` value in `system_profiler` output, in output order (the
/// NVMe section first, then SATA, because that is the order the reader asks for them). A drive
/// that reports a placeholder (`---`, blank) is skipped and the next one is tried.
pub fn system_profiler_serial(raw: &str) -> Option<String> {
    raw.lines().find_map(|line| clean(line).strip_prefix("Serial Number:").and_then(usable_hardware_id))
}

/// The address after `ether` in `ifconfig` output.
pub fn ifconfig_ether(raw: &str) -> Option<String> {
    raw.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("ether ")?;
        rest.split_whitespace().next().map(str::to_string)
    })
}

/// A MAC address worth sending: 12 hex digits once `:` / `-` are removed, not all-zero or all-F,
/// and a universally administered unicast address. A locally administered address (bit 0x02 of
/// the first octet) is a randomised or software-assigned one — macOS private Wi-Fi addresses,
/// Windows random hardware addresses, Thunderbolt bridge ports — and changes without the
/// hardware changing, so it is not an identity. Returns the trimmed input.
pub fn usable_mac(raw: &str) -> Option<String> {
    let value = clean(raw);
    let hex: String = value.chars().filter(|c| !matches!(c, ':' | '-')).collect::<String>().to_lowercase();
    if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    if hex.chars().all(|c| c == '0') || hex.chars().all(|c| c == 'f') {
        return None;
    }
    let first = u8::from_str_radix(&hex[..2], 16).ok()?;
    if first & 0x03 != 0 {
        return None;
    }
    Some(value.to_string())
}

/// The hardware address of the lowest-numbered `enN` port in `networksetup -listallhardwareports`
/// output (`en0` when it has one) that carries a usable, universally administered address.
/// `networksetup` reports the burned-in address, where `ifconfig` shows the private Wi-Fi
/// address macOS 15 may use instead. Bridges, `N/A` and locally administered ports are skipped.
pub fn networksetup_mac(raw: &str) -> Option<String> {
    let mut device: Option<String> = None;
    let mut best: Option<(u32, String)> = None;
    for line in raw.lines() {
        let line = clean(line);
        if line.starts_with("Hardware Port:") {
            device = None;
        } else if let Some(name) = line.strip_prefix("Device:") {
            device = Some(clean(name).to_string());
        } else if let Some(addr) = line.strip_prefix("Ethernet Address:") {
            let index = device
                .as_deref()
                .and_then(|d| d.strip_prefix("en"))
                .filter(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
                .and_then(|n| n.parse::<u32>().ok());
            if let (Some(index), Some(mac)) = (index, usable_mac(addr)) {
                if best.as_ref().is_none_or(|(b, _)| index < *b) {
                    best = Some((index, mac));
                }
            }
        }
    }
    best.map(|(_, mac)| mac)
}

/// Every non-empty value of `key=` lines, in output order.
pub fn kv_all(raw: &str, key: &str) -> Vec<String> {
    raw.lines()
        .filter_map(|line| {
            let (k, v) = line.split_once('=')?;
            let v = clean(v);
            (clean(k) == key && !v.is_empty()).then(|| v.to_string())
        })
        .collect()
}

/// Whether `Win32_ComputerSystem`'s Manufacturer / Model name a virtual machine. Used instead of
/// `HypervisorPresent`, which is also `True` on a physical Windows 11 host running Hyper-V,
/// WSL 2 or virtualization-based security (Memory Integrity, Credential Guard).
pub fn windows_is_vm(manufacturer: &str, model: &str) -> bool {
    const MODEL: [&str; 10] = [
        "virtual machine", "vmware", "virtualbox", "kvm", "qemu", "bochs", "hvm domu", "parallels",
        "google compute engine", "bhyve",
    ];
    const MAKER: [&str; 10] =
        ["vmware", "innotek", "qemu", "xen", "parallels", "amazon ec2", "bochs", "nutanix", "red hat", "bhyve"];
    let model = model.to_lowercase();
    let maker = manufacturer.to_lowercase();
    MODEL.iter().any(|n| model.contains(n)) || MAKER.iter().any(|n| maker.contains(n))
}

/// The MAC address among the `nic=<bus>,<NdisPhysicalMedium>,<PermanentAddress>,<MacAddress>`
/// lines of the Windows probe (one per `Get-NetAdapter -Physical` adapter). Bluetooth (medium
/// 10) and mobile-broadband / WAN adapters (8, 17, 18) are skipped. Each adapter offers its
/// burned-in address, else its current one, if [`usable_mac`]. Adapters on the PCI bus (built-in
/// Ethernet and Wi-Fi) rank before USB and others, then the lowest address wins, so the choice
/// does not depend on the order Windows lists adapters in.
pub fn windows_mac(raw: &str) -> Option<String> {
    let mut best: Option<(u8, String, String)> = None;
    for line in kv_all(raw, "nic") {
        let mut parts = line.split(',').map(clean);
        let bus = parts.next().unwrap_or("");
        let medium = parts.next().unwrap_or("");
        let permanent = parts.next().unwrap_or("");
        let current = parts.next().unwrap_or("");
        if matches!(medium, "8" | "10" | "17" | "18") {
            continue;
        }
        let Some(mac) = usable_mac(permanent).or_else(|| usable_mac(current)) else { continue };
        let rank = u8::from(!bus.eq_ignore_ascii_case("PCI"));
        let key: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_lowercase();
        if best.as_ref().is_none_or(|(r, k, _)| (rank, &key) < (*r, k)) {
            best = Some((rank, key, mac));
        }
    }
    best.map(|(_, _, mac)| mac)
}

/// What the Windows PowerShell probe found.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WindowsProbe {
    pub motherboard_uuid: Option<String>,
    pub disk_serial: Option<String>,
    pub mac_address: Option<String>,
    pub is_virtual_machine: bool,
    pub host_name: Option<String>,
}

/// Parses the output of [`super::command::WINDOWS_POWERSHELL`]'s script. The disk is the one
/// holding the system drive (`sysdisk=`), else the first `Win32_DiskDrive` by `Index` with a usable
/// serial (`disk=`). Raw values stay on the machine: the caller hashes them.
pub fn windows_probe(raw: &str) -> WindowsProbe {
    let kv = kv_lines(raw);
    let get = |k: &str| kv.get(k).map(String::as_str).unwrap_or("");
    WindowsProbe {
        motherboard_uuid: usable_hardware_id(get("uuid")),
        disk_serial: kv_all(raw, "sysdisk")
            .into_iter()
            .chain(kv_all(raw, "disk"))
            .find_map(|s| usable_hardware_id(&s)),
        mac_address: windows_mac(raw),
        is_virtual_machine: windows_is_vm(get("maker"), get("model")),
        host_name: kv.get("host").cloned(),
    }
}

/// The first candidate address that is neither blank nor all-zero, trimmed. An interface
/// with a zeroed address is skipped and the next one is tried (same rule in the TypeScript SDK).
pub fn first_usable_mac<I, S>(candidates: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    candidates.into_iter().find_map(|c| {
        let t = c.as_ref().trim();
        if t.is_empty() || t == "00:00:00:00:00:00" {
            None
        } else {
            Some(t.to_string())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn samples() -> Value {
        serde_json::from_str(include_str!("../../../fixtures/host_samples.json")).unwrap()
    }

    fn each(group: &str) -> Vec<Value> {
        samples()[group].as_array().unwrap().clone()
    }

    #[test]
    fn usable_hardware_id_samples() {
        for s in each("usableHardwareId") {
            assert_eq!(usable_hardware_id(s["raw"].as_str().unwrap()).as_deref(), s["expected"].as_str(), "{s}");
        }
    }

    #[test]
    fn first_usable_mac_samples() {
        for s in each("firstUsableMac") {
            let raw: Vec<&str> = s["raw"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
            assert_eq!(first_usable_mac(raw).as_deref(), s["expected"].as_str(), "{s}");
        }
    }

    #[test]
    fn machine_id_linux_samples() {
        for s in each("machineIdLinux") {
            assert_eq!(machine_id_linux(s["raw"].as_str().unwrap()).as_deref(), s["expected"].as_str(), "{s}");
        }
    }

    #[test]
    fn cgroup_container_samples() {
        for s in each("cgroupContainer") {
            assert_eq!(cgroup_is_container(s["raw"].as_str().unwrap()), s["expected"].as_bool().unwrap(), "{s}");
        }
    }

    #[test]
    fn cpuinfo_hypervisor_samples() {
        for s in each("cpuinfoHypervisor") {
            assert_eq!(cpuinfo_has_hypervisor(s["raw"].as_str().unwrap()), s["expected"].as_bool().unwrap(), "{s}");
        }
    }

    #[test]
    fn ioreg_samples() {
        for s in each("ioreg") {
            let got = ioreg_value(s["raw"].as_str().unwrap(), s["key"].as_str().unwrap());
            assert_eq!(got.as_deref(), s["expected"].as_str(), "{s}");
        }
    }

    #[test]
    fn reg_machine_guid_samples() {
        for s in each("regMachineGuid") {
            assert_eq!(reg_machine_guid(s["raw"].as_str().unwrap()).as_deref(), s["expected"].as_str(), "{s}");
        }
    }

    #[test]
    fn kv_lines_samples() {
        for s in each("kvLines") {
            let got = kv_lines(s["raw"].as_str().unwrap());
            let want: HashMap<String, String> = s["expected"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
                .collect();
            assert_eq!(got, want, "{s}");
        }
    }

    #[test]
    fn system_profiler_serial_samples() {
        for s in each("systemProfilerSerial") {
            assert_eq!(system_profiler_serial(s["raw"].as_str().unwrap()).as_deref(), s["expected"].as_str(), "{s}");
        }
    }

    #[test]
    fn usable_mac_samples() {
        for s in each("usableMac") {
            assert_eq!(usable_mac(s["raw"].as_str().unwrap()).as_deref(), s["expected"].as_str(), "{s}");
        }
    }

    #[test]
    fn networksetup_mac_samples() {
        for s in each("networksetupMac") {
            assert_eq!(networksetup_mac(s["raw"].as_str().unwrap()).as_deref(), s["expected"].as_str(), "{s}");
        }
    }

    #[test]
    fn windows_vm_samples() {
        for s in each("windowsVm") {
            let got = windows_is_vm(s["maker"].as_str().unwrap(), s["model"].as_str().unwrap());
            assert_eq!(got, s["expected"].as_bool().unwrap(), "{s}");
        }
    }

    #[test]
    fn windows_probe_samples() {
        for s in each("windowsProbe") {
            let got = windows_probe(s["raw"].as_str().unwrap());
            let e = &s["expected"];
            assert_eq!(got.motherboard_uuid.as_deref(), e["motherboardUuid"].as_str(), "{s}");
            assert_eq!(got.disk_serial.as_deref(), e["diskSerial"].as_str(), "{s}");
            assert_eq!(got.mac_address.as_deref(), e["macAddress"].as_str(), "{s}");
            assert_eq!(got.is_virtual_machine, e["isVirtualMachine"].as_bool().unwrap(), "{s}");
            assert_eq!(got.host_name.as_deref(), e["hostName"].as_str(), "{s}");
        }
    }

    #[test]
    fn ifconfig_ether_samples() {
        for s in each("ifconfigEther") {
            assert_eq!(ifconfig_ether(s["raw"].as_str().unwrap()).as_deref(), s["expected"].as_str(), "{s}");
        }
    }
}
