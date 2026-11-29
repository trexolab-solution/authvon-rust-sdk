//! macOS reader. Not exercised on CI: the parsers are covered by
//! `fixtures/host_samples.json` and the command lines by its `probeCommands`; the
//! commands themselves are checked on a real Mac before a release (see Task 11).

#![cfg(target_os = "macos")]

use super::command::{run_with_timeout, COMMAND_TIMEOUT, MAC_DISKS, MAC_EN0, MAC_HOSTNAME, MAC_IOREG, MAC_PORTS, MAC_VMM};
use super::{parse, HostFacts};

/// stdout of `argv[0] argv[1..]`, `None` when it fails, is missing or times out.
fn run(argv: &[&str]) -> Option<String> {
    run_with_timeout(argv[0], &argv[1..], COMMAND_TIMEOUT)
}

pub(super) fn read() -> HostFacts {
    let ioreg = run(MAC_IOREG).unwrap_or_default();
    let vm = run(MAC_VMM).map(|v| v.trim() == "1").unwrap_or(false);
    let disks = run(MAC_DISKS).unwrap_or_default();
    // `networksetup` gives the burned-in address; `ifconfig en0` shows the private Wi-Fi address
    // macOS 15 may use instead, so it is only a fallback, and only for a universally administered one.
    let mac_address = run(MAC_PORTS).and_then(|ports| parse::networksetup_mac(&ports)).or_else(|| {
        run(MAC_EN0).and_then(|en0| parse::ifconfig_ether(&en0)).and_then(|m| parse::usable_mac(&m))
    });

    HostFacts {
        // An all-zero platform UUID (some virtual machines) is no machine id.
        machine_id: parse::ioreg_value(&ioreg, "IOPlatformUUID").and_then(|v| parse::usable_hardware_id(&v)),
        host_name: run(MAC_HOSTNAME).map(|h| h.trim().to_string()).filter(|h| !h.is_empty()),
        // macOS has no motherboard UUID; the platform serial is the closest stable board-level id.
        motherboard_uuid: parse::ioreg_value(&ioreg, "IOPlatformSerialNumber").and_then(|v| parse::usable_hardware_id(&v)),
        disk_serial: parse::system_profiler_serial(&disks),
        mac_address,
        is_container: false,
        is_virtual_machine: vm,
    }
}
