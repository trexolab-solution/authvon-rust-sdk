//! Windows reader (same status as the macOS one: parsers and command lines tested
//! against `fixtures/host_samples.json`, commands checked on a real Windows host
//! before a release).

#![cfg(target_os = "windows")]

use super::command::{run_with_timeout, COMMAND_TIMEOUT, WINDOWS_POWERSHELL, WINDOWS_REG};
use super::{parse, HostFacts};

/// `%SystemRoot%\System32\<relative>` (`C:\Windows` when the variable is unset): system
/// commands are called by absolute path, the search path is not trusted.
fn system32(relative: &str) -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    format!(r"{root}\System32\{relative}")
}

/// stdout of `System32\argv[0] argv[1..]`, `None` when it fails, is missing or times out.
fn run(argv: &[&str]) -> Option<String> {
    run_with_timeout(&system32(argv[0]), &argv[1..], COMMAND_TIMEOUT)
}

pub(super) fn read() -> HostFacts {
    let reg = run(WINDOWS_REG).unwrap_or_default();
    let probe = parse::windows_probe(&run(&WINDOWS_POWERSHELL).unwrap_or_default());

    HostFacts {
        machine_id: parse::reg_machine_guid(&reg),
        host_name: probe.host_name,
        motherboard_uuid: probe.motherboard_uuid,
        disk_serial: probe.disk_serial,
        mac_address: probe.mac_address,
        is_container: false,
        is_virtual_machine: probe.is_virtual_machine,
    }
}
