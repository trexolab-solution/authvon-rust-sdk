//! Runs a probe command with a deadline. A probe may never hang the client: a
//! command that fails, is missing or runs past the timeout yields `None`, and the
//! component it would have supplied is simply omitted.

#![allow(dead_code)] // used by the macOS and Windows readers only

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// How long one probe command may run.
pub(crate) const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

// The probe commands, program first. Kept here rather than inside the `cfg`-gated readers so
// they are checked on every host against `fixtures/host_samples.json` (`probeCommands`), the
// same list the TypeScript SDK runs: both SDKs read a Mac or a Windows machine the same way.
// System commands are called by absolute path (the search path is not trusted) and never
// through a shell.

/// `IOPlatformUUID` (machine id) and `IOPlatformSerialNumber`.
pub(crate) const MAC_IOREG: &[&str] = &["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"];
/// `1` inside a virtual machine (macOS 11+; the OID is absent on older releases).
pub(crate) const MAC_VMM: &[&str] = &["/usr/sbin/sysctl", "-n", "kern.hv_vmm_present"];
/// Disk serials, NVMe first.
pub(crate) const MAC_DISKS: &[&str] = &["/usr/sbin/system_profiler", "SPNVMeDataType", "SPSerialATADataType"];
/// Burned-in MAC address of each hardware port.
pub(crate) const MAC_PORTS: &[&str] = &["/usr/sbin/networksetup", "-listallhardwareports"];
/// Fallback MAC source when `networksetup` yields nothing.
pub(crate) const MAC_EN0: &[&str] = &["/sbin/ifconfig", "en0"];
/// Rust only: the TypeScript SDK reads the host name with `os.hostname()` (the same `gethostname`).
pub(crate) const MAC_HOSTNAME: &[&str] = &["/bin/hostname"];

/// `MachineGuid`; the program is relative to `%SystemRoot%\System32`. `/reg:64` reads the
/// 64-bit view even from a 32-bit process, whose `System32` is redirected to `SysWOW64`.
pub(crate) const WINDOWS_REG: &[&str] =
    &["reg.exe", "query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid", "/reg:64"];

/// The one-shot PowerShell probe. Passed as a single argument (no shell, no `cmd.exe`): Rust and
/// Node quote it with the MSVCRT convention powershell.exe parses. Its output is `key=value`
/// lines, parsed by [`super::parse::windows_probe`]. It prints UTF-8 without a BOM; every query
/// that fails only leaves its line out (non-terminating errors go to stderr, and the exit code
/// follows the last statement, which always succeeds). `wmic` is not used: Windows 11 24H2
/// removed it by default.
pub(crate) const WINDOWS_SCRIPT: &str = concat!(
    r#"try{[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding $false}catch{}"#,
    "\n",
    r#"$c=Get-CimInstance Win32_ComputerSystem"#,
    "\n",
    r#""maker=$($c.Manufacturer)";"model=$($c.Model)""#,
    "\n",
    r#""uuid=$((Get-CimInstance Win32_ComputerSystemProduct).UUID)""#,
    "\n",
    r#"foreach($x in @(Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'"|Get-CimAssociatedInstance -ResultClassName Win32_DiskPartition|Get-CimAssociatedInstance -ResultClassName Win32_DiskDrive)){"sysdisk=$($x.SerialNumber)"}"#,
    "\n",
    r#"foreach($x in @(Get-CimInstance Win32_DiskDrive|Sort-Object Index)){"disk=$($x.SerialNumber)"}"#,
    "\n",
    r#"foreach($n in @(Get-NetAdapter -Physical)){"nic=$(($n.PnPDeviceID -split '\\')[0]),$($n.NdisPhysicalMedium),$($n.PermanentAddress),$($n.MacAddress)"}"#,
    "\n",
    r#""host=$(try{[System.Net.Dns]::GetHostName()}catch{$env:COMPUTERNAME})""#,
);

/// powershell.exe, relative to `%SystemRoot%\System32`, then its arguments.
pub(crate) const WINDOWS_POWERSHELL: [&str; 5] =
    [r"WindowsPowerShell\v1.0\powershell.exe", "-NoProfile", "-NonInteractive", "-Command", WINDOWS_SCRIPT];

/// stdout of `program args…` when it exits successfully within `timeout`; otherwise
/// `None`, after killing the child if it ran too long.
pub(crate) fn run_with_timeout(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let mut command = Command::new(program);
    command.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        let _ = tx.send(buf);
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    // The reader ends when the pipe closes; bound the wait in case a grandchild holds it open.
    let bytes = rx.recv_timeout(Duration::from_secs(1)).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod command_line_tests {
    use super::*;
    use serde_json::Value;

    fn expected(os: &str, name: &str) -> Vec<String> {
        let samples: Value = serde_json::from_str(include_str!("../../../fixtures/host_samples.json")).unwrap();
        samples["probeCommands"][os][name].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect()
    }

    /// The command lines both SDKs run are the same, word for word (the TypeScript test reads
    /// the same `probeCommands` entry).
    #[test]
    fn the_probe_command_lines_match_the_shared_list() {
        for (os, name, argv) in [
            ("macos", "ioreg", MAC_IOREG),
            ("macos", "vmm", MAC_VMM),
            ("macos", "disks", MAC_DISKS),
            ("macos", "ports", MAC_PORTS),
            ("macos", "en0", MAC_EN0),
            ("windows", "reg", WINDOWS_REG),
            ("windows", "powershell", &WINDOWS_POWERSHELL[..]),
        ] {
            assert_eq!(argv.iter().map(|a| a.to_string()).collect::<Vec<_>>(), expected(os, name), "{os}.{name}");
        }
    }

    #[test]
    fn no_probe_command_goes_through_a_shell_or_wmic() {
        let all = [MAC_IOREG, MAC_VMM, MAC_DISKS, MAC_PORTS, MAC_EN0, MAC_HOSTNAME, WINDOWS_REG, &WINDOWS_POWERSHELL[..]];
        for argv in all {
            let program = argv[0].to_lowercase();
            for shell in ["/bin/sh", "/bin/bash", "/bin/zsh", "cmd.exe", "wmic"] {
                assert!(!program.ends_with(shell), "{program}");
            }
        }
        assert!(!WINDOWS_SCRIPT.to_lowercase().contains("wmic"));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_command_that_outlives_the_timeout_returns_none_quickly() {
        let started = Instant::now();
        assert_eq!(run_with_timeout("sleep", &["5"], Duration::from_millis(200)), None);
        assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    }

    #[test]
    fn a_command_that_finishes_in_time_returns_its_output() {
        let out = run_with_timeout("echo", &["hello"], Duration::from_secs(5));
        assert_eq!(out.as_deref().map(str::trim), Some("hello"));
    }

    #[test]
    fn a_grandchild_holding_the_pipe_does_not_hang_the_probe() {
        // The child is killed at the deadline; a background grandchild still holds stdout open.
        let started = Instant::now();
        assert_eq!(run_with_timeout("sh", &["-c", "sleep 5 & sleep 10"], Duration::from_millis(200)), None);
        assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
        // The child exits at once but the grandchild keeps the pipe: bounded by the 1 s drain.
        let started = Instant::now();
        assert_eq!(run_with_timeout("sh", &["-c", "sleep 5 & exit 0"], Duration::from_secs(5)), None);
        assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    }

    #[test]
    fn a_failing_or_missing_command_returns_none() {
        assert_eq!(run_with_timeout("false", &[], Duration::from_secs(5)), None);
        assert_eq!(run_with_timeout("/nonexistent/authvon-probe-command", &[], Duration::from_secs(5)), None);
    }
}
