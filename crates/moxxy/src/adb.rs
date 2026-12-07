use anyhow::{bail, Result};
use std::path::Path;
use std::process::Output;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub serial: String,
    pub state: String,
}

pub fn explicit_serial(flag: Option<String>) -> Option<String> {
    flag.filter(|value| !value.is_empty()).or_else(|| {
        std::env::var("ANDROID_SERIAL")
            .ok()
            .filter(|value| !value.is_empty())
    })
}

pub fn resolve_serial(flag: Option<String>) -> Result<String> {
    let requested = explicit_serial(flag);
    let devices = list_devices()?;
    select_serial(&devices, requested.as_deref())
}

pub fn list_devices() -> Result<Vec<Device>> {
    let output = run(None, &["devices"])?;
    if !output.status.success() {
        bail!("adb devices failed: {}", crate::util::output_text(&output));
    }
    Ok(parse_devices(&String::from_utf8_lossy(&output.stdout)))
}

pub fn parse_devices(text: &str) -> Vec<Device> {
    let mut devices = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("List of") || line.starts_with('*') {
            continue;
        }
        let mut parts = line.split_whitespace();
        if let (Some(serial), Some(state)) = (parts.next(), parts.next()) {
            devices.push(Device {
                serial: serial.to_string(),
                state: state.to_string(),
            });
        }
    }
    devices
}

pub fn select_serial(devices: &[Device], requested: Option<&str>) -> Result<String> {
    if let Some(serial) = requested {
        let Some(device) = devices.iter().find(|device| device.serial == serial) else {
            bail!("device {serial} not found");
        };
        if device.state != "device" {
            bail!("device {serial} is {}", device.state);
        }
        return Ok(serial.to_string());
    }

    let online: Vec<&Device> = devices
        .iter()
        .filter(|device| device.state == "device")
        .collect();
    match online.len() {
        1 => Ok(online[0].serial.clone()),
        0 if devices.is_empty() => bail!("no adb devices attached"),
        0 => {
            let listed = devices
                .iter()
                .map(|device| format!("{} {}", device.serial, device.state))
                .collect::<Vec<_>>()
                .join(", ");
            bail!("no adb device in state 'device' ({listed})")
        }
        _ => {
            let listed = online
                .iter()
                .map(|device| device.serial.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            bail!("multiple devices ({listed}); pass --serial or set ANDROID_SERIAL")
        }
    }
}

pub fn run(serial: Option<&str>, args: &[&str]) -> Result<Output> {
    let bin = crate::util::resolve_bin("ADB", "adb")?;
    let mut cmd = std::process::Command::new(&bin);
    if let Some(serial) = serial {
        cmd.arg("-s").arg(serial);
    }
    cmd.args(args);
    cmd.output()
        .map_err(|err| anyhow::anyhow!("failed to spawn {}: {err}", bin.display()))
}

pub fn shell(serial: &str, command: &str) -> Result<String> {
    let output = run(Some(serial), &["shell", command])?;
    if !output.status.success() {
        bail!(
            "adb shell {command} failed: {}",
            crate::util::output_text(&output)
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

pub fn remote_file_exists(serial: &str, path: &str) -> Result<bool> {
    let output = run(Some(serial), &["shell", "ls", path])?;
    Ok(output.status.success())
}

pub fn push(serial: &str, local: &Path, remote: &str) -> Result<()> {
    let local = local.to_string_lossy().into_owned();
    let output = run(Some(serial), &["push", &local, remote])?;
    if !output.status.success() {
        bail!("adb push failed: {}", crate::util::output_text(&output));
    }
    Ok(())
}

pub fn root_refused(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("cannot run as root") || lower.contains("production builds")
}

/// `Some(message)` when this image rejects `adb root`. `None` when root is available.
pub fn root_blocked(serial: &str) -> Result<Option<String>> {
    let output = run(Some(serial), &["root"])?;
    let text = crate::util::output_text(&output);
    if root_refused(&text) {
        return Ok(Some(text.trim().to_string()));
    }
    if output.status.success() {
        let _ = run(Some(serial), &["wait-for-device"]);
        thread::sleep(Duration::from_millis(500));
    }
    Ok(None)
}

pub fn root(serial: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(40);
    let mut last = String::new();
    while Instant::now() < deadline {
        let output = run(Some(serial), &["root"])?;
        last = crate::util::output_text(&output);
        if root_refused(&last) {
            bail!(
                "adb root is not available on {serial}. Use a Google APIs emulator image, not a Google Play image. {}",
                last.trim()
            );
        }
        if output.status.success() {
            let _ = run(Some(serial), &["wait-for-device"]);
            thread::sleep(Duration::from_millis(500));
            return Ok(());
        }
        thread::sleep(Duration::from_secs(1));
    }
    bail!("adb root failed: {}", last.trim());
}

pub fn disable_verification(serial: &str) -> Result<()> {
    let output = run(Some(serial), &["shell", "avbctl", "disable-verification"])?;
    let text = crate::util::output_text(&output);
    if output.status.success() || text.to_lowercase().contains("already") {
        return Ok(());
    }
    bail!("avbctl disable-verification failed: {}", text.trim());
}

pub fn reboot_and_wait(serial: &str) -> Result<()> {
    let output = run(Some(serial), &["reboot"])?;
    if !output.status.success() {
        eprintln!(
            "warning: adb reboot returned {}: {}",
            output.status,
            crate::util::output_text(&output)
        );
    }
    wait_boot(serial, Duration::from_secs(180))
}

pub fn wait_boot(serial: &str, timeout: Duration) -> Result<()> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        let _ = run(Some(serial), &["wait-for-device"]);
        if let Ok(value) = shell(serial, "getprop sys.boot_completed") {
            if value.trim() == "1" {
                thread::sleep(Duration::from_secs(1));
                return Ok(());
            }
        }
        thread::sleep(Duration::from_secs(2));
    }
    bail!(
        "device {serial} did not finish booting within {}s",
        timeout.as_secs()
    );
}

pub fn remount(serial: &str) -> Result<()> {
    let output = run(Some(serial), &["remount"])?;
    let text = crate::util::output_text(&output);
    if output.status.success() && !text.to_lowercase().contains("remount failed") {
        return Ok(());
    }
    bail!(
        "adb remount failed: {}. Start the emulator with -writable-system on a Google APIs image (not Google Play), then run this command again.",
        text.trim()
    );
}

pub fn set_proxy(serial: &str, host: &str, port: u16) -> Result<()> {
    shell(
        serial,
        &format!("settings put global http_proxy {host}:{port}"),
    )?;
    Ok(())
}

pub fn clear_proxy(serial: &str) -> Result<()> {
    shell(serial, "settings put global http_proxy :0")?;
    Ok(())
}

pub fn get_proxy(serial: &str) -> Result<String> {
    shell(serial, "settings get global http_proxy")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_adb_devices_table() {
        let text = "\
List of devices attached\n\
emulator-5554\tdevice\n\
emulator-5556\toffline\n\
\n\
* daemon not running\n\
192.168.1.20:5555 device\n";
        let devices = parse_devices(text);
        assert_eq!(
            devices,
            vec![
                Device {
                    serial: "emulator-5554".into(),
                    state: "device".into()
                },
                Device {
                    serial: "emulator-5556".into(),
                    state: "offline".into()
                },
                Device {
                    serial: "192.168.1.20:5555".into(),
                    state: "device".into()
                },
            ]
        );
    }

    #[test]
    fn selects_the_only_online_device() {
        let devices = vec![
            Device {
                serial: "emulator-5554".into(),
                state: "device".into(),
            },
            Device {
                serial: "emulator-5556".into(),
                state: "offline".into(),
            },
        ];
        assert_eq!(select_serial(&devices, None).unwrap(), "emulator-5554");
    }

    #[test]
    fn rejects_ambiguous_and_bad_states() {
        let devices = vec![
            Device {
                serial: "emulator-5554".into(),
                state: "device".into(),
            },
            Device {
                serial: "emulator-5556".into(),
                state: "device".into(),
            },
        ];
        assert!(select_serial(&devices, None)
            .unwrap_err()
            .to_string()
            .contains("multiple"));
        assert!(select_serial(&devices, Some("missing"))
            .unwrap_err()
            .to_string()
            .contains("not found"));
        assert!(select_serial(
            &[Device {
                serial: "emulator-5554".into(),
                state: "unauthorized".into()
            }],
            Some("emulator-5554")
        )
        .unwrap_err()
        .to_string()
        .contains("unauthorized"));
        assert!(select_serial(&[], None)
            .unwrap_err()
            .to_string()
            .contains("no adb devices"));
    }

    #[test]
    fn detects_production_image_root_refusal() {
        assert!(root_refused("adbd cannot run as root in production builds"));
        assert!(!root_refused("adbd is already running as root"));
    }
}
