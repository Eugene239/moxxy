use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

pub struct InstallReport {
    pub hash: String,
    pub device_path: String,
    pub skipped: bool,
    /// `system` or `downloads`.
    pub store: String,
}

const DOWNLOAD_CERT: &str = "/sdcard/Download/mitmproxy-ca-cert.cer";

/// CA directory for this OS user. The same user on this computer reuses it.
/// Another user or computer gets a different directory and therefore a different CA.
pub fn ca_confdir() -> Result<PathBuf> {
    let override_dir = std::env::var("MOXXY_CA_DIR").ok();
    Ok(ca_confdir_from(&user_home()?, override_dir.as_deref()))
}

pub fn ca_confdir_from(user_home: &Path, override_dir: Option<&str>) -> PathBuf {
    match override_dir {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => user_home.join(".moxxy").join("mitmproxy"),
    }
}

fn user_home() -> Result<PathBuf> {
    for key in ["HOME", "USERPROFILE"] {
        if let Some(value) = std::env::var_os(key).filter(|value| !value.is_empty()) {
            return Ok(PathBuf::from(value));
        }
    }
    bail!("HOME is not set; set MOXXY_CA_DIR to choose where the CA is stored")
}

pub fn ensure(home: &Path) -> Result<PathBuf> {
    let confdir = ca_confdir()?;
    std::fs::create_dir_all(&confdir)?;
    import_legacy_ca(&confdir, &home.join("mitmproxy"))?;
    if let Some(path) = find_ca(&confdir) {
        return Ok(path);
    }

    let port = crate::mitm::free_port()?;
    let log_path = home.join("ca-init.log");
    let mut proc = crate::mitm::spawn(crate::mitm::SpawnRequest {
        listen_host: "127.0.0.1",
        port,
        confdir: &confdir,
        addon: None,
        capture_dir: None,
        log_path: &log_path,
        workdir: home,
        rules_file: None,
    })?;

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut found = None;
    while Instant::now() < deadline {
        if let Some(path) = find_ca(&confdir) {
            found = Some(path);
            break;
        }
        if let Some(status) = proc.child_mut().try_wait()? {
            let tail = crate::util::read_tail(&log_path, 40);
            bail!("mitmdump exited {status} before writing a CA\n{tail}");
        }
        thread::sleep(Duration::from_millis(200));
    }
    drop(proc);

    match found.or_else(|| find_ca(&confdir)) {
        Some(path) => Ok(path),
        None => {
            let tail = crate::util::read_tail(&log_path, 40);
            bail!(
                "mitmdump did not write a CA in {}\n{tail}",
                confdir.display()
            )
        }
    }
}

pub fn install(serial: &str, ca_path: &Path, home: &Path) -> Result<InstallReport> {
    let hash = subject_hash(ca_path)?;
    let local = write_android_cert(home, ca_path, &hash)?;
    let device_path = format!("/system/etc/security/cacerts/{hash}.0");
    if crate::adb::remote_file_exists(serial, &device_path)? {
        return Ok(InstallReport {
            hash,
            device_path,
            skipped: true,
            store: "system".to_string(),
        });
    }

    if let Some(reason) = crate::adb::root_blocked(serial)? {
        eprintln!("==> system CA skipped: {reason}");
        return save_download(serial, ca_path, hash);
    }

    match install_system(serial, &local, &device_path) {
        Ok(()) => Ok(InstallReport {
            hash,
            device_path,
            skipped: false,
            store: "system".to_string(),
        }),
        Err(err) => {
            eprintln!("==> system CA install failed: {err:#}");
            save_download(serial, ca_path, hash)
        }
    }
}

fn install_system(serial: &str, local: &Path, device_path: &str) -> Result<()> {
    eprintln!("==> adb root");
    crate::adb::root(serial)?;
    eprintln!("==> avbctl disable-verification");
    crate::adb::disable_verification(serial)?;
    eprintln!("==> reboot");
    crate::adb::reboot_and_wait(serial)?;
    eprintln!("==> adb root");
    crate::adb::root(serial)?;
    eprintln!("==> adb remount");
    crate::adb::remount(serial)?;
    eprintln!("==> push {device_path}");
    crate::adb::push(serial, local, device_path)?;
    eprintln!("==> chmod 644");
    crate::adb::shell(serial, &format!("chmod 644 {device_path}"))?;
    eprintln!("==> reboot");
    crate::adb::reboot_and_wait(serial)?;
    if !crate::adb::remote_file_exists(serial, device_path)? {
        bail!("certificate was not found at {device_path} after install");
    }
    Ok(())
}

fn save_download(serial: &str, ca_path: &Path, hash: String) -> Result<InstallReport> {
    eprintln!("==> push {DOWNLOAD_CERT}");
    crate::adb::shell(serial, "mkdir -p /sdcard/Download")?;
    crate::adb::push(serial, ca_path, DOWNLOAD_CERT)?;
    if !crate::adb::remote_file_exists(serial, DOWNLOAD_CERT)? {
        bail!("certificate was not found at {DOWNLOAD_CERT}");
    }
    Ok(InstallReport {
        hash,
        device_path: DOWNLOAD_CERT.to_string(),
        skipped: false,
        store: "downloads".to_string(),
    })
}

fn import_legacy_ca(confdir: &Path, legacy: &Path) -> Result<()> {
    if find_ca(confdir).is_some() || find_ca(legacy).is_none() {
        return Ok(());
    }
    if same_dir(confdir, legacy) {
        return Ok(());
    }
    std::fs::create_dir_all(confdir)?;
    for entry in std::fs::read_dir(legacy)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let dest = confdir.join(entry.file_name());
        if !dest.exists() {
            std::fs::copy(entry.path(), dest)?;
        }
    }
    Ok(())
}

fn same_dir(left: &Path, right: &Path) -> bool {
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

pub fn find_ca(confdir: &Path) -> Option<PathBuf> {
    ["mitmproxy-ca-cert.cer", "mitmproxy-ca-cert.pem"]
        .into_iter()
        .map(|name| confdir.join(name))
        .find(|path| path.is_file())
}

pub fn subject_hash(ca_path: &Path) -> Result<String> {
    let openssl = crate::util::resolve_bin("OPENSSL", "openssl")?;
    let output = Command::new(&openssl)
        .args(["x509", "-inform", "PEM", "-subject_hash_old", "-in"])
        .arg(ca_path)
        .output()
        .with_context(|| format!("openssl x509 {}", ca_path.display()))?;
    if !output.status.success() {
        bail!(
            "openssl subject_hash_old failed: {}",
            crate::util::output_text(&output)
        );
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let hash = text.lines().next().unwrap_or("").trim().to_string();
    if hash.len() != 8 || !hash.chars().all(|ch| ch.is_ascii_hexdigit()) {
        bail!("unexpected certificate hash {hash:?}");
    }
    Ok(hash)
}

fn write_android_cert(home: &Path, ca_path: &Path, hash: &str) -> Result<PathBuf> {
    let dir = home.join("certs");
    std::fs::create_dir_all(&dir)?;
    let dest = dir.join(format!("{hash}.0"));
    std::fs::copy(ca_path, &dest)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(&dest)?.permissions();
        permissions.set_mode(0o644);
        std::fs::set_permissions(&dest, permissions)?;
    }
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_dir_follows_the_os_user_unless_overridden() {
        let home = Path::new("/Users/example");
        assert_eq!(
            ca_confdir_from(home, None),
            PathBuf::from("/Users/example/.moxxy/mitmproxy")
        );
        assert_eq!(
            ca_confdir_from(home, Some("")),
            PathBuf::from("/Users/example/.moxxy/mitmproxy")
        );
        assert_eq!(
            ca_confdir_from(home, Some("/tmp/other-ca")),
            PathBuf::from("/tmp/other-ca")
        );
    }

    #[test]
    fn legacy_project_ca_is_copied_once() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("moxxy-ca-{nanos}"));
        let legacy = root.join("project").join("mitmproxy");
        let dest = root.join("user").join("mitmproxy");
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("mitmproxy-ca-cert.pem"), b"cert").unwrap();
        std::fs::write(legacy.join("mitmproxy-ca.pem"), b"key").unwrap();
        import_legacy_ca(&dest, &legacy).unwrap();
        assert_eq!(
            std::fs::read(dest.join("mitmproxy-ca.pem")).unwrap(),
            b"key"
        );
        import_legacy_ca(&dest, &legacy).unwrap();
        let _ = std::fs::remove_dir_all(root);
    }
}
