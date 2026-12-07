use anyhow::{bail, Context, Result};
use std::fs::OpenOptions;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub struct SpawnRequest<'a> {
    pub listen_host: &'a str,
    pub port: u16,
    pub confdir: &'a Path,
    pub addon: Option<&'a Path>,
    pub capture_dir: Option<&'a Path>,
    pub log_path: &'a Path,
    pub workdir: &'a Path,
    pub rules_file: Option<&'a Path>,
}

pub struct MitmProc {
    child: Option<Child>,
    pub log_path: PathBuf,
}

impl MitmProc {
    pub fn id(&self) -> u32 {
        self.child
            .as_ref()
            .expect("mitmdump process is still tracked")
            .id()
    }

    pub fn child_mut(&mut self) -> &mut Child {
        self.child
            .as_mut()
            .expect("mitmdump process is still tracked")
    }

    /// Leave the process running after this value is dropped.
    pub fn disarm(mut self) {
        drop(self.child.take());
    }
}

impl Drop for MitmProc {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = stop_child(&mut child);
        }
    }
}

fn upstream_ca() -> Option<std::path::PathBuf> {
    if let Some(path) = std::env::var_os("MOXXY_UPSTREAM_CA").filter(|value| !value.is_empty()) {
        let path = std::path::PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    match os_trust_bundle() {
        Ok(path) => path,
        Err(err) => {
            eprintln!("==> upstream trust store left as mitmproxy default: {err:#}");
            None
        }
    }
}

/// Public CAs from certifi plus the OS trust store. mitmproxy otherwise verifies
/// upstream servers only with its own bundle, so a CA already trusted by the OS
/// (the same one Charles uses) would fail.
fn os_trust_bundle() -> Result<Option<std::path::PathBuf>> {
    let mut parts = Vec::new();
    if let Some(path) = certifi_bundle() {
        parts.push(std::fs::read(&path).with_context(|| format!("read {}", path.display()))?);
    }
    if let Some(os_pem) = os_trust_pem()? {
        parts.push(os_pem);
    }
    if parts.is_empty() {
        return Ok(None);
    }
    let home = std::env::var_os("HOME").filter(|value| !value.is_empty());
    let Some(home) = home else {
        return Ok(None);
    };
    let dest = std::path::PathBuf::from(home)
        .join(".moxxy")
        .join("os-trust.pem");
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    crate::util::write_atomic(&dest, &join_pems(&parts))?;
    Ok(Some(dest))
}

fn certifi_bundle() -> Option<std::path::PathBuf> {
    let python = crate::util::resolve_bin("PYTHON", "python3").ok()?;
    let output = Command::new(python)
        .args(["-c", "import certifi; print(certifi.where())"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let path = String::from_utf8(output.stdout).ok()?;
    let path = std::path::PathBuf::from(path.trim());
    path.is_file().then_some(path)
}

fn os_trust_pem() -> Result<Option<Vec<u8>>> {
    #[cfg(target_os = "macos")]
    {
        let keychains: Vec<_> = macos_keychains()
            .into_iter()
            .filter(|path| path.is_file())
            .collect();
        if keychains.is_empty() {
            return Ok(None);
        }
        let output = Command::new("security")
            .arg("find-certificate")
            .arg("-a")
            .arg("-p")
            .args(&keychains)
            .output()
            .context("security find-certificate")?;
        if !output.status.success() {
            bail!(
                "security find-certificate failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(Some(output.stdout))
    }
    #[cfg(not(target_os = "macos"))]
    {
        for path in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
        ] {
            if let Ok(bytes) = std::fs::read(path) {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }
}

#[cfg(target_os = "macos")]
fn macos_keychains() -> Vec<std::path::PathBuf> {
    let mut paths = vec![
        std::path::PathBuf::from("/System/Library/Keychains/SystemRootCertificates.keychain"),
        std::path::PathBuf::from("/Library/Keychains/System.keychain"),
    ];
    if let Some(home) = std::env::var_os("HOME").filter(|value| !value.is_empty()) {
        paths.push(std::path::PathBuf::from(home).join("Library/Keychains/login.keychain-db"));
    }
    paths
}

fn join_pems(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        if part.is_empty() {
            continue;
        }
        out.extend_from_slice(part);
        if !out.ends_with(b"\n") {
            out.push(b'\n');
        }
    }
    out
}

pub fn spawn(request: SpawnRequest<'_>) -> Result<MitmProc> {
    let bin = crate::util::resolve_bin("MITMDUMP", "mitmdump")?;
    if let Some(parent) = request.log_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let log = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(request.log_path)
        .with_context(|| format!("open {}", request.log_path.display()))?;
    let stderr = log.try_clone()?;

    let mut cmd = Command::new(&bin);
    cmd.arg("--listen-host")
        .arg(request.listen_host)
        .arg("--listen-port")
        .arg(request.port.to_string())
        .arg("--set")
        .arg(format!("confdir={}", request.confdir.display()))
        // The emulator is not 127.0.0.1. Keep the proxy usable from the virtual network.
        .arg("--set")
        .arg("block_global=false");
    if let Some(ca) = upstream_ca() {
        cmd.arg("--set")
            .arg(format!("ssl_verify_upstream_trusted_ca={}", ca.display()));
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(stderr))
        .current_dir(request.workdir);
    if let Some(addon) = request.addon {
        cmd.arg("-s").arg(addon);
    }
    if let Some(capture_dir) = request.capture_dir {
        let max_bytes =
            std::env::var("MOXXY_MAX_BODY_BYTES").unwrap_or_else(|_| "262144".to_string());
        cmd.env("MOXXY_CAPTURE_DIR", capture_dir);
        cmd.env("MOXXY_MAX_BODY_BYTES", max_bytes);
    }
    if let Some(rules_file) = request.rules_file {
        cmd.env("MOXXY_RULES_FILE", rules_file);
    }
    detach(&mut cmd);
    let child = cmd
        .spawn()
        .with_context(|| format!("spawn {}", bin.display()))?;
    Ok(MitmProc {
        child: Some(child),
        log_path: request.log_path.to_path_buf(),
    })
}

pub fn wait_until_listening(proc: &mut MitmProc, port: u16, timeout: Duration) -> Result<()> {
    let start = Instant::now();
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    loop {
        if let Some(status) = proc.child_mut().try_wait()? {
            bail!("mitmdump exited {status}");
        }
        match TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            Ok(_) => return Ok(()),
            Err(_) if start.elapsed() > timeout => {
                bail!(
                    "mitmdump did not listen on {port} within {}s. See {}",
                    timeout.as_secs(),
                    proc.log_path.display()
                );
            }
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
}

pub fn stop_child(child: &mut Child) -> Result<()> {
    if child.try_wait()?.is_some() {
        return Ok(());
    }
    stop_pid(child.id())?;
    let _ = child.wait();
    Ok(())
}

pub fn stop_pid(pid: u32) -> Result<()> {
    if pid <= 1 {
        bail!("refusing to signal pid {pid}");
    }
    if !pid_alive(pid) {
        return Ok(());
    }
    signal(pid, "TERM")?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if !pid_alive(pid) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(200));
    }
    signal(pid, "KILL")?;
    Ok(())
}

pub fn pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        Command::new("kill")
            .args(["-0", "--", &pid.to_string()])
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}")])
            .output()
            .map(|output| String::from_utf8_lossy(&output.stdout).contains(&pid.to_string()))
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proc {
    Ours,
    Other,
    Dead,
}

pub fn classify(pid: u32) -> Proc {
    if !pid_alive(pid) {
        return Proc::Dead;
    }
    match command_line(pid) {
        Some(cmd) if cmd.contains("mitmdump") || cmd.contains("moxxy_record.py") => Proc::Ours,
        Some(_) | None => Proc::Other,
    }
}

pub fn port_is_free(port: u16) -> bool {
    TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).is_ok()
}

pub fn free_port() -> Result<u16> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    Ok(listener.local_addr()?.port())
}

pub fn describe_listener(port: u16) -> String {
    let filter = format!("-iTCP:{port}");
    let output = Command::new("lsof")
        .args(["-nP", &filter, "-sTCP:LISTEN"])
        .output();
    let Ok(output) = output else {
        return format!("{port} is in use");
    };
    if !output.status.success() {
        return format!("{port} is in use");
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("COMMAND"))
        .collect();
    if lines.is_empty() {
        format!("{port} is in use")
    } else {
        format!("{port} is in use: {}", lines.join("; "))
    }
}

fn command_line(pid: u32) -> Option<String> {
    let output = Command::new("ps")
        .args(["-ww", "-p", &pid.to_string(), "-o", "command="])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn signal(pid: u32, signal_name: &str) -> Result<()> {
    #[cfg(unix)]
    {
        let group = format!("-{pid}");
        let group_status = Command::new("kill")
            .args(["-s", signal_name, "--", &group])
            .status();
        if group_status.map(|status| status.success()).unwrap_or(false) {
            return Ok(());
        }
        let status = Command::new("kill")
            .args(["-s", signal_name, "--", &pid.to_string()])
            .status()
            .with_context(|| format!("signal {pid}"))?;
        if !status.success() && pid_alive(pid) {
            bail!("failed to signal {pid}");
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = signal_name;
        let status = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .status()
            .with_context(|| format!("taskkill {pid}"))?;
        if !status.success() && pid_alive(pid) {
            bail!("failed to signal {pid}");
        }
        Ok(())
    }
}

fn detach(cmd: &mut Command) {
    #[cfg(unix)]
    {
        // SAFETY: runs in the forked child before exec. setsid detaches the proxy
        // from the caller's terminal session so it keeps running after `moxxy up` exits.
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = cmd;
    }
}

#[cfg(test)]
mod tests {
    use super::join_pems;

    #[test]
    fn pem_parts_stay_separated() {
        let joined = join_pems(&[
            b"-----BEGIN CERTIFICATE-----\nMIIA".to_vec(),
            b"-----BEGIN CERTIFICATE-----\nMIIB\n".to_vec(),
        ]);
        let text = String::from_utf8(joined).unwrap();
        assert_eq!(
            text,
            "-----BEGIN CERTIFICATE-----\nMIIA\n-----BEGIN CERTIFICATE-----\nMIIB\n"
        );
    }
}
