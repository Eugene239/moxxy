use anyhow::{anyhow, bail, Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn output_text(output: &Output) -> String {
    let mut text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !err.is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&err);
    }
    text
}

pub fn resolve_bin(env_key: &str, name: &str) -> Result<PathBuf> {
    let configured = std::env::var(env_key)
        .ok()
        .filter(|value| !value.is_empty());
    let candidate = configured.clone().unwrap_or_else(|| name.to_string());
    if candidate.contains('/') || Path::new(&candidate).is_absolute() {
        let path = PathBuf::from(&candidate);
        if is_executable(&path) {
            return Ok(path);
        }
        bail!("{env_key}={candidate} is not an executable file");
    }
    which_in(&candidate, std::env::var_os("PATH"))
        .ok_or_else(|| anyhow!("{candidate} not found on PATH"))
}

pub fn which_in(name: &str, path: Option<std::ffi::OsString>) -> Option<PathBuf> {
    let path = path?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{name}.exe"));
            if is_executable(&exe) {
                return Some(exe);
            }
        }
    }
    None
}

pub fn is_executable(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|meta| meta.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn read_tail(path: &Path, lines: usize) -> String {
    let Ok(text) = fs::read_to_string(path) else {
        return String::new();
    };
    let all: Vec<&str> = text.lines().collect();
    let start = all.len().saturating_sub(lines);
    all[start..].join("\n")
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".{}.tmp", unique_suffix()));
    let tmp = path.with_file_name(tmp_name);
    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)
        .with_context(|| format!("rename {} to {}", tmp.display(), path.display()))?;
    Ok(())
}

fn unique_suffix() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
}

pub fn command_version(bin: &Path, args: &[&str]) -> String {
    let Ok(output) = std::process::Command::new(bin).args(args).output() else {
        return bin.display().to_string();
    };
    let text = output_text(&output);
    let first = text.lines().next().unwrap_or("").trim();
    if first.is_empty() {
        bin.display().to_string()
    } else {
        format!("{} ({first})", bin.display())
    }
}
