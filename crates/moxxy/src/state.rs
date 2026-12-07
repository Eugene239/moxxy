use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct State {
    pub pid: u32,
    pub port: u16,
    pub adb_serial: String,
    pub capture_dir: PathBuf,
    pub ndjson_path: PathBuf,
    #[serde(default)]
    pub har_path: PathBuf,
    pub started_at: String,
    pub proxy_host: String,
}

pub fn home_from(env_value: Option<&str>, cwd: &Path) -> PathBuf {
    match env_value {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => cwd.join(".moxxy"),
    }
}

pub fn moxxy_home() -> Result<PathBuf> {
    let cwd = std::env::current_dir()?;
    let configured = std::env::var("MOXXY_HOME")
        .ok()
        .filter(|value| !value.is_empty());
    let home = home_from(configured.as_deref(), &cwd);
    fs::create_dir_all(&home)?;
    Ok(fs::canonicalize(&home).unwrap_or(home))
}

pub fn now_rfc3339() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn session_stamp() -> String {
    Utc::now().format("%Y%m%dT%H%M%SZ").to_string()
}

pub fn state_path(home: &Path) -> PathBuf {
    home.join("state.json")
}

pub fn pid_path(home: &Path) -> PathBuf {
    home.join("mitmdump.pid")
}

pub fn load(home: &Path) -> Result<Option<State>> {
    let path = state_path(home);
    if !path.is_file() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let state = serde_json::from_str(&text)
        .with_context(|| format!("invalid JSON in {}", path.display()))?;
    Ok(Some(state))
}

pub fn save(home: &Path, state: &State) -> Result<()> {
    fs::create_dir_all(home)?;
    let bytes = serde_json::to_vec_pretty(state)?;
    let mut payload = bytes;
    payload.push(b'\n');
    crate::util::write_atomic(&state_path(home), &payload)?;
    fs::write(pid_path(home), format!("{}\n", state.pid))?;
    Ok(())
}

pub fn clear(home: &Path) -> Result<()> {
    remove_if_present(&state_path(home))?;
    remove_if_present(&pid_path(home))?;
    Ok(())
}

pub fn read_pid(home: &Path) -> Option<u32> {
    let text = fs::read_to_string(pid_path(home)).ok()?;
    text.trim().parse().ok()
}

pub fn absolute(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

pub fn set_latest(home: &Path, target: &Path) -> Result<()> {
    let captures = home.join("captures");
    fs::create_dir_all(&captures)?;
    let link = captures.join("latest");
    match link.symlink_metadata() {
        Ok(meta) if meta.file_type().is_symlink() || meta.is_file() => fs::remove_file(&link)?,
        Ok(_) => bail!("{} exists and is not a symlink", link.display()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, &link)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(
            captures.join("latest.txt"),
            format!("{}\n", target.display()),
        )?;
        Ok(())
    }
}

pub fn latest_dir(home: &Path) -> Option<PathBuf> {
    let link = home.join("captures").join("latest");
    if link.is_dir() {
        return Some(fs::canonicalize(&link).unwrap_or(link));
    }
    let pointer = home.join("captures").join("latest.txt");
    let text = fs::read_to_string(pointer).ok()?;
    let path = PathBuf::from(text.trim());
    path.is_dir().then_some(path)
}

pub fn repo_root() -> Result<PathBuf> {
    if let Some(value) = std::env::var("MOXXY_ROOT")
        .ok()
        .filter(|value| !value.is_empty())
    {
        let path = PathBuf::from(&value);
        if has_addon(&path) {
            return Ok(path);
        }
        bail!("MOXXY_ROOT={value} does not contain addons/moxxy_record.py");
    }
    let mut starts = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        starts.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            starts.push(parent.to_path_buf());
        }
    }
    find_root_from(&starts)
}

pub fn find_root_from(starts: &[PathBuf]) -> Result<PathBuf> {
    for start in starts {
        let mut current = Some(start.as_path());
        while let Some(dir) = current {
            if has_addon(dir) {
                return Ok(dir.to_path_buf());
            }
            current = dir.parent();
        }
    }
    bail!("cannot find addons/moxxy_record.py. Set MOXXY_ROOT to the moxxy checkout.")
}

fn has_addon(dir: &Path) -> bool {
    dir.join("addons").join("moxxy_record.py").is_file()
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_defaults_to_dot_moxxy_under_cwd() {
        let cwd = Path::new("/work/app");
        assert_eq!(home_from(None, cwd), PathBuf::from("/work/app/.moxxy"));
        assert_eq!(home_from(Some(""), cwd), PathBuf::from("/work/app/.moxxy"));
        assert_eq!(
            home_from(Some("/tmp/moxxy-home"), cwd),
            PathBuf::from("/tmp/moxxy-home")
        );
    }

    #[test]
    fn find_root_walks_parents_until_addon_exists() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("moxxy-root-{nanos}"));
        let nested = root.join("a").join("b");
        fs::create_dir_all(root.join("addons")).unwrap();
        fs::create_dir_all(&nested).unwrap();
        fs::write(root.join("addons").join("moxxy_record.py"), b"# addon\n").unwrap();
        let found = find_root_from(&[nested]).unwrap();
        assert_eq!(found, root);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn save_roundtrip_and_latest_symlink() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let home = std::env::temp_dir().join(format!("moxxy-state-{nanos}"));
        fs::create_dir_all(&home).unwrap();
        let capture = home.join("captures").join("session");
        fs::create_dir_all(&capture).unwrap();
        let state = State {
            pid: 42,
            port: 8888,
            adb_serial: "emulator-5554".into(),
            capture_dir: capture.clone(),
            ndjson_path: capture.join("capture.ndjson"),
            har_path: capture.join("capture.har"),
            started_at: "2026-11-30T12:00:00Z".into(),
            proxy_host: "10.0.2.2".into(),
        };
        save(&home, &state).unwrap();
        assert_eq!(load(&home).unwrap().unwrap(), state);
        assert_eq!(read_pid(&home), Some(42));
        set_latest(&home, &capture).unwrap();
        assert_eq!(
            latest_dir(&home).unwrap().canonicalize().unwrap(),
            capture.canonicalize().unwrap()
        );
        clear(&home).unwrap();
        assert!(load(&home).unwrap().is_none());
        let _ = fs::remove_dir_all(&home);
    }
}
