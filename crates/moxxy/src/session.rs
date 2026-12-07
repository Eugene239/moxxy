use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use crate::mitm::{self, Proc};
use crate::state::{self, State};

pub struct Outcome {
    pub value: Value,
    pub human: String,
    pub code: i32,
}

impl Outcome {
    pub(crate) fn ok(value: Value, human: String) -> Self {
        Self {
            value,
            human,
            code: 0,
        }
    }

    fn with_code(value: Value, human: String, code: i32) -> Self {
        Self { value, human, code }
    }
}

pub struct UpOptions {
    pub port: u16,
    pub serial: Option<String>,
    pub capture_dir: Option<PathBuf>,
    pub proxy_host: String,
}

pub fn up(opts: UpOptions) -> Result<Outcome> {
    if opts.port == 0 {
        bail!("--port must be greater than 0");
    }
    if opts.proxy_host.is_empty() || opts.proxy_host.chars().any(char::is_whitespace) {
        bail!("invalid --proxy-host");
    }

    let home = state::moxxy_home()?;
    let addon = state::repo_root()?.join("addons").join("moxxy_record.py");
    if !addon.is_file() {
        bail!("addon not found at {}", addon.display());
    }
    let _mitmdump = crate::util::resolve_bin("MITMDUMP", "mitmdump")?;

    if let Some(existing) = state::load(&home)? {
        match mitm::classify(existing.pid) {
            Proc::Ours => {
                bail!(
                    "proxy already running (pid {}). Run `moxxy down` first.",
                    existing.pid
                )
            }
            Proc::Dead | Proc::Other => state::clear(&home)?,
        }
    }
    if !mitm::port_is_free(opts.port) {
        bail!("{}", mitm::describe_listener(opts.port));
    }

    let serial = crate::adb::resolve_serial(opts.serial.clone())?;
    let ca = crate::cert::ensure(&home)?;
    let installed = crate::cert::install(&serial, &ca, &home)?;
    eprintln!(
        "CA {store} on {serial} ({path})",
        store = if installed.skipped {
            "already present"
        } else if installed.store == "downloads" {
            "saved to Download"
        } else {
            "installed"
        },
        path = installed.device_path,
    );
    if !mitm::port_is_free(opts.port) {
        bail!("{}", mitm::describe_listener(opts.port));
    }

    let capture_dir = match &opts.capture_dir {
        Some(dir) => {
            let dir = state::absolute(dir)?;
            fs::create_dir_all(&dir)?;
            dir
        }
        None => {
            let dir = home.join("captures").join(state::session_stamp());
            fs::create_dir_all(&dir)?;
            dir
        }
    };
    state::set_latest(&home, &capture_dir)?;

    let confdir = crate::cert::ca_confdir()?;
    let log_path = home.join("mitmdump.log");
    let rules_file = crate::rules::rules_path()?;
    let mut proc = mitm::spawn(mitm::SpawnRequest {
        listen_host: "0.0.0.0",
        port: opts.port,
        confdir: &confdir,
        addon: Some(&addon),
        capture_dir: Some(&capture_dir),
        log_path: &log_path,
        workdir: &home,
        rules_file: Some(&rules_file),
    })?;
    if let Err(err) = mitm::wait_until_listening(&mut proc, opts.port, Duration::from_secs(20)) {
        let tail = crate::util::read_tail(&log_path, 40);
        bail!("{err}\n{tail}");
    }
    crate::adb::set_proxy(&serial, &opts.proxy_host, opts.port)?;

    let pid = proc.id();
    let ndjson = capture_dir.join("capture.ndjson");
    let har = capture_dir.join("capture.har");
    let saved = State {
        pid,
        port: opts.port,
        adb_serial: serial.clone(),
        capture_dir: capture_dir.clone(),
        ndjson_path: ndjson.clone(),
        har_path: har.clone(),
        started_at: state::now_rfc3339(),
        proxy_host: opts.proxy_host.clone(),
    };
    if let Err(err) = state::save(&home, &saved) {
        let _ = crate::adb::clear_proxy(&serial);
        return Err(err);
    }
    proc.disarm();

    let device_proxy = crate::adb::get_proxy(&serial).unwrap_or_default();
    let cert_path = installed.device_path.clone();
    let cert_store = installed.store.clone();
    let value = json!({
        "ok": true,
        "pid": pid,
        "port": opts.port,
        "listen": format!("0.0.0.0:{}", opts.port),
        "proxy": format!("{}:{}", opts.proxy_host, opts.port),
        "device_proxy": device_proxy,
        "serial": serial,
        "capture_dir": capture_dir.display().to_string(),
        "ndjson": ndjson.display().to_string(),
        "har": har.display().to_string(),
        "log": log_path.display().to_string(),
        "cert_skipped": installed.skipped,
        "cert_store": cert_store,
        "cert_path": cert_path,
    });
    let human = format!(
        "listening on 0.0.0.0:{port}\ndevice {serial} http_proxy={host}:{port}\ncertificate: {cert}\nndjson: {ndjson}\nhar: {har}\nlog: {log}",
        port = opts.port,
        host = opts.proxy_host,
        cert = cert_path,
        ndjson = ndjson.display(),
        har = har.display(),
        log = log_path.display(),
    );
    Ok(Outcome::ok(value, human))
}

pub fn down(serial_flag: Option<String>) -> Result<Outcome> {
    let home = state::moxxy_home()?;
    let loaded = state::load(&home)?;
    let pid = loaded
        .as_ref()
        .map(|state| state.pid)
        .or_else(|| state::read_pid(&home));
    let mut stopped = None;
    if let Some(pid) = pid {
        match mitm::classify(pid) {
            Proc::Ours => {
                mitm::stop_pid(pid)?;
                stopped = Some(pid);
            }
            Proc::Dead => {}
            Proc::Other => eprintln!("warning: pid {pid} is not mitmdump; left it running"),
        }
    }

    let serial = if let Some(flag) = serial_flag.filter(|value| !value.is_empty()) {
        Some(flag)
    } else if let Some(state) = &loaded {
        Some(state.adb_serial.clone())
    } else {
        std::env::var("ANDROID_SERIAL")
            .ok()
            .filter(|value| !value.is_empty())
    };

    let mut proxy_cleared = false;
    let mut warning = None;
    match &serial {
        Some(serial) => match crate::adb::clear_proxy(serial) {
            Ok(()) => proxy_cleared = true,
            Err(err) => {
                warning = Some(err.to_string());
                eprintln!("warning: failed to clear http_proxy on {serial}: {err}");
            }
        },
        None => {
            warning = Some("no device serial; emulator proxy was not changed".into());
            eprintln!("warning: no device serial; emulator proxy was not changed");
        }
    }

    let ndjson = loaded
        .as_ref()
        .map(|state| state.ndjson_path.display().to_string());
    let har = loaded.as_ref().map(|state| {
        if state.har_path.as_os_str().is_empty() {
            state.capture_dir.join("capture.har").display().to_string()
        } else {
            state.har_path.display().to_string()
        }
    });
    state::clear(&home)?;

    let value = json!({
        "ok": warning.is_none(),
        "stopped_pid": stopped,
        "proxy_cleared": proxy_cleared,
        "serial": serial,
        "ndjson": ndjson,
        "har": har,
        "warning": warning,
    });
    let mut human = match stopped {
        Some(pid) => format!("stopped pid {pid}"),
        None => "no mitmdump process was running".to_string(),
    };
    if proxy_cleared {
        if let Some(serial) = serial.as_deref() {
            human.push_str(&format!("\ncleared http_proxy on {serial}"));
        }
    }
    if let Some(path) = ndjson.as_deref() {
        human.push_str(&format!("\nndjson: {path}"));
    }
    if let Some(path) = har.as_deref() {
        human.push_str(&format!("\nhar: {path}"));
    }
    let code = if warning.is_none() { 0 } else { 1 };
    Ok(Outcome::with_code(value, human, code))
}

pub fn status(serial_flag: Option<String>) -> Result<Outcome> {
    let home = state::moxxy_home()?;
    let loaded = state::load(&home)?;
    let (running, pid, port, capture_dir) = if let Some(state) = &loaded {
        let running = matches!(mitm::classify(state.pid), Proc::Ours);
        (
            running,
            Some(state.pid),
            Some(state.port),
            Some(state.capture_dir.display().to_string()),
        )
    } else {
        (false, None, None, None)
    };
    let serial = if let Some(flag) = serial_flag.filter(|value| !value.is_empty()) {
        Some(flag)
    } else if let Some(state) = &loaded {
        Some(state.adb_serial.clone())
    } else {
        crate::adb::resolve_serial(None).ok()
    };
    let device_proxy = serial
        .as_deref()
        .and_then(|serial| crate::adb::get_proxy(serial).ok());
    let port_open = port
        .map(|value| !mitm::port_is_free(value))
        .unwrap_or(false);
    let human = format!(
        "running: {running}\npid: {pid}\nport: {port} open={port_open}\ndevice: {serial}\nhttp_proxy: {proxy}\ncapture: {capture}",
        pid = pid.map(|value| value.to_string()).unwrap_or_else(|| "-".into()),
        port = port.map(|value| value.to_string()).unwrap_or_else(|| "-".into()),
        serial = serial.clone().unwrap_or_else(|| "-".into()),
        proxy = device_proxy.clone().unwrap_or_else(|| "-".into()),
        capture = capture_dir.clone().unwrap_or_else(|| "-".into()),
    );
    let value = json!({
        "ok": true,
        "running": running,
        "pid": pid,
        "port": port,
        "port_open": port_open,
        "serial": serial,
        "device_proxy": device_proxy,
        "capture_dir": capture_dir,
    });
    Ok(Outcome::ok(value, human))
}

pub fn cert_ensure() -> Result<Outcome> {
    let home = state::moxxy_home()?;
    let path = crate::cert::ensure(&home)?;
    let text = path.display().to_string();
    Ok(Outcome::ok(json!({"ok": true, "cert": text}), text))
}

pub fn cert_install(serial_flag: Option<String>) -> Result<Outcome> {
    let home = state::moxxy_home()?;
    let serial = crate::adb::resolve_serial(serial_flag)?;
    let ca = crate::cert::ensure(&home)?;
    let report = crate::cert::install(&serial, &ca, &home)?;
    let human = if report.store == "downloads" {
        format!("saved {} on {serial}", report.device_path)
    } else if report.skipped {
        format!("already installed {} on {serial}", report.device_path)
    } else {
        format!("installed {} on {serial}", report.device_path)
    };
    Ok(Outcome::ok(
        json!({
            "ok": true,
            "serial": serial,
            "hash": report.hash,
            "path": report.device_path,
            "store": report.store,
            "skipped": report.skipped,
        }),
        human,
    ))
}

pub fn record_tail(count: usize) -> Result<Outcome> {
    let home = state::moxxy_home()?;
    let path = crate::record::capture_ndjson(&home)?;
    let records = crate::record::read_ndjson(&path)?;
    let selected = crate::record::tail(&records, count);
    let human = crate::record::format_tail(&selected);
    Ok(Outcome::ok(Value::Array(selected), human))
}

pub fn record_show(id: &str) -> Result<Outcome> {
    let home = state::moxxy_home()?;
    let path = crate::record::capture_ndjson(&home)?;
    let records = crate::record::read_ndjson(&path)?;
    let Some(record) = crate::record::find_id(&records, id) else {
        bail!("no exchange with id {id} in {}", path.display());
    };
    let human = serde_json::to_string_pretty(&record)?;
    Ok(Outcome::ok(record, human))
}

pub fn har_export(dest: Option<PathBuf>, json_mode: bool) -> Result<Outcome> {
    let home = state::moxxy_home()?;
    match crate::record::export_har(&home, dest.as_deref(), json_mode)? {
        None => Ok(Outcome::ok(Value::Null, String::new())),
        Some(value) => {
            let human = match value.get("source") {
                Some(_) => format!("wrote {}", value["path"].as_str().unwrap_or("")),
                None => value["path"].as_str().unwrap_or("").to_string(),
            };
            Ok(Outcome::ok(value, human))
        }
    }
}
