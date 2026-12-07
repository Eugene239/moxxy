use anyhow::{bail, Result};
use serde_json::Value;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub fn capture_ndjson(home: &Path) -> Result<PathBuf> {
    if let Some(state) = crate::state::load(home)? {
        return Ok(state.ndjson_path);
    }
    if let Some(dir) = crate::state::latest_dir(home) {
        return Ok(dir.join("capture.ndjson"));
    }
    bail!("no capture yet. Run `moxxy up` and reproduce the traffic.")
}

pub fn capture_har(home: &Path) -> Result<PathBuf> {
    if let Some(state) = crate::state::load(home)? {
        if !state.har_path.as_os_str().is_empty() {
            return Ok(state.har_path);
        }
        return Ok(state.capture_dir.join("capture.har"));
    }
    if let Some(dir) = crate::state::latest_dir(home) {
        return Ok(dir.join("capture.har"));
    }
    bail!("no capture yet. Run `moxxy up` and reproduce the traffic.")
}

pub fn read_ndjson(path: &Path) -> Result<Vec<Value>> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path)?;
    Ok(parse_ndjson(&text))
}

pub fn parse_ndjson(text: &str) -> Vec<Value> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() {
                None
            } else {
                serde_json::from_str(line).ok()
            }
        })
        .collect()
}

pub fn tail(records: &[Value], count: usize) -> Vec<Value> {
    let start = records.len().saturating_sub(count);
    records[start..].to_vec()
}

pub fn find_id(records: &[Value], id: &str) -> Option<Value> {
    records
        .iter()
        .find(|record| record.get("id").and_then(Value::as_str) == Some(id))
        .cloned()
}

pub fn format_tail(records: &[Value]) -> String {
    if records.is_empty() {
        return "no exchanges".to_string();
    }
    records
        .iter()
        .map(format_exchange_line)
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn format_exchange_line(value: &Value) -> String {
    format!(
        "{id:<5}  {status:>3}  {method:<7}  {url}",
        id = value.get("id").and_then(Value::as_str).unwrap_or("-"),
        status = value.get("status").and_then(Value::as_i64).unwrap_or(0),
        method = value.get("method").and_then(Value::as_str).unwrap_or("-"),
        url = value.get("url").and_then(Value::as_str).unwrap_or(""),
    )
}

pub fn export_har(home: &Path, dest: Option<&Path>, json_mode: bool) -> Result<Option<Value>> {
    let source = capture_har(home)?;
    if !source.is_file() {
        bail!(
            "no HAR at {} yet (no completed responses, or mitmdump failed). See {}",
            source.display(),
            home.join("mitmdump.log").display()
        );
    }
    match dest {
        Some(path) if path == Path::new("-") => {
            if json_mode {
                bail!("--json cannot be combined with --output -");
            }
            let bytes = fs::read(&source)?;
            let mut stdout = io::stdout().lock();
            stdout.write_all(&bytes)?;
            Ok(None)
        }
        Some(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            fs::copy(&source, path)?;
            Ok(Some(serde_json::json!({
                "ok": true,
                "path": path.display().to_string(),
                "source": source.display().to_string(),
            })))
        }
        None => Ok(Some(serde_json::json!({
            "ok": true,
            "path": source.display().to_string(),
        }))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_broken_lines_and_keeps_the_tail() {
        let text =
            "\nnot-json\n{\"id\":\"00001\",\"status\":200}\n{\"id\":\"00002\",\"status\":404}\n";
        let records = parse_ndjson(text);
        assert_eq!(records.len(), 2);
        let last = tail(&records, 1);
        assert_eq!(last[0]["id"], "00002");
        assert!(find_id(&records, "00001").is_some());
        assert!(find_id(&records, "00009").is_none());
        let line = format_exchange_line(&records[0]);
        assert!(line.contains("00001"));
        assert!(line.contains("200"));
    }
}
