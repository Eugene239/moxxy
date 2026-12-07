use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

use crate::session::Outcome;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Rules {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub ignore: Vec<String>,
    #[serde(default = "passthrough_google_default")]
    pub passthrough_google: bool,
    #[serde(default)]
    pub rewrite: Vec<Rewrite>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Rewrite {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

pub struct ApplyOptions {
    pub file: Option<PathBuf>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub body: Option<String>,
    pub body_file: Option<PathBuf>,
    pub content_type: Option<String>,
    pub allow: Vec<String>,
    pub ignore: Vec<String>,
    pub clear_allow: bool,
    pub clear_ignore: bool,
    pub google_passthrough: Option<bool>,
}

fn passthrough_google_default() -> bool {
    true
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            allow: Vec::new(),
            ignore: Vec::new(),
            passthrough_google: true,
            rewrite: Vec::new(),
        }
    }
}

pub fn rules_path() -> Result<PathBuf> {
    if let Some(value) = std::env::var_os("MOXXY_RULES_FILE").filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(value));
    }
    Ok(crate::state::moxxy_home()?.join("rules.json"))
}

pub fn show() -> Result<Outcome> {
    let path = rules_path()?;
    let rules = read_rules(&path)?;
    Ok(outcome(&path, &rules))
}

pub fn clear() -> Result<Outcome> {
    let path = rules_path()?;
    let rules = Rules::default();
    write_rules(&path, &rules)?;
    Ok(outcome(&path, &rules))
}

pub fn apply(opts: ApplyOptions) -> Result<Outcome> {
    let path = rules_path()?;
    let rules = apply_to(&path, opts)?;
    Ok(outcome(&path, &rules))
}

fn outcome(path: &Path, rules: &Rules) -> Outcome {
    let value = json!({
        "ok": true,
        "path": path.display().to_string(),
        "allow": rules.allow,
        "ignore": rules.ignore,
        "passthrough_google": rules.passthrough_google,
        "rewrite": rules.rewrite,
    });
    let human = format!(
        "{}\nallow: {}\nignore: {}\ngoogle passthrough: {}\nrewrite rules: {}",
        path.display(),
        display_list(&rules.allow),
        display_list(&rules.ignore),
        if rules.passthrough_google {
            "on"
        } else {
            "off"
        },
        rules.rewrite.len(),
    );
    Outcome::ok(value, human)
}

fn display_list(items: &[String]) -> String {
    if items.is_empty() {
        "(none)".to_string()
    } else {
        items.join(", ")
    }
}

pub(crate) fn apply_to(path: &Path, opts: ApplyOptions) -> Result<Rules> {
    if let Some(file) = &opts.file {
        if !file.is_file() {
            bail!("rules file not found: {}", file.display());
        }
        let rules = read_rules(file)?;
        validate_lists(&rules.allow, &rules.ignore)?;
        write_rules(path, &rules)?;
        return Ok(rules);
    }
    let mut rules = read_rules(path)?;
    let mut changed = false;
    if let Some(rewrite) = rewrite_from(&opts)? {
        rules.rewrite.push(rewrite);
        changed = true;
    } else if wants_rewrite(&opts) {
        bail!("a rewrite needs --host and one of --status, --body, or --body-file");
    }
    if opts.clear_allow {
        rules.allow.clear();
        changed = true;
    }
    if opts.clear_ignore {
        rules.ignore.clear();
        changed = true;
    }
    if !opts.allow.is_empty() {
        validate_hosts(&opts.allow)?;
        rules.allow = opts.allow;
        changed = true;
    }
    if !opts.ignore.is_empty() {
        validate_hosts(&opts.ignore)?;
        rules.ignore = opts.ignore;
        changed = true;
    }
    if let Some(enabled) = opts.google_passthrough {
        rules.passthrough_google = enabled;
        changed = true;
    }
    if !changed {
        bail!("nothing to apply");
    }
    validate_lists(&rules.allow, &rules.ignore)?;
    write_rules(path, &rules)?;
    Ok(rules)
}

fn wants_rewrite(opts: &ApplyOptions) -> bool {
    opts.host.is_some()
        || opts.path.is_some()
        || opts.method.is_some()
        || opts.status.is_some()
        || opts.body.is_some()
        || opts.body_file.is_some()
        || opts.content_type.is_some()
}

fn rewrite_from(opts: &ApplyOptions) -> Result<Option<Rewrite>> {
    if !wants_rewrite(opts) {
        return Ok(None);
    }
    let Some(host) = opts
        .host
        .as_ref()
        .map(|host| host.trim())
        .filter(|host| !host.is_empty())
    else {
        return Ok(None);
    };
    validate_hosts(&[host.to_string()])?;
    if opts.status.is_none() && opts.body.is_none() && opts.body_file.is_none() {
        return Ok(None);
    }
    if opts.body.is_some() && opts.body_file.is_some() {
        bail!("pass either --body or --body-file");
    }
    if let Some(status) = opts.status {
        if !(100..=599).contains(&status) {
            bail!("--status must be from 100 to 599");
        }
    }
    let (body, body_b64) = match &opts.body_file {
        Some(file) => {
            let bytes = fs::read(file).with_context(|| format!("read {}", file.display()))?;
            match String::from_utf8(bytes) {
                Ok(text) => (Some(text), None),
                Err(err) => (None, Some(encode_b64(err.as_bytes()))),
            }
        }
        None => (opts.body.clone(), None),
    };
    Ok(Some(Rewrite {
        host: host.to_string(),
        path: blank_to_none(opts.path.clone()),
        method: blank_to_none(opts.method.clone()),
        status: opts.status,
        body,
        body_b64,
        content_type: blank_to_none(opts.content_type.clone()),
    }))
}

fn blank_to_none(value: Option<String>) -> Option<String> {
    value.and_then(|value| {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn validate_lists(allow: &[String], ignore: &[String]) -> Result<()> {
    validate_hosts(allow)?;
    validate_hosts(ignore)?;
    if !allow.is_empty() && !ignore.is_empty() {
        bail!("allow and ignore cannot both be set; an allowlist already skips every other host");
    }
    Ok(())
}

fn validate_hosts(hosts: &[String]) -> Result<()> {
    for host in hosts {
        let host = host.trim();
        if host.is_empty() || host.chars().any(char::is_whitespace) {
            bail!("invalid host pattern {host:?}");
        }
        if let Some(suffix) = host.strip_prefix("*.") {
            if suffix.is_empty() || suffix.contains('*') {
                bail!("invalid host pattern {host:?}");
            }
        } else if host.contains('*') {
            bail!("invalid host pattern {host:?}; use an exact host or *.example.com");
        }
    }
    Ok(())
}

fn read_rules(path: &Path) -> Result<Rules> {
    if !path.is_file() {
        return Ok(Rules::default());
    }
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))
}

fn write_rules(path: &Path, rules: &Rules) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut bytes = serde_json::to_vec_pretty(rules)?;
    bytes.push(b'\n');
    crate::util::write_atomic(path, &bytes)
}

fn encode_b64(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut index = 0;
    while index + 3 <= data.len() {
        let value =
            ((data[index] as u32) << 16) | ((data[index + 1] as u32) << 8) | data[index + 2] as u32;
        out.push(TABLE[((value >> 18) & 63) as usize] as char);
        out.push(TABLE[((value >> 12) & 63) as usize] as char);
        out.push(TABLE[((value >> 6) & 63) as usize] as char);
        out.push(TABLE[(value & 63) as usize] as char);
        index += 3;
    }
    let rest = data.len() - index;
    if rest == 1 {
        let value = (data[index] as u32) << 16;
        out.push(TABLE[((value >> 18) & 63) as usize] as char);
        out.push(TABLE[((value >> 12) & 63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rest == 2 {
        let value = ((data[index] as u32) << 16) | ((data[index + 1] as u32) << 8);
        out.push(TABLE[((value >> 18) & 63) as usize] as char);
        out.push(TABLE[((value >> 12) & 63) as usize] as char);
        out.push(TABLE[((value >> 6) & 63) as usize] as char);
        out.push('=');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_rules() -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("moxxy-rules-{nanos}.json"))
    }

    #[test]
    fn apply_appends_a_rewrite_and_replaces_allow() {
        let path = temp_rules();
        let rules = apply_to(
            &path,
            ApplyOptions {
                file: None,
                host: Some("api.example.com".to_string()),
                path: Some("/v1".to_string()),
                method: Some("GET".to_string()),
                status: Some(503),
                body: Some("down".to_string()),
                body_file: None,
                content_type: Some("text/plain".to_string()),
                allow: vec!["*.example.com".to_string()],
                ignore: Vec::new(),
                clear_allow: false,
                clear_ignore: false,
                google_passthrough: None,
            },
        )
        .unwrap();
        assert_eq!(rules.allow, vec!["*.example.com".to_string()]);
        assert_eq!(rules.rewrite.len(), 1);
        assert_eq!(rules.rewrite[0].status, Some(503));
        assert!(rules.passthrough_google);
        let again = apply_to(
            &path,
            ApplyOptions {
                file: None,
                host: Some("api.example.com".to_string()),
                path: None,
                method: None,
                status: Some(404),
                body: None,
                body_file: None,
                content_type: None,
                allow: Vec::new(),
                ignore: Vec::new(),
                clear_allow: false,
                clear_ignore: false,
                google_passthrough: Some(false),
            },
        )
        .unwrap();
        assert_eq!(again.rewrite.len(), 2);
        assert!(!again.passthrough_google);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn allow_and_ignore_together_are_rejected() {
        let path = temp_rules();
        let err = apply_to(
            &path,
            ApplyOptions {
                file: None,
                host: None,
                path: None,
                method: None,
                status: None,
                body: None,
                body_file: None,
                content_type: None,
                allow: vec!["api.example.com".to_string()],
                ignore: vec!["cdn.example.com".to_string()],
                clear_allow: false,
                clear_ignore: false,
                google_passthrough: None,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("allow and ignore"));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn base64_pads_short_input() {
        assert_eq!(encode_b64(b"h"), "aA==");
        assert_eq!(encode_b64(b"hi"), "aGk=");
    }
}
