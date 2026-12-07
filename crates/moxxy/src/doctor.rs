use anyhow::Result;
use serde::Serialize;
use std::path::Path;
use std::process::Command;

use crate::util::{command_version, resolve_bin};

#[derive(Debug, Serialize)]
struct Check {
    name: &'static str,
    ok: bool,
    severity: &'static str,
    detail: String,
}

pub fn run(
    port: u16,
    serial_flag: Option<String>,
    json_mode: bool,
) -> Result<crate::session::Outcome> {
    let mut checks = Vec::new();

    match resolve_bin("MITMDUMP", "mitmdump") {
        Ok(path) => checks.push(Check {
            name: "mitmdump",
            ok: true,
            severity: "error",
            detail: command_version(&path, &["--version"]),
        }),
        Err(err) => checks.push(Check {
            name: "mitmdump",
            ok: false,
            severity: "error",
            detail: format!("{err}. Install mitmproxy and put mitmdump on PATH."),
        }),
    }

    let adb_ok = match resolve_bin("ADB", "adb") {
        Ok(path) => {
            checks.push(Check {
                name: "adb",
                ok: true,
                severity: "error",
                detail: command_version(&path, &["version"]),
            });
            true
        }
        Err(err) => {
            checks.push(Check {
                name: "adb",
                ok: false,
                severity: "error",
                detail: err.to_string(),
            });
            false
        }
    };

    match resolve_bin("OPENSSL", "openssl") {
        Ok(path) => checks.push(Check {
            name: "openssl",
            ok: true,
            severity: "error",
            detail: command_version(&path, &["version"]),
        }),
        Err(err) => checks.push(Check {
            name: "openssl",
            ok: false,
            severity: "error",
            detail: err.to_string(),
        }),
    }

    match crate::state::repo_root() {
        Ok(root) => {
            let addon = root.join("addons").join("moxxy_record.py");
            match syntax_check(&addon) {
                Ok(AddonSyntax::Checked(detail)) => checks.push(Check {
                    name: "addon",
                    ok: true,
                    severity: "error",
                    detail,
                }),
                Ok(AddonSyntax::Skipped(detail)) => checks.push(Check {
                    name: "addon",
                    ok: false,
                    severity: "warning",
                    detail,
                }),
                Err(err) => checks.push(Check {
                    name: "addon",
                    ok: false,
                    severity: "error",
                    detail: err.to_string(),
                }),
            }
        }
        Err(err) => checks.push(Check {
            name: "addon",
            ok: false,
            severity: "error",
            detail: err.to_string(),
        }),
    }

    let mut serial = None;
    if adb_ok {
        match crate::adb::resolve_serial(serial_flag) {
            Ok(found) => {
                checks.push(Check {
                    name: "device",
                    ok: true,
                    severity: "error",
                    detail: found.clone(),
                });
                serial = Some(found);
            }
            Err(err) => checks.push(Check {
                name: "device",
                ok: false,
                severity: "error",
                detail: err.to_string(),
            }),
        }
    } else {
        checks.push(Check {
            name: "device",
            ok: false,
            severity: "error",
            detail: "adb is not available".into(),
        });
    }

    if let Some(serial) = &serial {
        checks.push(image_check(serial));
    }

    if crate::mitm::port_is_free(port) {
        checks.push(Check {
            name: "port",
            ok: true,
            severity: "error",
            detail: format!("{port} is free"),
        });
    } else {
        checks.push(Check {
            name: "port",
            ok: false,
            severity: "error",
            detail: crate::mitm::describe_listener(port),
        });
    }

    let failed = checks
        .iter()
        .any(|check| check.severity == "error" && !check.ok);
    let value = serde_json::json!({
        "ok": !failed,
        "checks": checks,
    });
    let human = if json_mode {
        String::new()
    } else {
        format_checks(&checks)
    };
    Ok(crate::session::Outcome {
        value,
        human,
        code: if failed { 1 } else { 0 },
    })
}

enum AddonSyntax {
    Checked(String),
    Skipped(String),
}

fn syntax_check(addon: &Path) -> Result<AddonSyntax> {
    let python = match resolve_bin("PYTHON", "python3") {
        Ok(path) => path,
        Err(_) => {
            return Ok(AddonSyntax::Skipped(format!(
                "{} (python3 not on PATH; syntax was not checked)",
                addon.display()
            )))
        }
    };
    let output = Command::new(&python)
        .args(["-m", "py_compile"])
        .arg(addon)
        .output()?;
    if output.status.success() {
        Ok(AddonSyntax::Checked(addon.display().to_string()))
    } else {
        anyhow::bail!(
            "{} failed py_compile: {}",
            addon.display(),
            crate::util::output_text(&output)
        )
    }
}

fn image_check(serial: &str) -> Check {
    let mut details = Vec::new();
    let mut warn = false;
    if let Ok(value) = crate::adb::shell(serial, "getprop ro.debuggable") {
        if value.trim() != "1" {
            warn = true;
            details.push(format!("ro.debuggable={}", value.trim()));
        }
    }
    if let Ok(output) = crate::adb::run(
        Some(serial),
        &["shell", "pm", "path", "com.android.vending"],
    ) {
        let text = String::from_utf8_lossy(&output.stdout);
        if output.status.success() && text.contains("package:") {
            warn = true;
            details.push(
                "Google Play image (com.android.vending). system CA install is unavailable; the certificate is copied to Download".into(),
            );
        }
    }
    if warn {
        Check {
            name: "image",
            ok: false,
            severity: "warning",
            detail: details.join("; "),
        }
    } else {
        Check {
            name: "image",
            ok: true,
            severity: "warning",
            detail: "debuggable image without Play Store".into(),
        }
    }
}

fn format_checks(checks: &[Check]) -> String {
    checks
        .iter()
        .map(|check| {
            let label = if check.ok {
                "ok  "
            } else if check.severity == "warning" {
                "warn"
            } else {
                "fail"
            };
            format!("{label}  {:<10} {}", check.name, check.detail)
        })
        .collect::<Vec<_>>()
        .join("\n")
}
