mod adb;
mod cert;
mod doctor;
mod mitm;
mod record;
mod rules;
mod session;
mod state;
mod util;

use anyhow::Result;
use clap::{Parser, Subcommand};
use session::Outcome;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "moxxy",
    version,
    about = "Agent-friendly mitmproxy CLI for Android emulators"
)]
struct Cli {
    /// Print machine-readable JSON on stdout.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check mitmdump, adb, openssl, the addon, a device, and the listen port.
    Doctor {
        /// Listen port to check.
        #[arg(long, default_value_t = 8888)]
        port: u16,
        /// Device serial. Defaults to ANDROID_SERIAL, then the only online device.
        #[arg(long)]
        serial: Option<String>,
    },
    /// Certificate authority commands.
    Cert {
        #[command(subcommand)]
        action: CertCommand,
    },
    /// Start mitmdump, install the CA if needed, and point the emulator at the proxy.
    Up {
        /// Host port mitmdump listens on.
        #[arg(long, default_value_t = 8888)]
        port: u16,
        /// Device serial. Defaults to ANDROID_SERIAL, then the only online device.
        #[arg(long)]
        serial: Option<String>,
        /// Directory for this capture. Default: $MOXXY_HOME/captures/<timestamp>/.
        #[arg(long)]
        capture_dir: Option<PathBuf>,
        /// Host name the emulator uses to reach this machine.
        #[arg(long, default_value = "10.0.2.2")]
        proxy_host: String,
    },
    /// Stop mitmdump and clear the emulator proxy.
    Down {
        /// Device serial. Defaults to the serial stored when the proxy was started.
        #[arg(long)]
        serial: Option<String>,
    },
    /// Proxy process status.
    Proxy {
        #[command(subcommand)]
        action: ProxyCommand,
    },
    /// Read the NDJSON capture.
    Record {
        #[command(subcommand)]
        action: RecordCommand,
    },
    /// HAR export.
    Har {
        #[command(subcommand)]
        action: HarCommand,
    },
    /// Response rewrites and the host allowlist. The running proxy reads the file on the next request.
    Rule {
        #[command(subcommand)]
        action: RuleCommand,
    },
}

#[derive(Subcommand)]
enum CertCommand {
    /// Generate this user's CA if it does not exist yet.
    Ensure,
    /// Install the CA into the emulator system trust store.
    Install {
        /// Device serial. Defaults to ANDROID_SERIAL, then the only online device.
        #[arg(long)]
        serial: Option<String>,
    },
}

#[derive(Subcommand)]
enum ProxyCommand {
    /// Show whether mitmdump is running and which proxy the device uses.
    Status {
        /// Device serial. Defaults to the running session, then ANDROID_SERIAL.
        #[arg(long)]
        serial: Option<String>,
    },
}

#[derive(Subcommand)]
enum RecordCommand {
    /// Print the last recorded exchanges.
    Tail {
        /// How many exchanges to print.
        #[arg(short = 'n', long, default_value_t = 20)]
        lines: usize,
    },
    /// Print one exchange by id.
    Show { id: String },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum RuleCommand {
    /// Add a rewrite, or replace the allowlist / extra ignore list.
    Apply {
        /// Replace the active rules with this JSON file.
        #[arg(long, conflicts_with_all = [
            "host", "path", "method", "status", "body", "body_file", "content_type",
            "allow", "ignore", "clear_allow", "clear_ignore", "google_passthrough",
            "no_google_passthrough",
        ])]
        file: Option<PathBuf>,
        /// Host to rewrite. Exact (`api.example.com`) or wildcard (`*.example.com`).
        #[arg(long)]
        host: Option<String>,
        /// Request path prefix to rewrite.
        #[arg(long)]
        path: Option<String>,
        /// Request method to rewrite. Omit to match every method.
        #[arg(long)]
        method: Option<String>,
        /// Replacement HTTP status.
        #[arg(long)]
        status: Option<u16>,
        /// Replacement response body.
        #[arg(long)]
        body: Option<String>,
        /// Read the replacement body from a file.
        #[arg(long)]
        body_file: Option<PathBuf>,
        /// Content-Type to set with the replacement body.
        #[arg(long)]
        content_type: Option<String>,
        /// Intercept only these hosts. Replaces the allowlist. Every other host is passed through.
        #[arg(long)]
        allow: Vec<String>,
        /// Pass these hosts through without intercepting them. Replaces the extra ignore list.
        #[arg(long)]
        ignore: Vec<String>,
        /// Remove the allowlist. Google hosts still pass through unless disabled.
        #[arg(long)]
        clear_allow: bool,
        /// Remove the extra ignore list.
        #[arg(long)]
        clear_ignore: bool,
        /// Pass Google hosts through without intercepting them.
        #[arg(long, conflicts_with = "no_google_passthrough")]
        google_passthrough: bool,
        /// Intercept Google hosts too.
        #[arg(long)]
        no_google_passthrough: bool,
    },
    /// Print the active rules.
    Show,
    /// Remove rewrites, the allowlist, and extra ignores. Google passthrough stays on.
    Clear,
}

#[derive(Subcommand)]
enum HarCommand {
    /// Print the path of capture.har. Pass -o to copy it. The file is updated as responses arrive and again on shutdown.
    Export {
        /// Destination file. Use - for stdout (not valid with --json).
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json = cli.json;
    match dispatch(cli) {
        Ok(outcome) => {
            print_outcome(json, &outcome);
            ExitCode::from(outcome.code as u8)
        }
        Err(err) => {
            if json {
                let payload = serde_json::json!({"ok": false, "error": format!("{err:#}")});
                println!("{payload}");
            } else {
                eprintln!("error: {err:#}");
            }
            ExitCode::from(1)
        }
    }
}

fn dispatch(cli: Cli) -> Result<Outcome> {
    let json = cli.json;
    match cli.command {
        Command::Doctor { port, serial } => doctor::run(port, serial, json),
        Command::Cert { action } => match action {
            CertCommand::Ensure => session::cert_ensure(),
            CertCommand::Install { serial } => session::cert_install(serial),
        },
        Command::Up {
            port,
            serial,
            capture_dir,
            proxy_host,
        } => session::up(session::UpOptions {
            port,
            serial,
            capture_dir,
            proxy_host,
        }),
        Command::Down { serial } => session::down(serial),
        Command::Proxy { action } => match action {
            ProxyCommand::Status { serial } => session::status(serial),
        },
        Command::Record { action } => match action {
            RecordCommand::Tail { lines } => session::record_tail(lines),
            RecordCommand::Show { id } => session::record_show(&id),
        },
        Command::Har { action } => match action {
            HarCommand::Export { output } => session::har_export(output, json),
        },
        Command::Rule { action } => match action {
            RuleCommand::Apply {
                file,
                host,
                path,
                method,
                status,
                body,
                body_file,
                content_type,
                allow,
                ignore,
                clear_allow,
                clear_ignore,
                google_passthrough,
                no_google_passthrough,
            } => rules::apply(rules::ApplyOptions {
                file,
                host,
                path,
                method,
                status,
                body,
                body_file,
                content_type,
                allow,
                ignore,
                clear_allow,
                clear_ignore,
                google_passthrough: match (google_passthrough, no_google_passthrough) {
                    (true, _) => Some(true),
                    (_, true) => Some(false),
                    _ => None,
                },
            }),
            RuleCommand::Show => rules::show(),
            RuleCommand::Clear => rules::clear(),
        },
    }
}

fn print_outcome(json: bool, outcome: &Outcome) {
    if json {
        if !outcome.value.is_null() {
            println!("{}", outcome.value);
        }
        return;
    }
    if !outcome.human.is_empty() {
        println!("{}", outcome.human);
    }
}
