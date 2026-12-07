# moxxy

CLI that runs mitmdump for an Android emulator or a physical device and stores each completed HTTP exchange as NDJSON plus a HAR 1.2 file.

The proxy listens on the host. An emulator reaches it through `10.0.2.2`, the emulator alias for the host loopback; a physical device reaches it through this machine's LAN IP instead (pass it with `--proxy-host`), and must be on the same network. Paths, tool names, and device serials come from the environment and `PATH`. Nothing in the tool is tied to one machine.

## Requirements

To build:

- Rust (stable), to build the `moxxy` binary. Not needed afterwards; the built binary is a standalone native executable.

To run (the compiled `moxxy` binary still shells out to these):

- `mitmdump` on `PATH` (`python3 -m pip install mitmproxy` or the distro package). This is the actual proxy engine; moxxy only drives it.
- Python 3 on `PATH` (as `python3`, or set `PYTHON`). Needed even past installing mitmdump: `moxxy doctor` syntax-checks `addons/moxxy_record.py` with it, and `moxxy up` asks it for the `certifi` CA bundle path to build the upstream trust store.
- `adb` on `PATH` (Android SDK platform-tools)
- `openssl` on `PATH`
- Either an Android emulator **Google APIs** image, started with `-writable-system`, or a physical device with USB debugging on, on the same Wi-Fi network as this machine

`moxxy` does not bundle or vendor mitmproxy, Python, or adb. They stay separate system dependencies; `ADB`, `MITMDUMP`, `OPENSSL`, and `PYTHON` override the binary name or path for each.

Google Play images, and every physical device tested so far, refuse `adb root`. On those the CA is copied to `/sdcard/Download/mitmproxy-ca-cert.cer` instead of the system store, and installing it is a manual step. `moxxy doctor` reports that as a warning. See [Physical devices](#physical-devices).

## Build

```bash
cargo build --release
```

`target/release/moxxy` finds `addons/moxxy_record.py` by walking up from the current directory and from the binary path. Set `MOXXY_ROOT` if the binary is copied away from this checkout.

```bash
cargo run --quiet -- doctor
```

## Quick start

Start the emulator yourself (`emulator -avd <name> -writable-system`), then from this checkout:

```bash
moxxy doctor
moxxy up
moxxy record tail -n 5 --json
moxxy down
```

`moxxy up` uses this OS user's CA in `~/.moxxy/mitmproxy` (`MOXXY_CA_DIR` overrides that directory). It installs the CA into the emulator system store when `adb root` works, starts mitmdump, and sets the emulator global HTTP proxy. The first system install disables AVB verification and reboots the emulator twice. Later runs skip that step when the hashed file is already in the system store. When system install is not available, the same command copies `mitmproxy-ca-cert.cer` to `/sdcard/Download/` and still starts the proxy.

`adb reboot` keeps `-writable-system` for the emulator process that was launched with that flag. Restart the emulator process with the flag if `adb remount` fails.

## Physical devices

Tested against a real device over Wi-Fi: USB only carries `adb`, so pass `--proxy-host` with this machine's LAN IP (not `10.0.2.2`, which is emulator-only) and keep the device on the same network.

```bash
moxxy doctor
moxxy up --proxy-host 192.168.1.42
moxxy record tail -n 5 --json
moxxy down
```

A stock, non-rooted device refuses `adb root` the same way a Google Play emulator image does, so `moxxy up`/`moxxy cert install` fall back to pushing the CA to `/sdcard/Download/mitmproxy-ca-cert.cer` and `moxxy doctor` warns about it. moxxy cannot install a trusted CA on an unrooted device without a tap on the device itself — install it by hand: Settings → Security (→ Encryption & credentials) → Install a certificate / Install from storage, then pick that file from Download. Once it's trusted, HTTPS traffic from apps that don't pin their own certificate decrypts and records exactly like it does against an emulator. On a rooted device where `adb root` succeeds, `moxxy up` installs the CA into the system store instead, with no manual step.

## Commands

| Command | What it does |
|---|---|
| `moxxy doctor [--port 8888] [--serial S] [--json]` | Checks tools, addon, one online device, and whether the port is free |
| `moxxy cert ensure` | Creates this OS user's CA under `~/.moxxy/mitmproxy` if it does not exist yet |
| `moxxy cert install [--serial S]` | Installs that CA into `/system/etc/security/cacerts`, or copies it to Download when system install is unavailable |
| `moxxy up [--port 8888] [--serial S] [--capture-dir DIR] [--proxy-host 10.0.2.2]` | CA, mitmdump, and `settings put global http_proxy` |
| `moxxy down [--serial S]` | Stops mitmdump and sets `http_proxy` to `:0` |
| `moxxy proxy status [--serial S] [--json]` | Process, port, and the proxy currently set on the device |
| `moxxy record tail [-n 20] [--json]` | Last NDJSON exchanges. `--json` prints an array |
| `moxxy record show <id> [--json]` | One exchange |
| `moxxy har export [-o path]` | Without `-o`, prints the path of the existing `capture.har`. `-o path` copies that file. `-o -` writes it to stdout and cannot be combined with `--json` |

`doctor`, `up`, and `cert install` select a device with `--serial`, then `ANDROID_SERIAL`, then the only `adb` device in state `device`. More than one online device and no serial is an error. `down` uses `--serial`, then the serial saved by `up`, then `ANDROID_SERIAL`. It does not pick the only device. `proxy status` uses `--serial`, then the saved serial, then the same lookup as `up`.

Progress for certificate install is printed on stderr. `--json` keeps stdout to a single JSON value. `record tail --json` is a JSON array.

## Environment

| Name | Default | Purpose |
|---|---|---|
| `MOXXY_HOME` | `./.moxxy` | State and captures for this checkout. Relative paths use the current directory |
| `MOXXY_CA_DIR` | `~/.moxxy/mitmproxy` | CA for this OS user. Reused on this computer. A different user or computer gets its own CA |
| `MOXXY_UPSTREAM_CA` | unset | Existing PEM file that replaces the upstream trust bundle. A set path that is not a file is ignored. The default bundle is certifi plus certificates exported from the OS store, written to `~/.moxxy/os-trust.pem` |
| `MOXXY_ROOT` | discovered | Checkout that contains `addons/moxxy_record.py` |
| `MOXXY_MAX_BODY_BYTES` | `262144` | Per-body clip before a capture line is written |
| `MOXXY_RULES_FILE` | `$MOXXY_HOME/rules.json` | Response rewrites and the host allowlist. `up` passes this path to mitmdump |
| `ANDROID_SERIAL` | unset | Device serial when `--serial` is omitted |
| `ADB` | `adb` | adb binary name or absolute path |
| `MITMDUMP` | `mitmdump` | mitmdump binary name or absolute path |
| `OPENSSL` | `openssl` | openssl binary name or absolute path |
| `PYTHON` | `python3` | Used by `doctor` to syntax-check the addon |

Run later commands from the same directory, or set `MOXXY_HOME` to an absolute path. `.moxxy/` is gitignored.

## Capture layout

```text
$MOXXY_HOME/state.json
$MOXXY_HOME/mitmdump.pid
$MOXXY_HOME/mitmdump.log
$MOXXY_HOME/captures/<timestamp>/capture.ndjson
$MOXXY_HOME/captures/<timestamp>/capture.har
$MOXXY_HOME/captures/latest             symlink to the active capture directory
```

The CA lives in `~/.moxxy/mitmproxy` (override with `MOXXY_CA_DIR`). It is created on first use for that OS user and then reused, including across checkouts on the same computer. It is not the personal mitmproxy directory `~/.mitmproxy`. Another user account or another computer generates a different CA. An older CA stored in `$MOXXY_HOME/mitmproxy` is copied into the user directory once, if that directory is still empty.

Stable path for an agent: `$MOXXY_HOME/captures/latest/capture.ndjson`.

Each NDJSON line is one completed response. `CONNECT` tunnels are omitted. Bodies at or under the size limit are stored as `body_b64`. Text and JSON bodies also include `body_text`. Larger bodies set `truncated` to true and keep only the prefix.

`capture.har` is rewritten as responses arrive and again when mitmdump shuts down. One HAR entry is one request/response pair. The entry `_id` matches the NDJSON `id`.

Filter without starting the proxy:

```bash
python3 scripts/capture_inspect.py list --host api.example.com --path /v1 --status 200 --last 1
python3 scripts/capture_inspect.py show 00001
```

`--file` accepts `capture.ndjson` or `capture.har`. The default file is `$MOXXY_HOME/captures/latest/capture.ndjson`.

## Security

mitmdump listens on `0.0.0.0` and `block_global` is off so the emulator or a physical device can connect. Do not expose that port to an untrusted network.

The CA private key lives in `~/.moxxy/mitmproxy` (or `MOXXY_CA_DIR`). Captures live under `MOXXY_HOME`. Both can contain secrets: the key is a private key, and captures include request and response headers. Do not commit them. `*.har`, `*.ndjson`, `*.pem`, `*.p12`, and `*.cer` are gitignored anywhere in the checkout. `.moxxy/` is gitignored too.

Apps that pin their own CA will not trust this certificate. moxxy does not bypass pinning.

## Rules

`$MOXXY_HOME/rules.json` is reread when its modification time changes. `moxxy rule apply` updates the running proxy without a restart.

Google hosts pass through TLS by default so Play Services are not intercepted: `google.com`, `googleapis.com`, `gstatic.com`, `googleusercontent.com`, `gvt1.com`, and `ggpht.com`, including subdomains. `moxxy rule apply --no-google-passthrough` intercepts them. `moxxy rule apply --google-passthrough` turns that skip back on. `moxxy rule clear` removes rewrites, the allowlist, and extra ignores, and turns Google passthrough back on.

An allowlist intercepts TLS only for the named hosts. Every other TLS host, including Google, is tunneled unchanged. `--ignore` adds extra TLS passthrough hosts and cannot be combined with an allowlist. `--clear-allow` and `--clear-ignore` remove those lists without clearing rewrites. `--file` replaces the whole rules file. `--body-file` reads a replacement body from a file.

```bash
moxxy rule apply --host api.example.com --path /v1/items --method GET --status 503 --body '{"down":true}' --content-type application/json
moxxy rule apply --allow api.example.com --allow '*.example.com'
moxxy rule apply --ignore cdn.example.com
moxxy rule show
moxxy rule clear
```

`--path` matches that path and everything under it. `--host` is an exact host or a `*.example.com` wildcard. The first matching rewrite wins. A rewritten exchange has `"rewritten": true` in the NDJSON line. TLS hosts that are passed through are absent from the capture. Cleartext HTTP to those hosts is still recorded and can still be rewritten.

## License

MIT. See `LICENSE`.

## Not in this version

- iOS Simulator

## Tests

```bash
cargo test
python3 addons/test_record.py
python3 scripts/test_capture_inspect.py
```
