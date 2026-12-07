---
name: moxxy
description: >-
  Drive the moxxy CLI to proxy an Android emulator or a physical device with
  mitmproxy and read captured HTTP exchanges. Use when the user asks to start
  or stop a proxy, install a mitmproxy CA, record requests and responses,
  rewrite a response, allow or ignore hosts, inspect NDJSON or HAR captures,
  or run moxxy doctor, up, down, record, rule, or har export.
---

# moxxy

Project skill for the `moxxy` checkout. Run commands from that checkout, or set `MOXXY_HOME` and `MOXXY_ROOT` to absolute paths. Do not hardcode SDK paths, AVD names, or a device serial that the user did not give you.

## Prerequisites

- `mitmdump`, `adb`, and `openssl` on `PATH` (`ADB`, `MITMDUMP`, `OPENSSL` override the binary)
- Either a Google APIs emulator already running with `-writable-system`, or a physical device with USB debugging on, on the same Wi-Fi network as this machine
- Binary: `target/release/moxxy` after `cargo build --release`, or `cargo run --quiet --` in place of `moxxy`

`moxxy doctor` must be clean before `moxxy up`. A Google Play image, and a physical device just as often, is a warning: system CA install is skipped and the certificate is copied to `/sdcard/Download/mitmproxy-ca-cert.cer`. Verified against a real device: see "Physical devices" below.

## Workflow

1. `moxxy doctor --json`
2. If more than one device is online, ask for a serial or pass `--serial` / `ANDROID_SERIAL`. Do not pick one.
3. `moxxy up --json`
   - First run on a writable Google APIs image reboots the emulator twice (AVB off, system CA push). Progress is on stderr. Wait until stdout JSON has `"ok": true`.
   - Later runs skip install when `/system/etc/security/cacerts/<hash>.0` is already there.
   - If `adb root` or remount fails, `cert_store` is `downloads` and `cert_path` is `/sdcard/Download/mitmproxy-ca-cert.cer`. The proxy still starts, but HTTPS from apps that don't pin stays opaque until the CA is trusted. This cannot be done from the shell: tell the user to install it by hand on the device (Settings → Security → Install a certificate / Install from storage, pick the Download file) and wait for them to confirm before reproducing the app action.
4. Reproduce the app action.
5. Read traffic, then stop:
   - `moxxy record tail -n 5 --json`
   - `python3 scripts/capture_inspect.py list --host api.example.com --last 1`
   - `moxxy record show 00001 --json`
6. `moxxy down --json`

Always run `moxxy down` when the task is finished, including after a failed repro. That clears `settings put global http_proxy` (`:0`) and stops mitmdump. `down` uses `--serial`, then the serial saved by `up`, then `ANDROID_SERIAL`. It does not pick the only online device.

## Physical devices

Pass `--proxy-host` with this machine's LAN IP, not `10.0.2.2` (emulator-only), and confirm the device is on the same network — `adb shell ip route` on the device and the host's own IP should share a subnet. A stock, non-rooted device behaves like a Google Play emulator image: `adb root` is refused, so the CA goes to `/sdcard/Download/mitmproxy-ca-cert.cer` and needs the manual install step above. Confirmed working end to end: fallback to Download, manual install, then decrypted HTTPS capture from a real app.

## Where captures are

The CA is per OS user: `~/.moxxy/mitmproxy`, or `MOXXY_CA_DIR`. The same user on this computer reuses it. Another user or computer generates a different CA. Do not copy that directory between machines.

Upstream server certificates are checked with a bundle built on `up`: certifi plus certificates exported from the OS store, written to `~/.moxxy/os-trust.pem`. On macOS that export is every certificate in the system roots, the System keychain, and the login keychain. It is not a trust-policy evaluation. Set `MOXXY_UPSTREAM_CA` to an existing PEM file to replace that bundle. A path that is not a file is ignored.

Default capture home is `./.moxxy` (or `$MOXXY_HOME`):

- `$MOXXY_HOME/captures/latest/capture.ndjson` - one JSON object per line
- `$MOXXY_HOME/captures/latest/capture.har` - HAR 1.2, updated while the proxy is running
- `$MOXXY_HOME/mitmdump.log` - mitmdump stderr/stdout

`CONNECT` tunnels are not recorded. Bodies larger than `MOXXY_MAX_BODY_BYTES` (default 262144) are truncated (`"truncated": true`). Text and JSON also have `body_text`. Other bodies are `body_b64` only.

Treat capture files as secrets. They contain headers and bodies.

## Commands

```bash
moxxy doctor --json
moxxy cert ensure
moxxy cert install --serial "$ANDROID_SERIAL"
moxxy up --port 8888 --proxy-host 10.0.2.2 --json
moxxy proxy status --json
moxxy record tail -n 20 --json
moxxy record show 00001 --json
moxxy har export
moxxy rule show --json
moxxy rule apply --host api.example.com --path /v1/items --status 503 --body '{"down":true}' --content-type application/json
moxxy rule apply --allow api.example.com --allow '*.example.com'
moxxy rule apply --ignore cdn.example.com
moxxy rule clear
python3 scripts/capture_inspect.py --file "$MOXXY_HOME/captures/latest/capture.ndjson" list --host api.example.com --path /v1 --status 200 --last 1
python3 scripts/capture_inspect.py show 00001
moxxy down --json
```

`rule apply` writes `$MOXXY_HOME/rules.json` (or `MOXXY_RULES_FILE`). The running proxy rereads that file when its modification time changes. Do not restart for a rule change.

`har export` without `-o` prints the path of `capture.har` inside `MOXXY_HOME`. Do not copy HAR or NDJSON into the checkout. They can contain bearer tokens. `-o -` writes the HAR to stdout and cannot be combined with `--json`.

Google TLS hosts pass through unless the rules set `passthrough_google` to false (`moxxy rule apply --no-google-passthrough`). `moxxy rule clear` turns that passthrough back on. An allowlist intercepts TLS only for those hosts. `--ignore` cannot be combined with `--allow`. Other flags: `--file`, `--body-file`, `--clear-allow`, `--clear-ignore`, `--google-passthrough`. A rewritten line has `"rewritten": true`. Passed-through TLS hosts do not appear in the capture. Cleartext HTTP to those hosts is still recorded and can still be rewritten.

`10.0.2.2` is the Android emulator alias for the host, not a LAN address of this computer. For a physical device, pass `--proxy-host <this machine's LAN IP>` instead.

## Failures

- `cert_store` is `downloads` - system CA was not installed. The file is in the device Download folder.
- `adb remount failed` - start the emulator again with `-writable-system`.
- Port in use - `doctor` prints the listener. Stop that process or pass `--port`.
- No exchanges after a successful request - the app may pin certificates, or the proxy was not set (`moxxy proxy status`). This tool does not bypass pinning.
- Several devices and no serial - pass `--serial`. Do not guess.

## Not available yet

Do not invent flags for iOS Simulator.
