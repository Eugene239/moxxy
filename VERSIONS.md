# Versions

## 0.1.0

First release. A CLI that drives `mitmdump` against an Android emulator and records
every completed HTTP exchange as NDJSON plus a HAR 1.2 file.

- `moxxy doctor` — checks `mitmdump`, `adb`, `openssl`, the addon, one online device,
  and whether the listen port is free.
- `moxxy cert ensure` / `moxxy cert install` — generates this OS user's mitmproxy CA
  under `~/.moxxy/mitmproxy` and installs it into the emulator's system trust store,
  falling back to `/sdcard/Download` on Google Play images that refuse `adb root`.
- `moxxy up` / `moxxy down` — starts `mitmdump` with the bundled addon, points the
  emulator's `http_proxy` at it, and tears both down again.
- `moxxy proxy status` — process, port, and the proxy currently set on the device.
- `moxxy record tail` / `moxxy record show` — reads the NDJSON capture.
- `moxxy har export` — prints or copies the HAR 1.2 file kept alongside the capture.
- `moxxy rule apply` / `show` / `clear` — per-host response rewrites, an allowlist or
  extra ignore list for TLS passthrough, and the Google-hosts passthrough toggle. The
  running proxy rereads the rules file on the next request, no restart needed.
- `--json` on every command for machine-readable output, meant for driving moxxy from
  an agent.

Platforms: Linux and macOS are the primary targets (the whole adb/mitmdump workflow is
usually run there); this release also builds and passes its test suite on Windows.

Not in this release: iOS Simulator, physical devices (`--proxy-host` exists as the hook
for a later LAN address).

See [README.md](README.md) for requirements, setup, and the full command reference.
