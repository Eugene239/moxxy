# Versions

## 0.1.0

First release. A CLI that drives `mitmdump` against an Android emulator or a physical
device and records every completed HTTP exchange as NDJSON plus a HAR 1.2 file.

- `moxxy doctor` — checks `mitmdump`, `adb`, `openssl`, the addon, one online device,
  and whether the listen port is free.
- `moxxy cert ensure` / `moxxy cert install` — generates this OS user's mitmproxy CA
  under `~/.moxxy/mitmproxy` and installs it into the device's system trust store,
  falling back to `/sdcard/Download` on Google Play images and on physical devices,
  which refuse `adb root` the same way; installing the CA from there is a manual step
  on the device.
- `moxxy up` / `moxxy down` — starts `mitmdump` with the bundled addon, points the
  device's `http_proxy` at it (`--proxy-host` for a physical device's LAN target), and
  tears both down again.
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

Verified end to end against both an emulator and a real, unrooted phone over Wi-Fi: CA
fallback to Download, manual install on the device, and decrypted HTTPS capture from a
real app all confirmed working. See [Physical devices](README.md#physical-devices).

Not in this release: iOS Simulator.

See [README.md](README.md) for requirements, setup, and the full command reference.
