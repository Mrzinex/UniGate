<p align="center">
  <img src="assets/banner.webp" alt="UniGate — one gate for every protocol" width="100%">
</p>

<h1 align="center">🌀 UniGate</h1>

<p align="center">
  <b>One gate for every protocol.</b><br>
  A universal VPN client with an Apple Liquid Glass soul 🫧
</p>

<p align="center">
  <img src="https://img.shields.io/badge/core-Go%20%2B%20sing--box-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go core">
  <img src="https://img.shields.io/badge/app-Flutter-02569B?style=for-the-badge&logo=flutter&logoColor=white" alt="Flutter app">
  <img src="https://img.shields.io/badge/design-Liquid%20Glass-5E5CE6?style=for-the-badge" alt="Liquid Glass">
  <img src="https://img.shields.io/badge/languages-10-FF9F0A?style=for-the-badge" alt="10 languages">
  <img src="https://img.shields.io/badge/license-GPL--3.0-30D158?style=for-the-badge" alt="GPL-3.0">
  <img src="https://img.shields.io/badge/telemetry-zero-FF375F?style=for-the-badge" alt="Zero telemetry">
</p>

<p align="center">
  <img src="assets/logo.webp" alt="UniGate mascot" width="160">
</p>

---

## ✨ Why UniGate?

Most VPN clients speak one dialect. UniGate speaks **all of them** — paste
almost any config, subscription link or file from almost any app, and it
just works. Wrapped in a refractive **Liquid Glass** interface inspired by
iOS 26, with a Go core built on [sing-box](https://sing-box.sagernet.org/).

| | Feature |
|---|---|
| 🧬 | **Every protocol** — VLESS, VMess, Trojan, Shadowsocks, Hysteria 1 & 2, TUIC, AnyTLS, NaiveProxy, ShadowTLS, SSH, WireGuard, OpenVPN, SOCKS, HTTP, MTProto |
| 📥 | **Every subscription** — base64 links, Clash/Mihomo YAML, sing-box JSON, Xray JSON, SIP008, Surge / Loon / Quantumult X profiles, Outline keys, deep links from Hiddify & NekoBox |
| 🌀 | **Free WARP** — automatic Cloudflare WARP registration, chained over your proxy with smart domain routing |
| 🔀 | **Auto Failover** — if the active node drops, traffic moves to the next fastest node automatically |
| 🧠 | **Smart Routing** — Iranian & local traffic direct, ads blocked, everything else through the tunnel |
| 🛡️ | **Kill Switch** — strict-route mode: traffic is blocked rather than leaked when the node drops |
| ✂️ | **Split Tunneling** — per-app (Android) and per-process (desktop) bypass |
| 🕵️ | **DNS Leak Test** — see which resolvers actually see your queries |
| 🎮 | **Gaming Mode** — jitter-locked node selection, Hysteria2-first ordering |
| 🪟 | **System-proxy fallback** — Windows per-user proxy when TUN is unavailable |
| 🌍 | **10 languages** — English, فارسی, Русский, العربية, Türkçe, Deutsch, Español, Français, 简体中文, Português (full RTL support) |
| 🎨 | **11 Liquid Glass themes** — Midnight, Indigo, Petroleum, Ocean, Aurora, Sunset, Rose, Forest, Cream, Lavender, Snow |
| 🔐 | **Zero telemetry** — credentials live only in OS secure storage |

## 📥 Bring your existing VPN account

Already pay for **Windscribe** or **Surfshark**? Use that subscription here:

1. Open the provider's official config generator (linked in Settings →
   *Use your VPN account*).
2. Download a **WireGuard `.conf`** or **OpenVPN `.ovpn`** file for the
   location you want.
3. Import the file in UniGate. Done — your account password never touches
   the app. 🔑

## 🧩 Config compatibility

| Source | Supported |
|---|---|
| Share links (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `tuic://`, `anytls://`, `naive+https://`, `shadowtls://`, `ssh://`, `wg://`, `socks://`, `tg://`…) | ✅ |
| Subscription URLs (with quota/expiry headers, auto-refresh) | ✅ |
| Clash / Mihomo / Stash YAML | ✅ |
| sing-box JSON · Xray JSON (Streisand, v2rayNG) | ✅ |
| SIP008 / `ssd://` (Shadowsocks) | ✅ |
| Surge · Loon · Quantumult X profiles | ✅ |
| WireGuard `.conf` / `.zip` · OpenVPN `.ovpn` | ✅ |
| Outline access keys (`ss://…outline=1`, `ssconf://`) | ✅ |
| Hiddify / NekoBox deep links | ✅ |
| SlipNet plain profiles (SSH / Naive / VLESS inside) | ✅ subset |
| NetMod plain JSON export / share links | ✅ subset |
| MASQUE / WARP-over-MASQUE | 🚧 needs sing-box 1.15 core — detected with a clear message |
| Locked proprietary files (`.nm`, `.npv*`, `slipnet-enc://`) | 🔒 detected; export a standard link from that app |

> Locked config formats are deliberately encrypted by their apps to prevent
> server scraping. UniGate detects them and tells you how to export a
> standard config instead of embedding extracted keys. 🤝

## 🏗️ Architecture

```mermaid
flowchart LR
    A[📱 Flutter app<br/>Liquid Glass UI] -->|FFI / MethodChannel| B[🐹 Go core]
    B --> C[🧬 Universal parser<br/>every format → Node]
    B --> D[🛠️ Config builder<br/>routing · failover · kill switch]
    B --> E[🌀 WARP registrar]
    B --> F[📡 Probe<br/>ping · jitter · loss]
    D --> G[📦 sing-box engine]
    G --> H[🌐 Internet]
```

- `core/` — Go core: FFI library for desktop, gomobile bindings for
  Android/iOS, universal config parser, WARP registration with detour
  chains, TCP/URLTest probe, sing-box config builder.
- `app/` — Flutter app: Liquid Glass design system, SQLite library,
  secure credential storage, Android `VpnService`, Windows tray +
  system-proxy fallback.
- `scripts/` — core build helpers.
- `.github/workflows/` — CI and tag-driven releases.

## 🚀 Build from source

Prerequisites: Go (see `core/go.mod`), Flutter stable; Android SDK/NDK +
gomobile for Android; Visual Studio C++ tools + MinGW gcc for Windows.

```sh
# Core tests
cd core && go test -race ./...

# App checks (no native core needed)
cd app && flutter pub get && flutter analyze && flutter test

# Android
scripts/build_android_core.sh
cd app && flutter build apk --release --split-per-abi

# Windows (PowerShell)
scripts/build_windows_core.ps1
cd app; flutter build windows --release
```

Without the core AAR/DLL the app still builds for debugging and reports
structured `core_unavailable` / `dll_missing` errors.

## 📌 Status

Phase 2: the Flutter app talks to the real core — gomobile AAR on Android,
`dart:ffi` on desktop. Subscriptions auto-refresh, session traffic is
accounted locally, `v*` tags build release artifacts in CI.

Known gaps before v0.1.0 are listed in `app/README.md` (notably:
Android/Windows native builds are CI-verified only, not yet run on real
devices, and Windows TUN/Wintun elevation is untested).

## 🏷️ Release

Push a tag `vX.Y.Z`; `.github/workflows/release.yml` builds split-per-ABI
APKs, the Windows portable zip, and `checksums.txt` (SHA-256), then
publishes them on a GitHub Release.

## 📜 License

GPL-3.0 (see `LICENSE`). The core embeds sing-box, which is GPL-3.0, so
distributed binaries must comply with the GPL.

---

<p align="center">Made with 🫧, 🌀 and a lot of ❤️ — star it if it opened a gate for you ⭐</p>
