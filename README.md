<div align="center">

# touched (`touched.page`)

Cross-platform app for [touched.page](https://touched.page) and self-hosted [`touched-node`](https://github.com/touched-page/touched-node) on Windows, macOS, Linux, Android, and iOS.

[![Build](https://github.com/touched-page/touched-app/actions/workflows/build.yml/badge.svg)](https://github.com/touched-page/touched-app/actions/workflows/build.yml) [![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-3B82F6)](./LICENSE) [![Main Site](https://img.shields.io/badge/web-touched.page-0F172A)](https://touched.page) [![App Guide](https://img.shields.io/badge/docs-App%20Guide-059669)](https://touched-page.github.io/guide/app)

English | [简体中文](./README.zh-CN.md) | [App Guide](https://touched-page.github.io/guide/app) | [Releases](https://github.com/touched-page/touched-app/releases) | [Main Site](https://touched.page) | [Feedback](https://github.com/touched-page/feedback/issues)

</div>

---

## Highlights

- **All 5 platforms & integrated desktop titlebar**: Use `touched.page` in a dedicated app on Windows, macOS, Linux, Android, and iOS. Desktop windows blend into the top navigation bar (native overlay traffic lights on macOS, frameless window controls on Windows and Linux, with header drag and double-click maximize), stay synced with light/dark themes, and open external links in your default browser.
- **System browser sign-in**: Signing in with Google, GitHub, or Linux.DO opens your system browser so you can reuse existing browser logins and passkeys, then returns automatically to `touched`.
- **Self-hosted node switcher**: Connect to your own `touched-node` instance from Settings or the offline screen with automatic `/healthz` verification, and restore the official site anytime.
- **Offline read-only library & posts**: Automatically saves a sanitized local read-only copy of your library and posts while online so you can search, filter by tier, and read posts offline.
- **Desktop system tray & shortcuts**: Keep `touched` running in the system tray on close, bring up Search & Add from anywhere with `Alt+Shift+K`, and use `Ctrl/⌘+K` (search) and `Ctrl/⌘+,` (Settings) inside the app. Toggle tray and global shortcut settings anytime in Settings.
- **Local multi-store game scanner & 1-click launch (Desktop)**: Read-only scan installed Steam, GOG, and Epic (including Heroic / Legendary) games directly from Add Work, filter by store, see what is missing from your library, and add games individually or in a paced batch. Installed games also display a Play button on your Library and Work pages to launch through their native store client.
- **Cross-platform `touched://` deep links & in-app updates**: Open works, profiles, search, share, write, notifications, or Settings via `touched://` links, and check for new releases manually in Settings without startup popups—Desktop verifies signatures and restarts in place, Android verifies the APK SHA-256 checksum and opens the system installer, and iOS offers a one-tap AltStore / SideStore source URL.
- **Android share target & back navigation**: Share work links from other Android apps directly into `touched`, and step back through in-app pages naturally with the Android back gesture.
- **Complete local Poster PNG export**: Fetch cover images directly on your device and save full PNG posters through the system file picker—no server image proxy needed.
- **Native OS notifications**: Get system notifications for new comments, replies, and followers while the app is open or running in the background. Toggle anytime in Settings.

## iOS Sideloading Note

The iOS build is provided as an unsigned `.ipa` package (not distributed via the App Store). You can sideload it onto your own device and track updates via the release `altstore-source.json` feed using:

- [AltStore](https://altstore.io/)
- [SideStore](https://sidestore.io/)
- [Sideloadly](https://sideloadly.io/)

## Build from Source

```bash
# Run unit tests
cargo test --locked --manifest-path src-tauri/Cargo.toml -p touched-app-bridge

# Build for your current desktop platform
cargo install tauri-cli --version ^2 --locked
cargo tauri build
```

For Android or iOS, initialize the mobile target once with `cargo tauri android init` or `cargo tauri ios init`, then run `cargo tauri android build --apk` or `cargo tauri ios build`.

## Ecosystem

| Repository | License | What it does | Docs |
| --- | --- | --- | --- |
| [`touched-page/touched-app`](https://github.com/touched-page/touched-app) | `AGPL-3.0` | Cross-platform `touched` app for Windows, macOS, Linux, Android, and iOS with offline reading, local game scanning, share-to-add, local poster export, and node switching | [App Guide](https://touched-page.github.io/guide/app) · [Releases](https://github.com/touched-page/touched-app/releases) |
| [`touched-page/touched-node`](https://github.com/touched-page/touched-node) | `AGPL-3.0` | Self-hosted personal media library and blog with Docker, RSS, `touched.json`, and built-in MCP | [Self-Hosting](https://touched-page.github.io/guide/self-hosting) |
| [`touched-page/catalog-edge`](https://github.com/touched-page/catalog-edge) | `AGPL-3.0` | Cloudflare Worker for searching public catalogs and reading work details from pasted links | [1-Click Deploy](https://deploy.workers.cloudflare.com/?url=https://github.com/touched-page/catalog-edge) |
| [`touched-page/extension`](https://github.com/touched-page/extension) | `AGPL-3.0` | Optional Chrome and Edge extension for one-click saving and rating while browsing | [Extension Guide](https://touched-page.github.io/guide/extension) |
| [`touched-page/touched-frontend`](https://github.com/touched-page/touched-frontend) | `Apache-2.0` | Customizable Vercel personal blog template and embeddable `<touched-work-card>` widget | [Frontend Guide](https://touched-page.github.io/guide/frontend) |
| [`touched-page/extension-store`](https://github.com/touched-page/extension-store) | `Apache-2.0` | Community directory of plain-JSON site capture rules for the browser extension | [Submit a Rule](https://touched-page.github.io/guide/extension#submit-a-site-rule-pr) |
| [`touched-page/mcp`](https://github.com/touched-page/mcp) | `Apache-2.0` | Official MCP server connecting your library and taste profile to Claude, Cursor, and OpenCode | [MCP Guide](https://touched-page.github.io/guide/mcp) |
| [`touched-page/feedback`](https://github.com/touched-page/feedback) | — | Public bug reports, product feedback, and feature requests for `touched.page` | [Open Issue](https://github.com/touched-page/feedback/issues) |
| [`touched-page/touched-page.github.io`](https://github.com/touched-page/touched-page.github.io) | `Apache-2.0` | Official website, guides, open protocol docs, and browser tools | [Docs](https://touched-page.github.io/) · [Playground](https://touched-page.github.io/guide/protocol#interactive-protocol-playground) |
| [`touched-page/.github`](https://github.com/touched-page/.github) | `Apache-2.0` | Organization profile and repository directory | [Profile](https://github.com/touched-page) |

## License

Released under [AGPL-3.0-only](./LICENSE) with attribution terms in [NOTICE](./NOTICE). See [CONTRIBUTING.md](./CONTRIBUTING.md) to contribute.
