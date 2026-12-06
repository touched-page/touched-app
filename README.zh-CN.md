<div align="center">

# touched（`touched.page`）

面向 [touched.page](https://touched.page) 与自建 [`touched-node`](https://github.com/touched-page/touched-node) 的跨平台客户端，支持 Windows、macOS、Linux、Android 与 iOS。

[![Build](https://github.com/touched-page/touched-app/actions/workflows/build.yml/badge.svg)](https://github.com/touched-page/touched-app/actions/workflows/build.yml) [![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-3B82F6)](./LICENSE) [![Main Site](https://img.shields.io/badge/web-touched.page-0F172A)](https://touched.page) [![App Guide](https://img.shields.io/badge/docs-App%20Guide-059669)](https://touched-page.github.io/guide/app)

[English](./README.md) | 简体中文 | [客户端指南](https://touched-page.github.io/zh/guide/app) | [下载版本](https://github.com/touched-page/touched-app/releases) | [官方网站](https://touched.page) | [问题反馈](https://github.com/touched-page/feedback/issues)

</div>

---

## 主要体验

- **全平台统一访问与一体化窗口**：在 Windows、macOS、Linux、Android 和 iOS 上以独立应用打开 `touched.page`，桌面端将顶部导航栏与系统窗口融为一体（macOS 原生红黄绿按钮叠加，Windows 与 Linux 无边框自定义控制按钮，空白顶栏可直接拖拽与双击最大化），外观与深浅色主题同步，外部链接自动调用系统默认浏览器打开。
- **系统浏览器一键登录**：使用 Google、GitHub 或 Linux.DO 登录时，会自动调用系统默认浏览器完成授权，可直接复用浏览器中已登录的账号与通行密钥，登录成功后自动返回 `touched`。
- **自建节点切换**：支持在「设置」或离线页切换到自建的 `touched-node` 节点，切换前自动检测节点健康状态，随时可恢复官方站。
- **离线只读作品库与随笔**：联网登录时自动在本地缓存一份只读作品库与随笔快照，断网时可直接搜索、按五档筛选和阅读随笔；桌面托盘也可随时进入离线阅读器。
- **桌面系统托盘与快捷键**：桌面端支持系统托盘常驻与关闭时最小化到托盘，并支持全局快捷搜索（`Alt+Shift+K` 一键唤出搜索与添加）及应用内快捷键（`Ctrl/⌘+K` 搜索、`Ctrl/⌘+,` 设置），均可按需在应用内「设置」开关。
- **本机多平台游戏库扫描与一键启动（桌面端）**：在添加作品页面一键只读扫描本机已安装的 Steam、GOG 与 Epic（含 Heroic / Legendary）游戏，自动区分未入库与已在库中，支持按平台筛选及单项或批量入库；在个人作品库与作品详情页中，已安装的游戏会直接显示「启动」按钮，点击即可通过对应平台启动游戏。
- **跨平台 `touched://` 深链与全平台应用内更新**：支持通过 `touched://` 链接直达作品、主页、搜索、分享、写随笔、通知或设置页面；可在应用内「设置」手动检查新版本——桌面端支持签名校验后一键更新并重启，Android 支持校验 SHA-256 后直接调用系统安装器升级，iOS 支持一键复制 AltStore / SideStore 源地址更新，不在启动时弹窗打扰。
- **Android 系统分享与返回手势**：在其他应用中通过系统「分享」将作品链接发给 `touched` 快速添加；支持系统返回手势与应用内页面逐级后退。
- **完整本地海报导出**：生成作品排榜海报时，直接在设备本地读取作品封面并调用系统保存面板导出 PNG，无需经过服务端代理。
- **系统原生通知**：应用打开或在后台运行时，有新的评论、回复或关注会通过系统通知及时提醒，可在应用内「设置」随时开关。

## iOS 安装说明

iOS 构建产物为未签名的 `.ipa` 安装包（暂未上架 App Store），可通过以下常用自签工具安装，并支持添加 Release 中的 `altstore-source.json` 源地址获取更新：

- [AltStore](https://altstore.io/)
- [SideStore](https://sidestore.io/)
- [Sideloadly](https://sideloadly.io/)

## 本地构建

```bash
# 运行基础测试
cargo test --locked --manifest-path src-tauri/Cargo.toml -p touched-app-bridge

# 构建当前平台安装包
cargo install tauri-cli --version ^2 --locked
cargo tauri build
```

Android / iOS 构建可先运行 `cargo tauri android init` 或 `cargo tauri ios init`，再执行 `cargo tauri android build --apk` 或 `cargo tauri ios build`。

## 生态仓库

| 仓库 | 协议 | 用途 | 文档 |
| --- | --- | --- | --- |
| [`touched-page/touched-app`](https://github.com/touched-page/touched-app) | `AGPL-3.0` | 跨平台客户端（`touched`，支持 Windows、macOS、Linux、Android 与 iOS），支持离线阅读、本机游戏扫描、系统分享入库、本地海报导出与节点切换 | [客户端指南](https://touched-page.github.io/zh/guide/app) · [下载版本](https://github.com/touched-page/touched-app/releases) |
| [`touched-page/touched-node`](https://github.com/touched-page/touched-node) | `AGPL-3.0` | 单人自建个人媒体库与博客节点，支持 Docker 一键启动、RSS、`touched.json` 与内置 MCP | [自建文档](https://touched-page.github.io/zh/guide/self-hosting) |
| [`touched-page/catalog-edge`](https://github.com/touched-page/catalog-edge) | `AGPL-3.0` | 独立 Cloudflare Worker，用于站内目录搜索与粘贴链接自动读取作品信息 | [一键部署](https://deploy.workers.cloudflare.com/?url=https://github.com/touched-page/catalog-edge) |
| [`touched-page/extension`](https://github.com/touched-page/extension) | `AGPL-3.0` | 可选 Chrome / Edge 浏览器扩展，浏览作品页时一键打分、归类与入库 | [扩展指南](https://touched-page.github.io/zh/guide/extension) |
| [`touched-page/touched-frontend`](https://github.com/touched-page/touched-frontend) | `Apache-2.0` | 可自由定制的 Vercel 个人博客模板与可嵌入任意网页的 `<touched-work-card>` 卡片 | [前端模板](https://touched-page.github.io/zh/guide/frontend) |
| [`touched-page/extension-store`](https://github.com/touched-page/extension-store) | `Apache-2.0` | 浏览器扩展的社区纯 JSON 站点规则目录 | [提交规则](https://touched-page.github.io/zh/guide/extension#%E6%8F%90%E4%BA%A4%E4%BD%A0%E7%9A%84%E7%AB%99%E7%82%B9%E8%A7%84%E5%88%99) |
| [`touched-page/mcp`](https://github.com/touched-page/mcp) | `Apache-2.0` | 官方 MCP 服务，让 Claude、Cursor、OpenCode 直接读取你的个人库与品味画像 | [MCP 指南](https://touched-page.github.io/zh/guide/mcp) |
| [`touched-page/feedback`](https://github.com/touched-page/feedback) | — | `touched.page` 公开问题反馈与功能建议 | [提交反馈](https://github.com/touched-page/feedback/issues) |
| [`touched-page/touched-page.github.io`](https://github.com/touched-page/touched-page.github.io) | `Apache-2.0` | 官方网站、使用指南、开放协议文档与在线工具 | [中文文档](https://touched-page.github.io/zh/) · [协议演练场](https://touched-page.github.io/zh/guide/protocol#%E5%9C%A8%E7%BA%BF%E5%8D%8F%E8%AE%AE%E6%A0%A1%E9%AA%8C%E4%B8%8E%E9%A2%84%E8%A7%88%E6%BC%94%E7%BB%83%E5%9C%BA) |
| [`touched-page/.github`](https://github.com/touched-page/.github) | `Apache-2.0` | 组织主页与公开仓库导航 | [中文简介](https://github.com/touched-page/.github/blob/main/profile/README.zh-CN.md) |

## 开源协议

本项目采用 [AGPL-3.0-only](./LICENSE) 开源，署名说明见 [NOTICE](./NOTICE)。参与贡献请阅读 [CONTRIBUTING.md](./CONTRIBUTING.md)。
