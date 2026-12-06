# Contributing to touched-app

For `touched-page/touched-app`, keep each pull request focused on one change and list the checks you ran.

- Contributing Guide: [English](https://touched-page.github.io/guide/contributing) | [简体中文](https://touched-page.github.io/zh/guide/contributing)
- Architecture & Licensing: [English](https://touched-page.github.io/guide/architecture) | [简体中文](https://touched-page.github.io/zh/guide/architecture)
- Browser Tools: [Protocol Playground](https://touched-page.github.io/guide/protocol#interactive-protocol-playground) · [Rule Pack Validator](https://touched-page.github.io/guide/extension#interactive-rule-pack-validator)
- Repository Docs: [English](https://touched-page.github.io/guide/app) | [简体中文](https://touched-page.github.io/zh/guide/app)

## Local Checks Before Opening a PR

```bash
cargo test --locked --manifest-path src-tauri/Cargo.toml -p touched-app-bridge
```

## Guidelines

1. **Keep content simple**: Stick to **Reviews (`评价`)** and **Posts (`随笔`)** rather than adding extra overlapping feed types.
2. **Protect privacy and mature media**: Never proxy or cache mature work covers on the server, and never expose private items, archived items, mutes, or opt-in links on public endpoints.
3. **Keep external node fetches on the client**: External `touched.json` subscriptions load directly in the browser (and on-device fetches in `touched-app` block local and private network addresses).
4. **Plain copy and monochrome icons**: Keep interface text factual and concise across languages; use simple linear SVG icons instead of color emojis.
5. **Check both themes**: Verify visual changes in both Dark mode and Light mode.
6. **Focused PRs**: Keep each pull request scoped to one clear fix, rule pack, or feature with matching tests.

## Reporting Security Issues

Do not open public issues for exploitable vulnerabilities. Report security details via the contact address listed at `https://touched.page/guidelines`.
