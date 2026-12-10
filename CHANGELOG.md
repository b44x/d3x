# Changelog

All notable changes to d3x are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- LeakyVault, a deliberately vulnerable demo app (two versions, built without Gradle) in `examples/leakyvault`.
  Screenshots, the demo recording and the Docker end-to-end test now use it instead of third-party apps.
- "Responsible use" section in the README.

### Fixed

- Mutable `PendingIntent` was never reported on decompiled code: JADX writes `FLAG_MUTABLE` as `33554432`.
  The rule now checks the flag bit.

## [0.1.0] - 2026-12-09

First public release.

### Analysis

- Decompilation with JADX (Apktool optional), `.apk` and `.xapk` input, zip-bomb and path-traversal guards.
- Manifest parsing: components, intent filters, deep links, permissions, SDK levels, security flags.
- Static rules for manifest settings, exported components, deep links, TLS, crypto, secrets, WebView, IPC,
  injection and logging, with CWE and OWASP MASVS references. Third-party library code is skipped by default.
- Data-flow (taint) analysis with tree-sitter: follows input from exported components (intents, receivers,
  services, provider arguments, `@JavascriptInterface`) to WebView, SQL, file, URI, exec, class-loading and
  network sinks, including `AsyncTask` hand-offs across files. Each flow comes with a step-by-step trace.
- Attack-surface graph: entry points, components, permissions and findings, with deep links collapsed to
  `scheme://host`.
- PoC generator: `adb` commands for every exported component, with extras, query parameters and provider
  paths read from the code, plus Kotlin snippets for what `adb` cannot send. Manifest names are quoted for both
  the host and the device shell.
- Version diff: `d3x diff old.apk new.apk` shows new and removed components, deep links, permissions and
  settings, and new and fixed findings matched without line numbers. `--fail-on-new` for CI.
- Risk score from 0 to 100.

### AI

- LLM providers: Ollama, LM Studio, DeepSeek, Anthropic, OpenAI, OpenRouter, with per-task model routing.
  Works fully offline with Ollama.
- Manifest triage, code review of entry points and an executive summary.
- AI output is checked against the code: findings must quote a line that exists, one finding per line,
  verdicts on static findings (confirmed / likely false positive / uncertain), exact counts in the summary.
- Ollama context window sized to the prompt, so long prompts are no longer cut silently.

### Interfaces

- CLI: `d3x analyze` with JSON, SARIF and PoC script output, `--fail-on`; `d3x diff`; `d3x doctor`;
  `d3x providers`; `d3x test-llm`; `d3x serve`.
- REST API with Server-Sent Events for live progress, optional bearer token.
- Web dashboard: live pipeline, findings with source viewer and data-flow trace, attack graph, PoC tab,
  version diff, manifest and permissions views, model settings.

### Distribution

- Docker images for the API (with JRE, JADX and Apktool) and the dashboard, published to GitHub Container
  Registry for `linux/amd64` and `linux/arm64`.
- CI on Python 3.11 to 3.13, dashboard build, Docker end-to-end test on a real APK; weekly LLM end-to-end test
  with Ollama.

[Unreleased]: https://github.com/b44x/d3x/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/b44x/d3x/releases/tag/v0.1.0
