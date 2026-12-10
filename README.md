<div align="center">

# d3x

**Local, AI-driven Android AppSec & reverse-engineering platform.**

Decompile any `.apk` / `.xapk` with JADX, map every exported entry point, run deterministic AppSec rules,
then let a local or cloud LLM of your choice look for the logic bugs the rules miss.

[![CI](https://github.com/b44x/d3x/actions/workflows/ci.yml/badge.svg?branch=develop)](https://github.com/b44x/d3x/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/b44x/d3x?sort=semver)](https://github.com/b44x/d3x/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/API-FastAPI%20%2B%20SSE-009688?logo=fastapi&logoColor=white)
![Next.js](https://img.shields.io/badge/UI-Next.js%2015-000000?logo=nextdotjs)
![JADX](https://img.shields.io/badge/decompiler-JADX-orange)
![mypy](https://img.shields.io/badge/mypy-strict-2A6DB2)
![Offline](https://img.shields.io/badge/privacy-offline%20mode-10B981)

</div>

---

## Demo

![d3x demo: analysis, data-flow trace, PoC commands and version diff on the LeakyVault demo app](docs/demo.gif)

<sub>48 s: upload, attack surface, a cross-file data-flow trace, generated <code>adb</code> PoCs, and the diff between
two versions. [MP4 version](docs/demo.mp4).</sub>

## Screenshots

All screenshots and the demo show [LeakyVault](examples/leakyvault), a deliberately vulnerable demo app that
ships with d3x.

![Analysis overview](docs/screenshots/overview.png)

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/upload.png" alt="Upload"><br><sub><b>Drop an APK / XAPK</b> to start an analysis</sub></td>
    <td width="50%"><img src="docs/screenshots/live-pipeline.png" alt="Live pipeline"><br><sub><b>Live pipeline</b> streamed over SSE: stages, counters, log</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/findings.png" alt="Findings"><br><sub><b>Findings</b> with CWE / MASVS, linked to the decompiled source line</sub></td>
    <td><img src="docs/screenshots/permissions.png" alt="Permissions"><br><sub><b>Permissions matrix</b>: protection level and the components each one guards</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/poc.png" alt="PoC"><br><sub><b>PoC generator</b>: adb commands with extras recovered from the code</sub></td>
    <td><img src="docs/screenshots/manifest.png" alt="Manifest"><br><sub><b>Manifest inspector</b> with search highlighting</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/model-settings.png" alt="Model settings"><br><sub><b>Multi-LLM settings</b>: provider and model per task</sub></td>
    <td></td>
  </tr>
</table>

<details>
<summary><b>Attack surface graph</b>: attacker → entry points → exported components → app</summary>

![Attack surface graph](docs/screenshots/attack-graph.png)

</details>

## Architecture

```mermaid
flowchart LR
    subgraph Interfaces
        CLI["d3x CLI<br/>typer + rich"]
        API["REST + SSE API<br/>FastAPI"]
        WEB["Dashboard<br/>Next.js 15 · xyflow · zustand"]
    end

    subgraph Core["d3x_core (hexagonal)"]
        ORCH["AnalysisOrchestrator"]
        SCAN["SecurityScanner<br/>manifest + source rules"]
        GRAPH["Attack-surface builder"]
        LLMA["LLMAnalyzer<br/>triage · code review · summary"]
        PX["port: BaseExtractor"]
        PL["port: BaseLLMProvider"]
    end

    subgraph Adapters
        JADX["JadxAdapter<br/>jadx / apktool subprocesses"]
        F["LLMProviderFactory"]
        DS["DeepSeek V3 / R1"]
        OL["Ollama · LM Studio<br/>(offline)"]
        AN["Anthropic"]
        OA["OpenAI · OpenRouter · custom"]
    end

    WEB -- "upload, SSE events" --> API
    CLI --> ORCH
    API --> ORCH
    ORCH --> PX --> JADX
    ORCH --> SCAN --> GRAPH
    ORCH --> LLMA --> PL --> F
    F --> DS & OL & AN & OA
```

**Pipeline:** `ingest → extract (JADX) → manifest → static rules → AI manifest triage → AI code review → report`.
Each stage emits typed `ProgressEvent`s, which the CLI renders as Rich progress bars and the API streams over
Server-Sent Events. Streams can resume with `Last-Event-ID`.

## Quick start

### Docker (API, dashboard and toolchain)

Released images are on GitHub Container Registry (`linux/amd64` and `linux/arm64`), so nothing has to be built:

```bash
curl -fsSLO https://raw.githubusercontent.com/b44x/d3x/main/docker-compose.yml
docker compose up                       # or D3X_VERSION=0.1.0 docker compose up to pin a release
```

To also run a bundled Ollama for fully offline AI analysis:

```bash
OLLAMA_BASE_URL=http://ollama:11434 D3X_LLM_ENABLED=true docker compose --profile ollama up
```

Then open **http://localhost:3000**. Both ports bind to `127.0.0.1` only.

To build the images from a checkout instead:

```bash
docker compose -f docker-compose.yml -f docker-compose.build.yml up --build
```

### Local

Requirements: Python 3.11+, Java 17+ (21 in Docker), [JADX](https://github.com/skylot/jadx) on `PATH` (or `D3X_JADX_BIN`). Apktool is optional and only used as a fallback.

```bash
pip install -e ".[dev]"
d3x doctor                       # verify java / jadx / apktool
d3x serve                        # API on http://127.0.0.1:8000  (docs: /api/docs)
```

```bash
cd web && npm install && npm run dev   # dashboard on http://localhost:3000
```

## CLI

```bash
# Static analysis only (no data leaves the machine)
d3x analyze app.apk

# 100% offline AI with a local Ollama model
d3x analyze app.xapk -p ollama -m qwen2.5-coder:14b

# Per-task routing: local model for the manifest, DeepSeek-R1 for deep code logic
d3x analyze app.apk \
  -t manifest_triage=ollama:qwen2.5-coder:14b \
  -t code_review=deepseek:deepseek-reasoner \
  -t summary=anthropic:claude-sonnet-4-5

# CI gate: SARIF for GitHub code scanning, exit 2 on any high+ finding
d3x analyze app.apk --sarif d3x.sarif --json report.json --fail-on high

d3x providers                     # list providers / default models / key status
d3x test-llm deepseek             # connectivity + auth + model list
```

## LLM providers

| Provider | Mode | Adapter | Notes |
|---|---|---|---|
| **Ollama** | offline | native `/api/chat` (NDJSON) | `format: json`, `<think>` traces handled |
| **LM Studio** | offline | OpenAI-compatible | `http://localhost:1234/v1` |
| **DeepSeek** | cloud | OpenAI-compatible | `deepseek-chat` (V3), `deepseek-reasoner` (R1, streams `reasoning_content`) |
| **Anthropic** | cloud | Messages API + SSE | system prompt split, thinking deltas supported |
| **OpenAI** | cloud | Chat Completions | JSON mode |
| **OpenRouter** | cloud | OpenAI-compatible | any hosted model |
| **Custom** | either | OpenAI-compatible | vLLM, llama.cpp, LiteLLM, … |

Every adapter implements `BaseLLMProvider` (`complete`, `stream`, `list_models`, `health_check`). Each one gets
the same retry/backoff (it honours `Retry-After`) and is mapped to typed errors (`LLMAuthError`,
`LLMRateLimitError`, `LLMTimeoutError`, …). To add a provider, write one adapter class and add one
`ProviderSpec` entry in `d3x_core/adapters/llm/factory.py`.

### How AI output is kept honest

Models, especially small local ones, hallucinate. d3x checks every answer in code before it becomes a finding:

- **Static hints are reviewed, not replaced.** Code review returns a verdict for every rule hit in the file
  (`confirmed`, `false_positive`, `uncertain`). Likely false positives stay in the report with a low weight in the
  risk score, marked `FP?` in the CLI and dashboard, so a human can still overrule the model.
- **Grounded evidence.** An AI code finding must quote a line that really exists in the decompiled file, or it is
  dropped. Its line number is taken from where that quote is found, not from the model. One line yields at most
  one finding.
- **Manifest hypotheses stay hypotheses.** AI manifest findings that restate a static rule are dropped. The rest
  have no code evidence, so they are capped at `medium` with confidence ≤ 0.6.
- **Ollama context.** `num_ctx` is sized to each prompt (8k / 16k / 32k). Ollama's default window silently cuts
  long prompts, instructions included.

Settings live in `$D3X_HOME/llm_settings.json` (mode `0600`) and can be seeded from the environment:
`DEEPSEEK_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENROUTER_API_KEY`, `OLLAMA_BASE_URL`,
`D3X_LLM_ENABLED`, `D3X_LLM_PROVIDER`. The API never returns a key; it returns only a masked hint (`sk-…abcd`).

## What it detects

| Area | Examples |
|---|---|
| Manifest | `debuggable`, `allowBackup`, cleartext traffic, `testOnly`, outdated `minSdk` |
| Attack surface | exported activities/services/receivers/providers without signature permissions, weak custom permissions, `grantUriPermissions` providers, custom-scheme & unverified App Links, `file://`/`content://` handlers, StrandHogg task hijacking |
| Network / TLS | trust-all `TrustManager`, allow-all `HostnameVerifier`, `onReceivedSslError → proceed()`, hardcoded `http://` |
| Crypto | ECB / DES / RC4, MD5 / SHA-1 |
| Secrets | AWS keys, PEM private keys, Google API keys, Firebase URLs, credential-like literals |
| WebView / IPC | JS bridges, universal file access, intent redirection, mutable `PendingIntent` |
| Injection / code | SQL string concatenation, `Runtime.exec`, dynamic dex loading, sensitive logcat output |
| AI (LLM) | attack-path chaining across components, data-flow review of exported entry points, verdicts on static findings (confirmed / likely false positive) |

## Data flow

Pattern rules see one line at a time. The data-flow pass (tree-sitter, no JVM) follows attacker-controlled input
from the entry points of exported components to dangerous calls, and records every step:

| Sources | Sinks |
|---|---|
| `getIntent()` / `onNewIntent` in activities, `onStartCommand` / `onBind` in services, `onReceive` in receivers, `query` / `openFile` / `call` … in providers, `@JavascriptInterface` methods | WebView `loadUrl` / `evaluateJavascript`, SQL (`rawQuery`, `execSQL`, selections), file paths, `openInputStream(uri)`, `startActivity` with a received Intent, `Runtime.exec` / `ProcessBuilder`, dex/class loading, reflection, `new URL(...)` |

```
1  intent extra         MainActivity.java:42   String url = getIntent().getStringExtra("url");
2  passed to load()     MainActivity.java:47   load(url);
3  WebView.loadUrl      MainActivity.java:88   webView.loadUrl(target);
```

Taint moves through assignments, string building, method calls within a class (and its outer classes), fields, and
`AsyncTask.execute → doInBackground` across files. Comparisons (`equals`, `startsWith`, …), numeric
parsing (`Integer.parseInt`) and `isX/hasX/check…` predicates return clean values. Components guarded by a signature permission are
skipped. A flow replaces the single-line rule finding on the same line, and the dashboard shows the trace step by
step next to the source. The analysis is not path-sensitive: a flow behind an allowlist check still needs a look.

![Data-flow trace across two files in the LeakyVault demo app](docs/screenshots/dataflow.png)

Findings carry CWE and OWASP MASVS references, a confidence score, and their file and line. Third-party library
code (`androidx/`, `com/google/`, `okhttp3/`, …) is skipped unless you pass `--include-libs`.

## PoC generator

For every exported component d3x writes the commands that reach it. Extras (`getStringExtra("url")` →
`--es url …`), deep-link query parameters (`getQueryParameter`) and provider paths (`UriMatcher.addURI`) are read
from the decompiled code, so the commands hit real code paths instead of only opening a screen. Payloads match
the key: a URL for `url`/`redirect`, path traversal for `path`/`file`. Deep links with a wildcard host point at
`attacker.example`.

```bash
d3x analyze app.apk --poc-script poc.sh     # or the PoC tab / GET /api/v1/jobs/{id}/poc.sh
```

```bash
adb shell am start -n com.example/.DeepLinkActivity --es redirect_url https://attacker.example/d3x
adb shell "am start -W -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d 'vulnapp://open?token=d3x'"
adb shell content query --uri content://com.example.data/users
```

What `adb shell` cannot send (Parcelables, nested Intents, `EXTRA_STREAM` URIs) is covered by a Kotlin snippet
for an attacker app and a note on what to test. Names from the manifest are treated as hostile: every command is
quoted for both the host and the device shell, and the script never puts manifest text outside a quote or comment.

## Version diff

Compare two versions of an app to see what a release opens up and what it fixes:

```bash
d3x diff app-1.0.apk app-1.1.apk                    # or two saved --json reports
d3x diff old.json new.apk --fail-on-new high        # exit 2 when a release adds a high finding
```

- **Manifest:** `debuggable`, `allowBackup`, cleartext traffic, `minSdk` / `targetSdk`, network security config.
- **Components:** added, removed and changed ones (exported flag, permissions, deep links, actions, authorities).
  Changes another app can reach come first; components behind a signature permission are marked as guarded.
- **Permissions:** used and declared, protection level and `maxSdkVersion` changes.
- **Findings:** new and fixed. Findings are matched without line numbers, which move with every edit: same rule
  and code in the same file, then the same code in another file (a moved class), then the closest code under
  the same rule in the same file. AI findings are left out, since two LLM runs on the same code differ.

In the dashboard the **Diff** tab compares the current analysis with another one (by default the previous
analysis of the same app). `GET /api/v1/jobs/{id}/diff/{base_id}` returns the same data as JSON.

![Diff of LeakyVault 1.0 and 1.1](docs/screenshots/diff.png)

## REST / SSE API

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/v1/upload` | multipart `.apk`/`.xapk` → `202` + job (`decompile`, `use_llm`, `include_libraries`) |
| `GET` | `/api/v1/jobs/{id}/events` | **SSE**: `stage`, `progress`, `log`, `package`, `finding`, `llm_token`, `done`, `error` |
| `GET` | `/api/v1/jobs` · `/jobs/{id}` | job list / status |
| `GET` | `/api/v1/jobs/{id}/report` | full report: findings, attack graph, risk score, summary |
| `GET` | `/api/v1/jobs/{id}/graph` · `/manifest` · `/findings?min_severity=` · `/pocs` | report slices |
| `GET` | `/api/v1/jobs/{id}/poc.sh` | PoC commands as a shell script |
| `GET` | `/api/v1/jobs/{id}/diff/{base_id}` | what changed from analysis `base_id` to this one |
| `GET` | `/api/v1/jobs/{id}/source?path=` | decompiled source (path-traversal guarded) |
| `POST` · `DELETE` | `/api/v1/jobs/{id}/cancel` · `/jobs/{id}` | cancel (kills the JVM process group) / delete |
| `GET` · `PUT` | `/api/v1/llm/settings` | masked settings / partial update |
| `GET` · `POST` | `/api/v1/llm/providers` · `/llm/test` | provider catalog / live connectivity test |

```bash
curl -F file=@app.apk http://127.0.0.1:8000/api/v1/upload
curl -N http://127.0.0.1:8000/api/v1/jobs/<id>/events
```

## Hardening

d3x processes hostile binaries, so the defaults are defensive:

- Uploads are streamed with a size cap and checked for extension and ZIP magic bytes. XAPKs are unpacked with
  zip-slip, entry-count and compression-ratio (zip-bomb) guards.
- Decoded manifests are parsed with `defusedxml`, which blocks XXE and entity expansion.
- Subprocesses run without a shell, in their own process group, with hard timeouts. Cancelling a job kills the
  whole JVM tree.
- LLM prompts treat code and manifest text as data, and model output is validated against a schema before it
  becomes a finding.
- Ports bind to loopback. Set `D3X_API_TOKEN` to require bearer auth (EventSource falls back to `?token=`).
  Containers run as non-root with `no-new-privileges`.

## Configuration

| Variable | Default | |
|---|---|---|
| `D3X_HOME` | `~/.d3x` | settings + workspace root |
| `D3X_JADX_BIN` / `D3X_APKTOOL_BIN` | `PATH` lookup | decompiler binaries |
| `D3X_JADX_THREADS` | `cpu/2` | JADX worker threads |
| `D3X_EXTRACT_TIMEOUT` | `900` | seconds per decompiler run |
| `D3X_MAX_UPLOAD_MB` / `D3X_MAX_UNPACKED_MB` | `512` / `2048` | ingestion limits |
| `D3X_API_TOKEN` | unset | enable bearer auth |
| `D3X_CORS_ORIGINS` | `http://localhost:3000` | comma-separated |
| `NEXT_PUBLIC_D3X_API_URL` | `http://localhost:8000` | dashboard → API (also editable in the UI) |

## Development

```bash
pytest                    # unit + pipeline + API tests (no JADX or network needed)
D3X_E2E_OLLAMA_MODEL=qwen2.5-coder:3b pytest tests/test_llm_e2e.py -s   # full pipeline on a real local model
ruff check . && mypy d3x_core api cli
cd web && npm run typecheck && npm run build
```

Releasing: bump the version in `pyproject.toml`, `d3x_core/__init__.py` and `web/package.json`, add a
`CHANGELOG.md` section, then push a `vX.Y.Z` tag. The release workflow checks the versions, publishes both images
to `ghcr.io` and creates the GitHub Release from the changelog.

```text
d3x_core/   domain (entities, events, jobs) · ports · adapters (extractors, llm) · services
api/        FastAPI app, routes (upload, jobs, SSE stream, llm), pydantic schemas
cli/        typer entrypoint + rich display
web/        Next.js 15 App Router dashboard
```

## License

[MIT](LICENSE) © Michell Hoduń

## Responsible use

d3x is built for security testing of apps you own or are authorized to assess: your own builds, client
engagements with a signed scope, and bug bounty programs whose rules allow analysis of the app.

- **Get permission first.** Decompiling, scanning and probing someone else's app can breach its terms of
  service, copyright or computer-misuse law in your country, whatever the app's store page says.
- **Findings are leads, not proof.** Static rules and data-flow traces are not path-sensitive, and AI verdicts
  are hints. Confirm an issue by hand before you report it, and never present raw output as a vulnerability.
- **Disclose responsibly.** Report real issues privately to the vendor (or through the bug bounty program)
  and give them time to fix before anything is published. Do not publish findings about third-party apps.
- **Generated PoCs run against a device.** Use your own test device or emulator, never someone else's phone.
- **Practice on LeakyVault.** [`examples/leakyvault`](examples/leakyvault) is a deliberately vulnerable app made
  for demos, training and tests.

d3x is provided "as is", without warranty of any kind (see [LICENSE](LICENSE)). The authors are not responsible
for how it is used.

<div align="center"><sub>Made by Michell Hoduń · <a href="https://github.com/b44x/d3x">github.com/b44x/d3x</a></sub></div>
