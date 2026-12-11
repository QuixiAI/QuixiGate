# QuixiGate

**A faster, lighter, MIT-licensed alternative to [LiteLLM Proxy](https://github.com/BerriAI/litellm).**

One Rust binary. No PostgreSQL or Redis. No enterprise license gates on built-in governance.  
Serve OpenAI, Anthropic, Gemini, OpenRouter, Vercel AI SDK, and MCP clients through a single endpoint while routing across local GPUs, OAuth subscription seats, and cloud APIs.

[![CI](https://github.com/QuixiAI/QuixiGate/actions/workflows/ci.yml/badge.svg)](https://github.com/QuixiAI/QuixiGate/actions/workflows/ci.yml)
[![Docker](https://github.com/QuixiAI/QuixiGate/actions/workflows/docker.yml/badge.svg)](https://github.com/QuixiAI/QuixiGate/pkgs/container/quixigate)
[![Release](https://img.shields.io/github/v/release/QuixiAI/QuixiGate)](https://github.com/QuixiAI/QuixiGate/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Why people switch:**

1. **Less overhead** — **`20.1 MB`** (`19.2 MiB`) single Rust binary with **`8.4 ms`** cold start and **`23.7 MiB`** idle RSS (`14 MB` physical footprint) instead of a `499 MB` Python + Prisma stack.
2. **Fewer services to run** — embedded SQLite (WAL) + AES-256-GCM vault and lock-free `AtomicI64` budgets; no external Postgres or Redis required.
3. **Governance without a paid tier** — virtual keys, OIDC/JWKS, audit logs, team controls, model restrictions, and hosted `/mcp` all under MIT.
4. **One local → subscription → cloud path** — auto-discover local runtimes, pool OAuth seats with sticky routing, and optionally burst to OpenRouter on 429/saturation.
5. **Clean, auditable code** — **`~50K`** production Rust SLOC across 9 focused crates vs. LiteLLM's `~1.2M` LOC (`~24×` smaller), with zero vendor SDK bloat or in-process SaaS anti-patterns.

**macOS & Linux:**

```bash
curl -fsSL https://raw.githubusercontent.com/QuixiAI/QuixiGate/main/install.sh | sh
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/QuixiAI/QuixiGate/main/install.ps1 | iex
```

**Install CLI + run as a Docker daemon (no source code required — change `8420` to any port):**

```bash
curl -fsSL https://raw.githubusercontent.com/QuixiAI/QuixiGate/main/install.sh | sh -s -- --docker --port 8420 --ui
```

**Start & run:**

```bash
# Start in the foreground (or use `quixigate start` for a detached background daemon)
quixigate serve

# Or install as a native per-user OS service (launchd / systemd --user / Windows Task Scheduler)
quixigate service install

# Optional: connect OpenRouter and enable fallback
quixigate login openrouter
quixigate burst enable

# Launch a coding CLI without touching its dotfiles
quixigate run claude
```

> Both installers verify SHA-256 checksums, install to `/usr/local/bin/quixigate` on macOS & Linux (`%LOCALAPPDATA%\Programs\QuixiGate\bin\quixigate.exe` — or `C:\Program Files\QuixiGate\bin` when elevated — on Windows), and fall back to `cargo install` if needed. Inspect [`install.sh`](install.sh), [`install.ps1`](install.ps1), or download macOS, Linux, and Windows archives directly from [Releases](https://github.com/QuixiAI/QuixiGate/releases/latest). Local inference requires a running model server (or a configured upstream).

## QuixiGate vs. LiteLLM Proxy

| Dimension | **QuixiGate (`v0.2.1`)** | **LiteLLM Proxy (`v1.109.1`)** |
| :--- | :--- | :--- |
| **Runtime / Cold Start** | Compiled Rust (`tokio` + `hyper` + `axum`, per-core workers); **`8.4 ms`** cold start (`14.5 ms` fresh DB init) | Python (`uvloop` / Granian) + Prisma sidecars; **`4.2–8.0 s`** stateless, **`11.3–16.8 s`** with DB |
| **Memory & Distribution** | **`20.1 MB`** (`19.2 MiB`) single binary (`macOS arm64`) · **`23.7 MiB`** idle RSS (`14 MB` physical footprint) · **`157 MiB`** peak @ `1,000` live streams | `499 MB` (`120` Python pkgs) · **`941 MiB`** idle (1 worker) to **`5.3–11.9 GiB`** idle (8–18 workers) · **`6.9–15.7 GiB`** @ `1,000` streams |
| **Infrastructure for Keys & Budgets** | Embedded **SQLite (WAL)** + AES-256-GCM vault; zero external database or cache | PostgreSQL-backed key/spend management; Redis used for multi-worker coordination and caching |
| **Licensing** | MIT; no paid tier for OIDC/JWKS, audit logs, virtual keys, team budgets, tags, or `/mcp` | Open-source core plus separately licensed enterprise features (gates vary by release) |
| **Budget Accounting** | Exact **`NanoUsd`** (`i64`, `10⁻⁹` USD) ledger with lock-free **`AtomicI64`** reservations + batched SQLite WAL write-behind | Floating-point spend calculations + external Postgres/Prisma & Redis round-trips |
| **Local Models** | Zero-config auto-discovery of `llama-server`, Ollama, LM Studio, MLX, and vLLM with live VRAM/slot awareness | Local providers configured via YAML or API |
| **Subscription + Cloud Routing** | Multi-seat OAuth pooling with sticky `fill_first` cache affinity + optional 1-click OpenRouter PKCE burst | Provider/model routing and fallbacks; behavior depends on configuration and license |
| **Coding-CLI Launching** | `quixigate run` injects environment in-memory for `claude`, `codex`, `gemini`, `opencode`, and `ori` (zero dotfile mutation) | Clients pointed at the proxy via environment or config |
| **Observability / MCP** | Built-in OpenInference OTLP (http/protobuf & gRPC) + free Streamable-HTTP `/mcp` | Callbacks and integrations; some admin/MCP features paywalled |
| **LiteLLM API Compatibility** | **997 / 997** LiteLLM routes accounted for: live data/control-plane parity + actionable `400` DIY migration guidance on excluded SaaS/RAG routes | Reference surface |
| **Source Scope** | **`~50K`** production Rust SLOC (+ optional UI) across 9 crates | `~1.2M` Python + TypeScript LOC with broader SaaS/vendor integration surface |

## Benchmarks at Scale

Measured across **three isolated OS process tiers** (load generator -> gateway -> 8-shard mock OpenAI upstream with a verified `134K–137K req/s` ceiling) over loopback `HTTP/1.1` keep-alive on an Apple M5 Max (`18` CPU cores, `128 GB` RAM, `macOS arm64`). LiteLLM `v1.109.1` was tested with `uvloop` + `httptools` + `orjson`, access logs disabled, across `1`, `8`, and `18` workers (plus `Granian`), and backed by RAM-`tmpfs` **PostgreSQL 16** (`synchronous_commit=off`) + **Redis 7** for governance:

| Workload | **QuixiGate `v0.2.1`**<br>*(1 binary, SQLite WAL)* | **LiteLLM `1w`**<br>*(default CLI)* | **LiteLLM Best (`8w` / `18w`)**<br>*(`uvloop` + Postgres + Redis)* | **QuixiGate vs. Best LiteLLM** |
| :--- | :---: | :---: | :---: | :---: |
| **Cold Start -> `/health/liveness`** | **`8.4 ms`** (stateless)<br>**`8.5 ms`** (governed) | `4,224 ms` | `6,009–7,960 ms` (no DB)<br>`11,262–16,759 ms` (DB) | **`503×–1,972×` faster** |
| **Idle Memory (`RSS`)** | **`23.7 MiB`** (`1` proc) | `941 MiB` (`1` proc) | `5.17 GiB` (`8w`) – `11.66 GiB` (`18w`) | **`40×–504×` less RAM** |
| **Stateless JSON (`c=64`)** | **`70,690 req/s`** · p50 `0.83 ms` | `296 req/s` · p50 `211 ms` | `2,412 req/s` (`18w`) · p50 `26.1 ms` | **`29.3×` req/s · `31×` lower p50** |
| **Stateless SSE 300-Tok (`c=64`)** | **`2.94M tok/s`** (`9,806 req/s`)<br>TTFT p99 `8.46 ms` | `5,664 tok/s` (`19 req/s`)<br>TTFT p99 `1,747 ms` | `41,912 tok/s` (`18w`, `140 req/s`)<br>TTFT p99 `457 ms` | **`70.2×` tok/s · `54×` lower p99** |
| **Governed Key + `$1M` Budget JSON (`c=64`)** | **`66,605 req/s`** · p50 `0.84 ms`<br>`98.4 MiB` RSS | — *(requires DB)* | `1,232 req/s` (`8w`) · p50 `45.8 ms`<br>`6.67 GiB` RSS | **`54.1×` req/s · `69×` less RAM** |
| **Governed Key + `$1M` Budget SSE 300-Tok (`c=64`)** | **`3.09M tok/s`** (`10,309 req/s`)<br>TTFT p99 `8.45 ms` · `104 MiB` | — *(requires DB)* | `30,066 tok/s` (`8w`, `100 req/s`)<br>TTFT p99 `565 ms` · `7.31 GiB` | **`102.9×` tok/s · `72×` less RAM** |
| **Governed `1,000` Live GPU Streams** *(20ms prefill + 80ms decode)* | **`974,742 tok/s`** (`4,874 req/s`)<br>TTFT p50 `38.8 ms` · `0` errs · **`156.9 MiB`** | `4,740 tok/s` *(no DB)*<br>**`70%` errors** (`2,102/3,000`) | `23,418 tok/s` (`8w`, `117 req/s`)<br>TTFT p50 `3,210 ms` · **`8.09 GiB`** | **`41.6×` tok/s · `83×` lower TTFT**<br>**`53×` less RAM** |

Reproduce every number locally from [`crates/quixigate-proxy/examples/`](crates/quixigate-proxy/examples):

```bash
# Build release gateway binary (lto = "fat", mimalloc, stripped)
cargo build --release

# 1. End-to-end 3-process scale benchmark (QuixiGate-only or side-by-side with LiteLLM):
QUIXIGATE_ONLY=1 cargo run --release -p quixigate-proxy --example litellm_vs_quixigate_bench
LITELLM_BIN=/path/to/venv/bin/litellm cargo run --release -p quixigate-proxy --example litellm_vs_quixigate_bench

# 2. Sub-millisecond gateway routing & SSE framing micro-benchmark:
cargo run --release -p quixigate-proxy --example router_bench
```

> **Comparison notes:** Startup time, RSS, and throughput vary by hardware, OS, and enabled features. Licensing notes reflect an audit of LiteLLM's repository snapshot and may evolve across releases. Independent benchmarks and verification are welcome.

## Screenshots

![QuixiGate Command Center](docs/screenshots/ui-command-center.png)

| Providers, OAuth & OpenRouter | Multi-Model Arena (`:online`) |
| :---: | :---: |
| ![Providers](docs/screenshots/ui-providers-oauth.png) | ![Arena](docs/screenshots/ui-playground-arena.png) |

| Users, Teams & Virtual Keys | Headless CLI |
| :---: | :---: |
| ![Keys](docs/screenshots/ui-keys-governance.png) | ![CLI](docs/screenshots/cli-status.png) |

## 60-Second Quickstart

### 1. Local models only

If Ollama or `llama-server` is already running, QuixiGate discovers it automatically:

```bash
quixigate serve

curl http://127.0.0.1:4000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"model": "qwen2.5-coder:7b", "messages": [{"role": "user", "content": "Hello!"}]}'
```

### 2. Add OpenRouter overflow or frontier models

```bash
quixigate login openrouter
quixigate burst enable --model ~anthropic/claude-sonnet-latest:nitro

quixigate run claude --model ~anthropic/claude-opus-latest:nitro
quixigate run ori --model @preset/code-reviewer
```

### 3. Management API and optional UI

All operations are API-driven, including full LiteLLM-compatible control-plane parity (`/key/*`, `/user/*`, `/customer/*` & `/end_user/*`, `/team/*`, `/budget/*`, `/tag/*`, `/access_group/*`, `/fallback*`, `/model/*`, `/credentials*`, `/v1/mcp/server*`, `/spend/*`, `/global/*`, `/audit/logs`, `/public/*`, and `/openapi.json`). Loopback and local Docker containers work out of the box. Remote access uses `sk-qx-…` virtual keys or OIDC/JWKS bearer tokens. `QUIXIGATE_MASTER_KEY` / `LITELLM_MASTER_KEY`, Azure `api-key`, and `x-litellm-*` headers are accepted natively.

Toggle or open the embedded Command Center live from the CLI:

```bash
quixigate ui enable                # Enable live on http://127.0.0.1:4000/ui
quixigate ui open                  # Enable (if needed) and open in browser
quixigate ui disable               # Switch back to headless Management API mode
```

### 4. Running in the Background (No Docker Required)

QuixiGate ships with built-in backgrounding and native OS service management—zero external dependencies:

```bash
# Quick cross-platform detached daemon (re-exec, PID tracking, rotating logs)
quixigate start                    # Start in the background & wait for /health/liveness
quixigate logs -f                  # Stream <data_dir>/logs/quixigate.log
quixigate restart                  # Gracefully restart preserving flags
quixigate stop                     # Clean SIGTERM drain & shutdown

# Native per-user OS service (auto-start on login, auto-restart on crash, no sudo/UAC)
quixigate service install          # macOS launchd LaunchAgent | Linux systemd --user | Windows Task Scheduler
quixigate service status           # Check OS service state
quixigate service logs -f          # Stream service logs (journalctl on Linux, log file on macOS/Windows)
quixigate service uninstall        # Remove service (preserves data dir & vault)

# Preview generated plist / systemd unit / Windows Task XML without installing
quixigate service install --print
# Linux/macOS server deployments can also pass `--system` with sudo
```

For server/homelab/Kubernetes deployments that already run containers, a prebuilt multi-arch (`linux/amd64` & `linux/arm64`) image is published to GHCR—no source code download required:

```bash
# Install the CLI + start the Docker daemon on any host port (e.g. 8420) with the UI enabled
curl -fsSL https://raw.githubusercontent.com/QuixiAI/QuixiGate/main/install.sh | sh -s -- --docker --port 8420 --ui

# Or run the container directly (append `serve --ui` to enable the UI on startup)
docker run -d --name quixigate --restart unless-stopped \
  -p 127.0.0.1:8420:4000 \
  -v quixigate-data:/data \
  ghcr.io/quixiai/quixigate:latest

# Or with Docker Compose
QUIXIGATE_PORT=8420 docker compose up -d

# Toggle or open the Web UI anytime with the CLI (no curl needed)
quixigate ui enable --gateway http://127.0.0.1:8420
quixigate ui open   --gateway http://127.0.0.1:8420
# (For remote or `--require-auth` gateways, pass `--key <MASTER_KEY>` or set `QUIXIGATE_MASTER_KEY`.)
```

*(See [`Dockerfile`](Dockerfile) and [`docker-compose.yml`](docker-compose.yml) to customize bind address, `QUIXIGATE_MASTER_KEY`, or host-side local runtime URLs.)*

## How Traffic Flows

```mermaid
flowchart LR
    subgraph Clients["Any Client or Agent Harness"]
        CC["Claude Code (/v1/messages)"]
        CX["Codex CLI (/v1/responses + WS)"]
        OA["OpenAI / Gemini / Vercel / MCP / ori"]
    end

    Clients --> QX["QuixiGate (localhost:4000) — NanoUsd Ledger · Sticky Pool · OIDC/JWKS"]

    QX -->|"Primary ($0 local)"| Local["Local Runtimes (llama.cpp · Ollama · LM Studio)"]
    QX -->|"Primary ($0 marginal)"| Subs["OAuth Seats & Direct Keys (Claude · Codex · Gemini · 73 aisdk Providers)"]
    QX -->|"Instant Burst / 400+ Models / @preset/*"| OR["OpenRouter (PKCE · OIDC · :nitro · :floor)"]
```

## Supported Protocols

| Client Wire Protocol | Endpoint | Notes |
| :--- | :--- | :--- |
| **OpenAI Chat & Legacy Completions** | `POST /v1/chat/completions`, `POST /v1/completions` | Streaming SSE, tools, `:online` search, JSON schema, Azure `/openai/deployments/{model}/*`, Cursor `/cursor/*` |
| **OpenAI Responses** | `POST /v1/responses` + **WebSocket** | Native Codex CLI WebSocket & SSE streaming + `/input_tokens` & `/compact` |
| **Multimodal, Rerank & Search** | `/v1/embeddings`, `/v1/images/*`, `/v1/audio/*`, `/v1/moderations`, `/v1/rerank`, `/v1/search*` | Image gen/edits, TTS & Whisper STT, local+upstream moderation, Cohere/Jina rerank, 10-backend web search |
| **Anthropic Messages** | `POST /v1/messages`, `/count_tokens` | Native Claude Code thinking & tool blocks (+ unprefixed `/messages`) |
| **Google Gemini** | `POST /v1beta/models/{model}:{action}` | `generateContent`, `streamGenerateContent` & `countTokens` |
| **OpenRouter API Surface** | `/api/v1/{models,presets,credits,key,...}` | Drop-in compatibility for `ori` & OpenRouter SDKs |
| **Vercel AI SDK** | `POST /api/chat` | Data Stream Protocol (`VercelUIStream`) |
| **Hosted MCP & REST Bridge** | `/mcp`, `/v1/mcp/server*`, `/mcp-rest/tools/*` | Streamable-HTTP JSON-RPC 2.0 (`web_search`, `web_fetch`, models, spend, audit) + external MCP registry |

## Governance Features Included Under MIT

Authentication, auditability, cost attribution, and basic security controls ship free:

| Capability | What QuixiGate Includes |
| :--- | :--- |
| **OIDC / JWKS SSO** | Native OIDC Discovery + JWKS (RS*, PS*, ES256/ES384, EdDSA), live `kid` rotation, unlimited JIT users/teams |
| **Audit Logs** | Immutable SQLite log of every key, credential, route, user, team, and settings change + `GET /audit/logs` |
| **Tags & Tag Budgets** | Tags on keys/teams/requests + exact NanoUsd per-tag budgets + `GET /spend/report` |
| **Per-Model Budgets** | Lock-free `AtomicI64` NanoUsd reservations backed by batched SQLite WAL persistence on keys and teams |
| **Hosted `/mcp`** | Streamable-HTTP MCP exposing web search, web fetch, model catalog, spend, and admin inspection |
| **Key Rotation** | Self-service and admin regeneration with configurable grace windows |
| **Wildcard Model ACLs** | Glob matching (`ollama/*`, `anthropic/*`, `@preset/*`) on keys and teams |
| **Secret Scanner & Guardrails** | In-process scanner that redacts or blocks leaked secrets (`sk-`, `sk-ant-`, `ghp_`, `AKIA`, PEM keys, etc.) + banned keywords |
| **Zero-Retention Controls** | Per-key `log_payloads` override and `x-quixigate-no-log: true` request header |
| **Network ACLs & Split-Plane** | Global and per-key CIDR allowlists, disable-admin / disable-inference flags, enforced params, `/robots.txt` |
| **Teams & RBAC** | Unlimited users/teams, team-admin roles, team-scoped routes, self-service spend reads |
| **Encrypted Vault** | Built-in AES-256-GCM SQLite credential vault + filtered OpenAPI |

## Why the Codebase Stays Smaller

QuixiGate comprises `~50K` production Rust SLOC across 9 crates. It stays compact by refusing several patterns common in larger Python gateways:

1. **No in-process vendor logger and cloud SDK soup.** Emits vendor-neutral OpenTelemetry / OpenInference OTLP once. An external collector fans out to any sink.
2. **No 4-tier multi-tenant ORM.** Embedded SQLite (WAL) with Team + User + VirtualKey + EndUser + Budgets + Tags + AccessGroups + OIDC claim mapping covers governance without external databases.
3. **No external secret-manager or cloud-moderation sidecars.** Container/systemd environment injection + embedded AES-256-GCM vault + local secret/keyword scanner.
4. **No hand-maintained provider glue or static pricing.** Upstream adapters live in the Rust [`aisdk`](https://crates.io/crates/aisdk) crate; capabilities and pricing are synced live from `models.dev` and OpenRouter.
5. **Strict proxy scope — with actionable migration guidance instead of blind `404`s.** Not an all-in-one SaaS: no bundled RAG, vector stores, OCR/video pipelines, SCIM sync, or fine-tuning orchestrators. If an existing LiteLLM client calls one of those intentionally excluded routes (all **997** LiteLLM routes are tested in CI), QuixiGate returns a fast-fail `400 Bad Request` (`type: "unsupported_litellm_endpoint"`, `x-should-retry: false`) explaining *why* it stays out of the proxy, the native QuixiGate alternative, and step-by-step instructions to implement equivalent functionality cleanly.

## Build Profiles

| Build Profile | Cargo Invocation | Included Surface |
| :--- | :--- | :--- |
| **Full Default** (`ui` + `subscription-oauth`) | `cargo build --release` | All 9 OAuth portals, local runtimes, OpenRouter PKCE/OIDC/Burst, 73 `aisdk` APIs, embedded `/ui` |
| **API & Local Only** | `cargo build --release --no-default-features --features ui` | Local runtimes, OpenRouter, 73 BYOK APIs, embedded `/ui` (no subscription OAuth) |
| **Headless Daemon** | `cargo build --release --no-default-features --features subscription-oauth` | Pure API/CLI binary without the `rust-embed` SPA bundle |

Requires a recent Rust toolchain (edition 2024).

## License & Status

Licensed under the [MIT License](LICENSE).
