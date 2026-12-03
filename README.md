# Ghidra MCP `2026-07-28` Plugin & Streamable HTTP Server

A reverse engineering plugin for Claude Code and a stateless **MCP `2026-07-28` Streamable HTTP** server bridging Ghidra's headless analyzer (`analyzeHeadless`) with MCP-compatible clients.

## Overview

- **Stateless Streamable HTTP (`POST /mcp`)**: Built on Starlette/Uvicorn implementing `server/discover`, `CacheableResult` (`ttlMs` + `cacheScope`), SEP-2243 header routing (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `Mcp-Param-{Name}` with `=?base64?...?=` decoding), `405` on `GET`/`DELETE`, `Origin` DNS-rebinding protection (`403`), request-scoped SSE with cancel-on-disconnect, and `subscriptions/listen` (`SEP-2575`).
- **Auto-Managed Lifecycle or Standalone HTTP**: Runs seamlessly inside Claude Code via the bundled `stdio_bridge.py` wrapper (auto-starting and cleanly terminating `server.py` on a local loopback port), or standalone via `server.py` / `uvicorn` for shared or remote deployments.
- **Token-Efficient Tool Surface**: Exposes **8 orthogonal model-visible tools** plus **2 app-only UI helpers** (`visibility: ["app"]`, zero LLM context cost), operating on stateless `program_id` (`<project>/<program>`) handles with JSON Schema 2020-12 `inputSchema`/`outputSchema`, compact summaries + `structuredContent` + `resource_link`, cursor pagination, and batched annotations.
- **Context & Resource Safeguards**: Automatically spills large disassembly, decompilation, and CFG dumps to disk for grepping, organizes analysis notes into split per-topic Markdown files, caps Ghidra JVM heap (`-Xmx`), and manages open Ghidra programs via LRU concurrency limits.
- **Interactive MCP Apps (`io.modelcontextprotocol/ui`, `2026-01-26`)**: Three self-contained HTML5 views with strict default-deny CSP and a `postMessage` JSON-RPC bridge for exploring binaries, code/CFGs, and call graphs.
- **Full Official MCP Extension Suite**: Supports **Tasks** (`SEP-2663`), **Events & Webhooks** (`SEP-3415`), **Skills** (`SEP-2640`), **Subscriptions** (`SEP-2575`), **Server Card & AI Catalog** (`SEP-2127`), **MRTR Elicitation** (`SEP-2322`), and optional **OAuth 2.1 Resource Server** authentication (RFC 9728 / RFC 8707).

---

## Quick Start

### 1. Requirements

- **Ghidra** 11.0+ (tested with 12.0.2) + **Java** 17+
- **Python** 3.10+

### 2. Install Dependencies

```bash
cd plugins/ghidra/servers/ghidra-mcp
pip install -r requirements.txt
```

*(For asymmetric JWKS JWT verification in OAuth bearer mode, optionally install `PyJWT[crypto]>=2.8.0`.)*

### 3. Use with Claude Code (Auto-Managed Lifecycle)

`plugins/ghidra/.mcp.json` launches the bundled `stdio_bridge.py` wrapper, which:
1. Picks an available loopback port (preferring `GHIDRA_MCP_PORT` / `8765`, falling back to an ephemeral port so multiple sessions never collide) and spawns `server.py`.
2. Polls `GET /health` until the HTTP server is ready.
3. Translates stdio MCP JSON-RPC frames to spec-compliant MCP `2026-07-28` Streamable HTTP requests while preserving the full HTTP stack (`/health`, `/mcp/server-card`, SSE, etc.).
4. Shuts down `server.py` cleanly when Claude Code exits so Ghidra processes and background tasks are released.

Launch Claude Code with the plugin directory:

```bash
claude --plugin-dir ./plugins/ghidra
```

On Windows PowerShell (omit any trailing `\` inside quotes):

```powershell
claude --plugin-dir "C:\Users\<you>\repos\ai-ghidra-tools\plugins\ghidra"
```

Default `plugins/ghidra/.mcp.json`:

```json
{
  "mcpServers": {
    "ghidra-mcp": {
      "type": "stdio",
      "command": "python",
      "args": [
        "${CLAUDE_PLUGIN_ROOT}/servers/ghidra-mcp/stdio_bridge.py"
      ]
    }
  }
}
```

To attach `stdio_bridge.py` to an already-running HTTP server without spawning a child process, pass `--url http://127.0.0.1:8765/mcp` (or set `GHIDRA_MCP_BRIDGE_URL`).

### 4. Standalone Streamable HTTP Server

Run `server.py` directly for remote/shared deployments or direct Streamable HTTP MCP clients:

```bash
export GHIDRA_INSTALL=~/ghidra_12.0.2_PUBLIC
python plugins/ghidra/servers/ghidra-mcp/server.py --host 127.0.0.1 --port 8765
```

Or via `uvicorn`:

```bash
uvicorn server:app --app-dir plugins/ghidra/servers/ghidra-mcp --host 127.0.0.1 --port 8765
```

Direct HTTP client configuration:

```json
{
  "mcpServers": {
    "ghidra-mcp": {
      "type": "http",
      "url": "http://127.0.0.1:8765/mcp"
    }
  }
}
```

---

## Claude Code Plugin Features

In addition to the MCP server, `plugins/ghidra` bundles Claude Code workflows tuned for context-efficient reverse engineering:

- **Slash Commands**:
  - `/ghidra-analyze <binary_path> [default|minimal]` — Imports and analyzes a binary, inspects its memory map (flagging RWX sections), imports, compact function catalog, and strings, and initializes `dumps_dir` and `findings_index`.
  - `/ghidra-decompile <target> <program_id> [decompile|disassembly|cfg|all] [auto|file|inline]` — Decompiles or disassembles a target function/address, spilling large dumps to disk for targeted `Grep`/`Read` inspection, with optional caller/callee and xref tracing.
- **Autonomous Agent (`reverse-engineer`)**: A dedicated specialist agent for binary analysis, malware triage, and vulnerability hunting that follows sink-to-source triage, disk-spilled dump grepping, split per-topic findings, and batched program annotations.
- **RE Skills (`plugins/ghidra/skills/`)**: Exposed both to Claude Code and via MCP Skills (`SEP-2640`):
  - `ghidra-scripting` (with `references/api-cheatsheet.md`)
  - `vulnerability-hunting`
  - `malware-triage`
  - `binary-patching-emulation`

---

## MCP Tools (8 Model-Visible + 2 App-Only)

All tools operate on the stateless `program_id` handle (`<project>/<program>`) returned by `analyze_binary`:

| Tool | Visibility | Description |
|---|---|---|
| `analyze_binary` | model, app | Import and analyze a binary (`analysis_mode="default"` \| `"minimal"`), returning stateless `program_id`, `dumps_dir`, `findings_dir`, and `findings_index`. Supports `async_task=true` (Tasks) and renders the Binary Overview MCP App. |
| `inspect_program` | model, app | Paginated catalog views: `projects`, `functions`, `symbols` (imports/exports/all), `classes`, and `memory_map` (`detail="compact"` default). |
| `inspect_code` | model, app | Inspect `decompile`, `disassembly`, `cfg`, or `all` for a function or address. Supports `output_mode="auto"` \| `"file"` \| `"inline"` to auto-spill large dumps to `dumps_dir` and renders the Code Studio MCP App. |
| `trace_references` | model, app | Inspect `xrefs`, `call_graph`, or `both` with configurable depth and renders the Call Graph Explorer MCP App. |
| `search_binary` | model, app | Paginated `strings` search, wildcard `bytes` pattern search, or `data` reads at an address (supports `async_task=true`). |
| `annotate_program` | model, app | Batch `rename_symbol`, `add_comment`, and `set_function_signature` operations in a single tool call. |
| `patch_bytes` | model, app | Destructive byte patching with MRTR (`SEP-2322`) `resultType: "input_required"` form confirmation (HMAC-SHA256 `requestState`) when the client supports `elicitation.form`. |
| `emulate_function` | model, app | P-code emulation with custom initial registers and memory (supports `async_task=true`). |
| `ui_refresh_function` | **app only** | Zero-LLM-token function navigation triggered directly from MCP App views. |
| `ui_quick_annotate` | **app only** | Direct inline symbol rename and commenting triggered from MCP App views. |

---

## Interactive MCP Apps (`io.modelcontextprotocol/ui`)

The server provides three self-contained HTML5 views (`text/html;profile=mcp-app`, strict default-deny CSP, `2026-01-26` `postMessage` JSON-RPC bridge):

- **`ui://ghidra/binary-overview.html`** — Memory map permission bars (highlighting RWX/executable regions) plus searchable function, symbol, and class tables.
- **`ui://ghidra/code-viewer.html`** — Tabbed Code Studio featuring syntax-highlighted Decompiled C, Disassembly, interactive SVG Control Flow Graph (CFG), and an inline rename/comment bar.
- **`ui://ghidra/call-graph.html`** — Interactive layered SVG call graph with cross-references inspection.

---

## Resources, Templates & Prompts

### Static Resources
- `ghidra://projects` — Cached projects and analyzed programs in the workspace
- `ui://ghidra/binary-overview.html`, `ui://ghidra/code-viewer.html`, `ui://ghidra/call-graph.html` — MCP App HTML views
- `skill://<name>/SKILL.md` — SHA-256-verified skill documents

### RFC 6570 Resource Templates
- `ghidra://{project}/{program}/overview`
- `ghidra://{project}/{program}/memory-map`
- `ghidra://{project}/{program}/symbols/{type}`
- `ghidra://{project}/{program}/functions/{target}/decompiled`
- `ghidra://{project}/{program}/functions/{target}/disassembly`
- `ghidra://{project}/{program}/functions/{target}/cfg`

### Curated MCP Prompts & Completions
- `analyze-binary` (`binary_path`, `analysis_mode`)
- `decompile-and-explain` (`program_id`, `target`)
- `hunt-vulnerabilities` (`program_id`, `focus`)
- `triage-malware` (`binary_path`)
- Supports `completion/complete` for prompt arguments and resource template parameters.

---

## Official MCP Extensions

- **Tasks (`io.modelcontextprotocol/tasks`, `SEP-2663`)**: Long-running operations (`analyze_binary`, `emulate_function`, `search_binary`) can return a `CreateTaskResult` and be monitored or cancelled via `tasks/get`, `tasks/update`, `tasks/cancel`, and `notifications/tasks` over `subscriptions/listen`.
- **Events & Webhooks (`io.modelcontextprotocol/events`, `SEP-3415`)**: Supports `events/list`, `events/poll`, `events/stream` (SSE), and Standard Webhooks HMAC-SHA256 `events/subscribe` / `events/unsubscribe` (with verification challenge) across 5 Ghidra domain events:
  - `ghidra.analysis.completed`
  - `ghidra.program.annotated`
  - `ghidra.program.patched`
  - `ghidra.emulation.completed`
  - `ghidra.task.changed`
- **Skills (`io.modelcontextprotocol/skills`, `SEP-2640`)**: Implements `skills/list`, `skills/get`, and `resources/directory/read` with SHA-256 manifests for all skills under `plugins/ghidra/skills/`.
- **Subscriptions (`SEP-2575`)**: `subscriptions/listen` SSE hub with mandatory `notifications/subscriptions/acknowledged`, resource/task/event notifications, and keep-alive frames.
- **Server Card & AI Catalog (`SEP-2127`)**: `GET /mcp/server-card` (`application/mcp-server-card+json`, ETag/`304`, CORS, Draft 2020-12 compliant) and `GET /.well-known/ai-catalog.json`.

---

## HTTP Endpoints

| Method & Path | Purpose |
|---|---|
| `POST /mcp` | MCP `2026-07-28` Streamable HTTP JSON-RPC endpoint (`application/json` & `text/event-stream`) |
| `GET /mcp/server-card` | SEP-2127 Server Card (`application/mcp-server-card+json`, `ETag`, CORS; supports `OPTIONS`) |
| `GET /.well-known/ai-catalog.json` | Domain-level AI Catalog (`application/ai-catalog+json`) |
| `GET /.well-known/oauth-protected-resource` | RFC 9728 Protected Resource Metadata (also served at `/.well-known/oauth-protected-resource/mcp`) |
| `GET /.well-known/oauth-authorization-server` | Optional dev RFC 8414 AS metadata (enabled via `--dev-oauth-metadata` / `GHIDRA_MCP_DEV_OAUTH_METADATA=true`) |
| `GET /health` | Server health, runtime status, open program count, and active resource configuration |

---

## Configuration & Resource Controls

Plugin options are declared in `plugins/ghidra/.claude-plugin/plugin.json` (`userConfig`) and can be configured via Claude Code `pluginConfigs`, `plugins/ghidra/config.local.json` (gitignored), `GHIDRA_MCP_CONFIG`, environment variables, or `server.py` CLI flags.

### Core, Storage & Resource Options

| Environment Variable / Config Key | CLI Flag | Default | Description |
|---|---|---|---|
| `GHIDRA_INSTALL` / `CLAUDE_PLUGIN_OPTION_GHIDRA_INSTALL` / `ghidra_install` | `--ghidra-install` | `~/work/reverse/ghidra_12.0.2_PUBLIC` | Path to Ghidra installation containing `support/analyzeHeadless[.bat]`. Precedence between `GHIDRA_INSTALL` and `userConfig` (`ghidra_install`) is controlled by `prefer_env_ghidra_install` (`--ghidra-install` always overrides both). |
| `GHIDRA_MCP_PREFER_ENV_GHIDRA_INSTALL` / `prefer_env_ghidra_install` | `--[no-]prefer-env-ghidra-install` | `true` | When `true` (default), a non-empty `GHIDRA_INSTALL` env var takes precedence over `ghidra_install` in `userConfig`/plugin config. Set to `false` to make `userConfig` authoritative (falling back to `GHIDRA_INSTALL` when `ghidra_install` is empty). |
| `GHIDRA_WORKSPACE` | — | `~/.claude/ghidra-workspace` | Persistent Ghidra project & metadata cache directory |
| `GHIDRA_SERVER_URL` / `ghidra_server_url` | `--ghidra-server-url` | *(none)* | Optional Ghidra Server repository URL (`ghidra://<host>[:<port>]/<repo>[/<folder>]`) for collaborative shared projects. Leave empty for local `.gpr` projects. |
| `GHIDRA_SERVER_USER` / `ghidra_server_user` | `--ghidra-server-user` | *(none)* | Optional Ghidra Server userID passed via `-connect <userID>` (requires Ghidra Server `-u`) |
| `GHIDRA_SERVER_KEYSTORE` / `ghidra_server_keystore` | `--ghidra-server-keystore` | *(none)* | Path to a passwordless PKI keystore or PEM-format RSA SSH private key (`-keystore`) for non-interactive headless auth |
| `GHIDRA_SERVER_COMMIT_PREFIX` | `--ghidra-server-commit-prefix` | `ghidra-mcp` | Prefix used in `-commit` messages for mutating operations on shared repositories |
| `GHIDRA_SERVER_MAP_OAUTH_USER` | `--[no-]ghidra-server-map-oauth-user` | `false` | When using `--auth-mode bearer`, map each authenticated OAuth principal `sub` to `-connect <userID>` for per-user Ghidra Server attribution & RBAC |
| `GHIDRA_MCP_CONFIG` | `--config` | *(none)* | Path to a JSON plugin config file |
| `GHIDRA_MCP_DATA_DIR` / `CLAUDE_PLUGIN_DATA` / `data_dir` | `--data-dir` | `CLAUDE_PLUGIN_DATA` or `<temp>/ghidra-mcp` | Root directory for disk-spilled dumps and split findings |
| `GHIDRA_MCP_DUMP_LINE_THRESHOLD` / `dump_line_threshold` | `--dump-line-threshold` | `60` | Line/instruction threshold above which `inspect_code` (`output_mode="auto"`) writes dumps to disk |
| `GHIDRA_MCP_DUMP_CHAR_THRESHOLD` / `dump_char_threshold` | `--dump-char-threshold` | `4096` | Character threshold above which `inspect_code` (`output_mode="auto"`) writes dumps to disk |
| `GHIDRA_MCP_JVM_MAX_HEAP` / `GHIDRA_HEADLESS_MAXMEM` / `jvm_max_heap` | `--jvm-max-heap` | `4G` | JVM heap cap (`-Xmx`) for Ghidra headless runs (accepts `8g`, `6G`, or `-Xmx8g`) |
| `GHIDRA_MCP_CLOSE_PROGRAMS_ON_SWITCH` / `close_programs_on_switch` | `--[no-]close-programs-on-switch` | `true` | Close/release LRU open programs when switching binaries |
| `GHIDRA_MCP_MAX_OPEN_PROGRAMS` / `max_open_programs` | `--max-open-programs` | `1` | Maximum Ghidra programs and concurrent headless JVM slots allowed open at once (`>= 1`) |

### Server, Network & Authentication Options

| Environment Variable | CLI Flag | Default | Description |
|---|---|---|---|
| `GHIDRA_MCP_HOST` | `--host` | `127.0.0.1` | Bind address (loopback recommended for local use) |
| `GHIDRA_MCP_PORT` | `--port` | `8765` | HTTP port |
| `GHIDRA_MCP_PATH` | — | `/mcp` | Streamable HTTP endpoint mount path |
| `GHIDRA_MCP_PUBLIC_URL` | — | *(request origin)* | Public canonical base URL for Server Card & OAuth audience validation |
| `GHIDRA_MCP_ALLOWED_ORIGINS` | — | loopback | Comma-separated allowed `Origin` header values (DNS-rebinding protection) |
| `GHIDRA_MCP_AUTH_MODE` | `--auth-mode` | `none` | `none` (zero-auth local default) or `bearer` (OAuth 2.1 Resource Server) |
| `GHIDRA_MCP_AUTH_SERVERS` | — | *(none)* | Comma-separated OAuth 2.1 authorization server URLs (RFC 9728) |
| `GHIDRA_MCP_JWT_SECRET` / `GHIDRA_MCP_JWKS_URL` / `GHIDRA_MCP_INTROSPECTION_URL` | — | *(none)* | Token validation backends for `bearer` mode (`GHIDRA_MCP_TOKENS` also supported for static dev tokens) |
| `GHIDRA_MCP_DEV_OAUTH_METADATA` | `--dev-oauth-metadata` | `false` | Expose local RFC 8414 AS metadata (PKCE S256, CIMD, `client_credentials`, Enterprise Managed Auth `id-jag`) |
| `GHIDRA_MCP_ALLOW_LOCAL_WEBHOOKS` | — | `false` | Allow webhook deliveries to loopback/private addresses (for local testing) |
| `GHIDRA_MCP_ALLOW_CLIENT_PATHS` | `--allow-client-paths` | `false` | Opt-in (loopback-only): allow clients to override Ghidra install/workspace per request via `X-Ghidra-Install` / `X-Ghidra-Workspace` headers using a server-side bridge pool |
| `GHIDRA_MCP_BRIDGE_URL` | `--url` *(bridge)* | *(none)* | Attach `stdio_bridge.py` to an existing HTTP server instead of spawning one |
| `GHIDRA_MCP_FORWARD_CLIENT_PATHS` | `--forward-env-paths` / `--ghidra-install` / `--ghidra-workspace` *(bridge)* | `false` | Forward per-session Ghidra install/workspace paths from `stdio_bridge.py` (`X-Ghidra-Install` / `X-Ghidra-Workspace` in `--url` mode, or child env in managed mode) |

### Disk Dumps & Split Findings Layout

To prevent long reverse-engineering sessions from exhausting LLM context on large disassembly dumps or monolithic notes files, session artifacts are stored under `data_dir` (`CLAUDE_PLUGIN_DATA` if set, otherwise `<system temp>/ghidra-mcp`):

```text
<data_dir>/
  dumps/<project>/<program>/
    <target>.asm          # Disassembly dumps (greppable)
    <target>.c            # Large decompiled C dumps
    <target>.cfg.json     # Large CFG dumps
  findings/<project>/<program>/
    index.md              # Compact table of contents & confirmed findings summary (< 4 KB)
    topics/
      <topic>.md          # Focused per-topic notes (e.g. attack-surface.md, crypto.md, iocs.md)
```

---

## Collaborative Multiplayer (Ghidra Server `ghidra://` Shared Projects)

To share binaries across multiple AI sessions, teammates, and live Ghidra GUI analysts without local `.gpr` file-lock contention, point the server at an existing **Ghidra Server** repository (default port `13100`):

```bash
python plugins/ghidra/servers/ghidra-mcp/server.py \
  --host 127.0.0.1 --port 8765 \
  --ghidra-server-url ghidra://re-server.internal:13100/team_repo \
  --ghidra-server-user alice \
  --ghidra-server-keystore /path/to/alice_rsa_pem.key \
  --max-open-programs 4
```

How shared project mode behaves:
- **Concurrent read-only inspection**: Read-only tools (`inspect_program`, `inspect_code`, `trace_references`, `search_binary`, `emulate_function`) run with `-readOnly` and execute concurrently up to `max_open_programs` without local `.gpr` lock contention.
- **Versioned commits on writes**: Mutating tools (`analyze_binary`, `annotate_program`, `patch_bytes`) omit `-readOnly` and pass `-commit "<prefix> (<user>): <action>"`, creating versioned commits visible immediately to human analysts in Ghidra GUI.
- **Repository & folder mapping**: Opening an existing program at the repository root uses `<repo>/<program>` (e.g., `team_repo/httpd`); custom `project_name` or hashed imports target subfolders (`ghidra://.../team_repo/<project_name>`).
- **Non-interactive auth requirements**: Ghidra headless batch mode requires a **passwordless PEM RSA SSH key** (`ssh-keygen -b 2048 -t rsa -m pem`, not OpenSSH format), a **passwordless PKI keystore**, or anonymous read-only access. Using `-connect <userID>` (or `--ghidra-server-map-oauth-user` with OAuth 2.1) requires the Ghidra Server to be started with `-u`.

---

## Authentication & Security

- **Local Default (`--auth-mode none`)**: Runs unauthenticated on `127.0.0.1:8765` with `Origin` header DNS-rebinding protection enabled by default.
- **OAuth 2.1 Resource Server (`--auth-mode bearer`)**: For shared or remote deployments, enforces bearer token validation with RFC 8707 audience/resource binding, RFC 9728 Protected Resource Metadata discovery, and `401` / `403 insufficient_scope` `WWW-Authenticate` step-up challenges across a hierarchical scope model:
  - `ghidra:read` — Read-only inspection, resources, prompts, skills
  - `ghidra:analyze` — Binary import, headless analysis, emulation (implies `ghidra:read`)
  - `ghidra:write` — Annotations and byte patching (implies `ghidra:analyze`, `ghidra:read`)
  - `ghidra:events` — Event polling, streaming, and webhook subscriptions (implies `ghidra:read`)
  - `ghidra:admin` — Full access across all scopes

---

## Project Structure

```text
.claude-plugin/marketplace.json          # Claude Code plugin marketplace manifest
plugins/ghidra/
  .claude-plugin/plugin.json             # Plugin manifest & userConfig declarations
  .mcp.json                              # Managed stdio_bridge.py MCP configuration
  agents/reverse-engineer.md             # Autonomous reverse-engineering agent
  commands/                              # /ghidra-analyze and /ghidra-decompile commands
  ghidra_scripts/                        # Headless Ghidra Python scripts invoked by GhidraBridge
  skills/                                # SEP-2640 RE playbooks & Ghidra API cheatsheet
  servers/ghidra-mcp/
    server.py                            # Starlette ASGI Streamable HTTP server & CLI entry point
    stdio_bridge.py                      # Auto-managed stdio-to-Streamable-HTTP bridge
    config.py                            # Config loading, env/CLI precedence, path & resource settings
    protocol.py                          # MCP 2026-07-28 envelopes, SEP-2243 headers, cursors, MRTR state
    ghidra_bridge.py                     # Async cancellable Ghidra headless runner & LRU lifecycle manager
    tools.py                             # 8 consolidated model tools + 2 app-only UI helpers
    resources.py                         # ghidra:// resources, RFC 6570 templates, prompts, completions
    apps/                                # Interactive HTML5 MCP Apps (binary overview, code viewer, call graph)
    auth.py                              # OAuth 2.1 Resource Server & Origin validation
    server_card.py                       # SEP-2127 Server Card & AI Catalog serializers
    tasks.py                             # SEP-2663 async task manager
    events.py                            # SEP-3415 event bus & Standard Webhooks delivery
    skills.py                            # SEP-2640 skill registry & SHA-256 manifests
    subscriptions.py                     # SEP-2575 SSE subscription hub
  tests/                                 # Offline protocol/ASGI/unit test suites + live Ghidra test
```

---

## Running Tests

Run the offline protocol, ASGI, bridge, resource-config, and dump/findings test suites (no Ghidra installation required):

```bash
python -m unittest discover -s plugins/ghidra/tests -p "test_*.py" -v
```

Test suites included under `plugins/ghidra/tests/`:
- `test_stage1_protocol.py` — MCP `2026-07-28` envelopes, SEP-2243 headers, cursors, MRTR state, bridge helpers
- `test_stage2_auth_card.py` — OAuth 2.1 Resource Server, `Origin` protection, SEP-2127 Server Card & AI Catalog
- `test_stage3_extensions.py` — Tasks, Events/Webhooks, Skills manifests, and Subscriptions SSE hub
- `test_mcp_2026_07_28.py` — End-to-end Starlette ASGI Streamable HTTP integration tests
- `test_stdio_bridge.py` — Stdio-to-Streamable-HTTP bridge lifecycle and protocol translation
- `test_resource_config.py` — Config precedence, JVM heap, and LRU program concurrency limits
- `test_shared_projects.py` — Ghidra Server (`ghidra://`) URL validation, `-readOnly`/`-commit` commands, concurrent readers, and OAuth user mapping
- `test_dump_and_findings.py` — Auto-spill dump thresholds and split findings layout
- `test_ghidra_mcp.py` — Live end-to-end Ghidra integration test (requires a local Ghidra installation and `/bin/ls`)
