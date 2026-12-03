# Ghidra MCP `2026-07-28` Streamable HTTP Plugin for Claude Code

A reverse engineering plugin and **stateless MCP `2026-07-28` Streamable HTTP** server bridging Ghidra's headless analyzer with Claude Code and MCP-compatible clients.

## What's New in v2.0.0 (`2026-07-28` Spec)

- **Stateless Streamable HTTP (`POST /mcp`)**: Implements `server/discover`, `CacheableResult` (`ttlMs` + `cacheScope`), `MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name` / `Mcp-Param-{Name}` (`x-mcp-header` + `=?base64?...?=` decoding), `405` on `GET`/`DELETE`, `Origin` DNS-rebinding protection (`403`), request-scoped SSE with cancel-on-disconnect, and `subscriptions/listen` (`SEP-2575`).
- **Token-Efficient Design**: Consolidates 18 legacy verbose tools into **8 orthogonal model-visible tools** + **2 app-only UI helpers** (`visibility: ["app"]`, zero LLM context cost), using a single stateless `program_id` (`<project>/<program>`), JSON Schema 2020-12 `inputSchema`/`outputSchema`, compact summaries + `structuredContent` + `resource_link`, paginated queries everywhere, and batched annotations (`annotate_program`).
- **MCP Apps (`io.modelcontextprotocol/ui`, `2026-01-26`)**: Three self-contained HTML5 views (`text/html;profile=mcp-app`, strict default-deny CSP, full `postMessage` JSON-RPC bridge):
  - `ui://ghidra/binary-overview.html` — Memory map permission bars, searchable function/symbol/class tables
  - `ui://ghidra/code-viewer.html` — Tabbed Decompiled C (syntax-highlighted), Disassembly, interactive SVG CFG, inline rename/comment bar
  - `ui://ghidra/call-graph.html` — Interactive layered SVG call graph + cross-references table
- **MCP Tasks (`io.modelcontextprotocol/tasks`, `SEP-2663`)**: Async background execution for `analyze_binary`, `emulate_function`, and `search_binary` (`CreateTaskResult`, `tasks/get`, `tasks/update`, `tasks/cancel`, `notifications/tasks` over `subscriptions/listen`).
- **MCP Skills (`io.modelcontextprotocol/skills`, `SEP-2640`)**: `skills/list`, `skills/get`, `resources/directory/read`, and `skill://` sha256-verified manifests serving 4 RE skills (`ghidra-scripting`, `vulnerability-hunting`, `malware-triage`, `binary-patching-emulation`).
- **MCP Events (`io.modelcontextprotocol/events`, `SEP-3415`)**: `events/list`, `events/poll`, `events/stream` (SSE), `events/subscribe` & `events/unsubscribe` (Standard Webhooks HMAC-SHA256 + verification challenge) for 5 domain events (`ghidra.analysis.completed`, `ghidra.program.annotated`, `ghidra.program.patched`, `ghidra.emulation.completed`, `ghidra.task.changed`).
- **MCP Server Card (`SEP-2127`)**: `GET /mcp/server-card` (`application/mcp-server-card+json`, ETag/`304`, CORS) and `GET /.well-known/ai-catalog.json`.
- **MRTR Elicitation (`SEP-2322`)**: Destructive `patch_bytes` returns `resultType: "input_required"` with HMAC-SHA256 `requestState` for user confirmation when the client supports `elicitation.form`.
- **Zero-Auth Local Default (Optional OAuth 2.1)**: Runs unauthenticated on `127.0.0.1:8765` by default (`--auth-mode none`), with optional `--auth-mode bearer` (RFC 9728 Protected Resource Metadata, RFC 8707 audience binding, `401`/`403 insufficient_scope` step-up) available for shared/remote deployments.

## Quick Start

### 1. Requirements

- **Ghidra** 11.0+ (tested with 12.0.2) + **Java** 17+
- **Python** 3.10+

### 2. Install Dependencies

```bash
cd plugins/ghidra/servers/ghidra-mcp
pip install -r requirements.txt
```

### 3. Use with Claude Code (Auto-Managed Lifecycle)

`plugins/ghidra/.mcp.json` uses the bundled `stdio_bridge.py` wrapper, which automatically starts `server.py` on a local loopback port (preferring `127.0.0.1:8765`, falling back to an ephemeral port if busy), proxies MCP JSON-RPC over Streamable HTTP (preserving the full HTTP stack including `/health`, `/mcp/server-card`, and SSE), and shuts `server.py` down cleanly when Claude Code exits:

```bash
claude --plugin-dir ./plugins/ghidra
```

On Windows PowerShell (do not include a trailing `\` inside quotes):

```powershell
claude --plugin-dir "C:\Users\<you>\repos\ai-ghidra-tools\plugins\ghidra"
```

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

### 4. Standalone Streamable HTTP Server (Optional)

You can still run `server.py` directly for remote/shared deployments or direct HTTP MCP clients:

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

To attach the stdio bridge to an already-running HTTP server without spawning a child process, pass `--url http://127.0.0.1:8765/mcp` (or set `GHIDRA_MCP_BRIDGE_URL`).

## HTTP Endpoints

| Method & Path | Purpose |
|---|---|
| `POST /mcp` | MCP `2026-07-28` Streamable HTTP JSON-RPC endpoint (`application/json` & `text/event-stream`) |
| `GET /mcp/server-card` | SEP-2127 Server Card (`application/mcp-server-card+json`, `ETag`, CORS) |
| `GET /.well-known/ai-catalog.json` | Domain-level AI Catalog (`application/ai-catalog+json`) |
| `GET /.well-known/oauth-protected-resource/mcp` | RFC 9728 Protected Resource Metadata (when using optional OAuth) |
| `GET /health` | Server health check |

## Tools (8 Model-Visible + 2 App-Only)

| Tool | Visibility | Description |
|---|---|---|
| `analyze_binary` | model, app | Import/analyze binary -> stateless `program_id`, `dumps_dir`, and `findings_index`. Supports `async_task=true` (Tasks) + Binary Overview App. |
| `inspect_program` | model, app | Paginated `projects`, `functions`, `symbols`, `classes`, `memory_map` (`detail="compact"` default). |
| `inspect_code` | model, app | `decompile`, `disassembly`, `cfg`, or `all` + interactive Code/CFG Studio App. Auto-spills large dumps (`output_mode="auto"`\|`"file"`\|`"inline"`) to `dumps_dir` for grepping. |
| `trace_references` | model, app | `xrefs`, `call_graph`, or `both` + interactive Call Graph Explorer App. |
| `search_binary` | model, app | Paginated `strings`, wildcard `bytes`, or `data` reads (supports `async_task=true`). |
| `annotate_program` | model, app | Batch `rename_symbol`, `add_comment`, and `set_function_signature` in one call. |
| `patch_bytes` | model, app | Destructive byte patch with MRTR `input_required` form confirmation. |
| `emulate_function` | model, app | P-code emulation with initial registers/memory (supports `async_task=true`). |
| `ui_refresh_function` | **app only** | Zero-LLM-token navigation inside MCP App views. |
| `ui_quick_annotate` | **app only** | Direct symbol rename / comment from MCP App views. |

## Resources, Templates & Skills

- **Static Resources**: `ghidra://projects`, `ui://ghidra/binary-overview.html`, `ui://ghidra/code-viewer.html`, `ui://ghidra/call-graph.html`, `skill://<name>/SKILL.md`
- **RFC 6570 Templates**:
  - `ghidra://{project}/{program}/overview`
  - `ghidra://{project}/{program}/memory-map`
  - `ghidra://{project}/{program}/symbols/{type}`
  - `ghidra://{project}/{program}/functions/{target}/decompiled`
  - `ghidra://{project}/{program}/functions/{target}/disassembly`
  - `ghidra://{project}/{program}/functions/{target}/cfg`
- **Skills (`skills/list`, `skills/get`, `resources/directory/read`)**: `ghidra-scripting`, `vulnerability-hunting`, `malware-triage`, `binary-patching-emulation`

## Plugin Config & Environment Variables

Plugin options are declared in `plugins/ghidra/.claude-plugin/plugin.json` (`userConfig`) and can be set via Claude Code `pluginConfigs`, `plugins/ghidra/config.local.json` (gitignored), `GHIDRA_MCP_CONFIG`, environment variables, or `server.py` CLI flags (`--jvm-max-heap`, `--close-programs-on-switch` / `--no-close-programs-on-switch`, `--max-open-programs`, `--data-dir`, `--dump-line-threshold`, `--dump-char-threshold`, `--config`):

| Variable / Config Key | Default | Description |
|---|---|---|
| `GHIDRA_INSTALL` | `~/work/reverse/ghidra_12.0.2_PUBLIC` | Path to Ghidra installation |
| `GHIDRA_WORKSPACE` | `~/.claude/ghidra-workspace` | Persistent project & metadata cache directory |
| `GHIDRA_MCP_DATA_DIR` / `CLAUDE_PLUGIN_DATA` / `data_dir` | `CLAUDE_PLUGIN_DATA` or `<temp>/ghidra-mcp` | Directory for disk-spilled dumps (`dumps/<project>/<program>/`) and split findings (`findings/<project>/<program>/index.md` + `topics/<topic>.md`) |
| `GHIDRA_MCP_DUMP_LINE_THRESHOLD` / `dump_line_threshold` | `60` | Line/instruction threshold above which `inspect_code` (`output_mode="auto"`) writes dumps to disk instead of returning them inline |
| `GHIDRA_MCP_DUMP_CHAR_THRESHOLD` / `dump_char_threshold` | `4096` | Character threshold above which `inspect_code` (`output_mode="auto"`) writes dumps to disk |
| `GHIDRA_MCP_JVM_MAX_HEAP` / `GHIDRA_HEADLESS_MAXMEM` / `jvm_max_heap` | `4G` | JVM heap cap (`-Xmx`) for Ghidra headless runs (accepts `8g`, `6G`, or `-Xmx8g`) |
| `GHIDRA_MCP_CLOSE_PROGRAMS_ON_SWITCH` / `close_programs_on_switch` | `true` | Close/release LRU open programs when switching binaries |
| `GHIDRA_MCP_MAX_OPEN_PROGRAMS` / `max_open_programs` | `1` | Maximum Ghidra programs & concurrent headless JVM slots allowed open at once (`>= 1`) |
| `GHIDRA_MCP_CONFIG` | *(none)* | Optional path to a JSON plugin config file |
| `GHIDRA_MCP_HOST` | `127.0.0.1` | Bind address (loopback recommended) |
| `GHIDRA_MCP_PORT` | `8765` | HTTP port |
| `GHIDRA_MCP_ALLOWED_ORIGINS` | loopback | Comma-separated allowed `Origin` values |
| `GHIDRA_MCP_AUTH_MODE` | `none` | `none` (local default) or `bearer` (optional OAuth 2.1) |

### Disk Dumps & Split Findings Layout

To prevent long reverse-engineering sessions from burning LLM context on huge disassembly dumps or re-reading monolithic findings files, the plugin stores session artifacts under `data_dir` (`CLAUDE_PLUGIN_DATA` if set, otherwise `<system temp>/ghidra-mcp`):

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

## Running Tests

```bash
python -m unittest discover -s plugins/ghidra/tests -p "test_*.py" -v
```

*(Note: `test_ghidra_mcp.py` requires a live Ghidra installation and `/bin/ls`; the protocol/ASGI suites `test_stage1_protocol.py`, `test_stage2_auth_card.py`, `test_stage3_extensions.py`, and `test_mcp_2026_07_28.py` run offline with zero Ghidra dependency.)*
