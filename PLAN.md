# Implementation Plan: Ghidra MCP `2026-07-28` Streamable HTTP Server

Upgrade `./ai-ghidra-tools` from a legacy stdio MCP server (18 verbose tools) to a spec-compliant, stateless **MCP `2026-07-28` Streamable HTTP** server with token-efficient consolidated tools and full official extension support.

## Stages

- [x] **Stage 1: Core MCP `2026-07-28` Protocol & Async Ghidra Bridge**
  - Add `config.py`, `protocol.py`, `__init__.py`, updated `requirements.txt`, and upgrade `ghidra_bridge.py` with async cancellable subprocesses, cross-platform `analyzeHeadless[.bat]` detection, stateless `program_id` handles (`<project>/<program>`), and workspace metadata caching.
  - Implement strict `2026-07-28` request envelope validation (`_meta` protocolVersion/clientCapabilities), `MCP-Protocol-Version`/`Mcp-Method`/`Mcp-Name`/`Mcp-Param-{Name}` (with `=?base64?...?=` decoding), error codes (`-32020`/`-32021`/`-32022`), opaque pagination cursors, and HMAC-SHA256 MRTR `requestState`.
  - Build (`py_compile`) & unit test Stage 1 (`tests/test_stage1_protocol.py`), then commit.

- [x] **Stage 2: OAuth 2.1 Authorization & MCP Server Card (`SEP-2127`)**
  - Add `auth.py` (OAuth 2.1 Resource Server, RFC 9728 Protected Resource Metadata, RFC 8707 audience binding, `401`/`403 insufficient_scope` `WWW-Authenticate` challenges, scope hierarchy, `Origin` DNS-rebinding protection, optional dev RFC 8414 AS metadata advertising PKCE S256, CIMD, `client_credentials`, and `id-jag`).
  - Add `server_card.py` (`GET /mcp/server-card` with `application/mcp-server-card+json`, ETag/`304`, required CORS, Draft 2020-12 schema compliance, and `GET /.well-known/ai-catalog.json`).
  - Build (`py_compile`) & unit test Stage 2 (`tests/test_stage2_auth_card.py`), then commit.

- [ ] **Stage 3: Official Extensions — Tasks (`SEP-2663`), Events (`SEP-3415`), Skills (`SEP-2640`), & Subscriptions (`SEP-2575`)**
  - Add `tasks.py` (`io.modelcontextprotocol/tasks`: `CreateTaskResult`, `tasks/get`, `tasks/update`, `tasks/cancel`, `-32021`, `isError` -> `completed`).
  - Add `events.py` (`io.modelcontextprotocol/events`: 5 Ghidra EventTypes, `events/list`, `events/poll`, `events/stream`, `events/subscribe` with Standard Webhooks HMAC-SHA256 & verification challenge, `events/unsubscribe`, `-32023..-32027`).
  - Add `skills.py` (`io.modelcontextprotocol/skills`: `skills/list`, `skills/get`, `resources/directory/read`, `skill://` sha256 manifests) and author 4 SEP-2640 skills under `plugins/ghidra/skills/`.
  - Add `subscriptions.py` (`subscriptions/listen` SSE stream with `notifications/subscriptions/acknowledged`, `taskIds`, `resourceSubscriptions`, `eventsListChanged`, keep-alives).
  - Build (`py_compile`) & unit test Stage 3 (`tests/test_stage3_extensions.py`), then commit.

- [ ] **Stage 4: MCP Apps (`io.modelcontextprotocol/ui`), Consolidated Token-Efficient Tools, Resources, Prompts & Streamable HTTP ASGI Server**
  - Add `apps/` (`ui://ghidra/binary-overview.html`, `ui://ghidra/code-viewer.html`, `ui://ghidra/call-graph.html` with `text/html;profile=mcp-app`, strict CSP, and `2026-01-26` `postMessage` JSON-RPC bridge).
  - Add `tools.py` (8 model-visible consolidated tools + 2 `visibility: ["app"]` UI helper tools, JSON Schema 2020-12 `inputSchema`/`outputSchema`, `x-mcp-header`, compact text + `structuredContent` + `resource_link`, batch `annotate_program`, MRTR form elicitation on `patch_bytes`, async Tasks).
  - Add `resources.py` (`ghidra://` resources & RFC 6570 templates, curated RE prompts, `completion/complete`, `ui://` & `skill://` reads).
  - Rewrite `server.py` as Starlette Streamable HTTP ASGI server (`POST /mcp`, `405` on `GET`/`DELETE`, request-scoped SSE with cancel-on-disconnect, all well-known & card routes, CLI runner).
  - Build (`py_compile`) & run full end-to-end ASGI integration tests (`tests/test_mcp_2026_07_28.py`), then commit.

- [ ] **Stage 5: Plugin Manifests, `.mcp.json`, Agents, Commands, README & Final Verification**
  - Update `.claude-plugin/marketplace.json`, `plugins/ghidra/.claude-plugin/plugin.json`, `plugins/ghidra/.mcp.json` (Streamable HTTP URL), `plugins/ghidra/agents/reverse-engineer.md`, `plugins/ghidra/commands/analyze.md`, `plugins/ghidra/commands/decompile.md`, and `README.md`.
  - Run full compile + complete test suite verification across all stages, verify clean git status, and commit.
