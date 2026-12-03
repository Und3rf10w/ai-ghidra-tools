"""
MCP App UI (`ui://ghidra/call-graph.html`) for call graph exploration and
cross-reference analysis (`trace_references`: `xrefs`, `call_graph`, or `both`).

Self-contained HTML5/CSS/JS/SVG application implementing the MCP Apps
`io.modelcontextprotocol/ui` (Stable `2026-01-26`) specification with zero
external dependencies.
"""

from __future__ import annotations

UI_CALL_GRAPH_HTML: str = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Ghidra Call Graph &amp; Xrefs</title>
<style>
  :root {
    --bg-primary: var(--color-background-primary, #ffffff);
    --bg-secondary: var(--color-background-secondary, #f6f8fa);
    --bg-tertiary: var(--color-background-tertiary, #eef1f5);
    --text-primary: var(--color-text-primary, #1f2328);
    --text-secondary: var(--color-text-secondary, #59636e);
    --text-muted: var(--color-text-tertiary, #6e7781);
    --border-primary: var(--color-border-primary, #d0d7de);
    --border-secondary: var(--color-border-secondary, #e5e9ee);
    --accent: var(--color-text-info, #0969da);
    --accent-bg: var(--color-background-info, rgba(9, 105, 218, 0.1));
    --ok: #1a7f37;
    --ok-bg: rgba(26, 127, 55, 0.12);
    --warn: #b45309;
    --warn-bg: rgba(217, 119, 6, 0.15);
    --danger: #cf222e;
    --danger-bg: rgba(207, 34, 46, 0.14);
    --purple: #8250df;
    --purple-bg: rgba(130, 80, 223, 0.12);
    --teal: #0f766e;
    --teal-bg: rgba(15, 118, 110, 0.12);
    --radius-sm: var(--border-radius-sm, 5px);
    --radius-md: var(--border-radius-md, 8px);
    --font-ui: var(--font-sans, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif);
    --font-code: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace);
    --safe-top: 0px;
    --safe-right: 0px;
    --safe-bottom: 0px;
    --safe-left: 0px;
    color-scheme: light;
  }

  @media (prefers-color-scheme: dark) {
    :root:not([data-theme="light"]) {
      --bg-primary: var(--color-background-primary, #0d1117);
      --bg-secondary: var(--color-background-secondary, #161b22);
      --bg-tertiary: var(--color-background-tertiary, #21262d);
      --text-primary: var(--color-text-primary, #e6edf3);
      --text-secondary: var(--color-text-secondary, #9198a1);
      --text-muted: var(--color-text-tertiary, #7d8590);
      --border-primary: var(--color-border-primary, #30363d);
      --border-secondary: var(--color-border-secondary, #21262d);
      --accent: var(--color-text-info, #58a6ff);
      --accent-bg: var(--color-background-info, rgba(88, 166, 255, 0.14));
      --ok: #3fb950;
      --ok-bg: rgba(63, 185, 80, 0.15);
      --warn: #f59e0b;
      --warn-bg: rgba(245, 158, 11, 0.18);
      --danger: #f85149;
      --danger-bg: rgba(248, 81, 73, 0.18);
      --purple: #bc8cff;
      --purple-bg: rgba(188, 140, 255, 0.16);
      --teal: #2dd4bf;
      --teal-bg: rgba(45, 212, 191, 0.14);
      color-scheme: dark;
    }
  }

  :root[data-theme="dark"] {
    --bg-primary: var(--color-background-primary, #0d1117);
    --bg-secondary: var(--color-background-secondary, #161b22);
    --bg-tertiary: var(--color-background-tertiary, #21262d);
    --text-primary: var(--color-text-primary, #e6edf3);
    --text-secondary: var(--color-text-secondary, #9198a1);
    --text-muted: var(--color-text-tertiary, #7d8590);
    --border-primary: var(--color-border-primary, #30363d);
    --border-secondary: var(--color-border-secondary, #21262d);
    --accent: var(--color-text-info, #58a6ff);
    --accent-bg: var(--color-background-info, rgba(88, 166, 255, 0.14));
    --ok: #3fb950;
    --ok-bg: rgba(63, 185, 80, 0.15);
    --warn: #f59e0b;
    --warn-bg: rgba(245, 158, 11, 0.18);
    --danger: #f85149;
    --danger-bg: rgba(248, 81, 73, 0.18);
    --purple: #bc8cff;
    --purple-bg: rgba(188, 140, 255, 0.16);
    --teal: #2dd4bf;
    --teal-bg: rgba(45, 212, 191, 0.14);
    color-scheme: dark;
  }

  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    background: var(--bg-primary);
    color: var(--text-primary);
    font-family: var(--font-ui);
    font-size: 13px;
    line-height: 1.45;
  }

  .app-shell {
    padding: calc(10px + var(--safe-top)) calc(12px + var(--safe-right)) calc(12px + var(--safe-bottom)) calc(12px + var(--safe-left));
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  :root[data-display-mode="fullscreen"] .app-shell { min-height: 100vh; }

  .header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding-bottom: 8px;
    border-bottom: 1px solid var(--border-primary);
  }
  .header-main { min-width: 0; flex: 1 1 240px; }
  .title-row { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; }
  .title { font-family: var(--font-code); font-size: 14.5px; font-weight: 700; margin: 0; word-break: break-all; }
  .subtitle {
    font-family: var(--font-code);
    font-size: 11px;
    color: var(--text-secondary);
    margin-top: 3px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .header-actions { display: flex; align-items: center; gap: 5px; flex-wrap: wrap; }

  .btn {
    appearance: none;
    border: 1px solid var(--border-primary);
    background: var(--bg-secondary);
    color: var(--text-primary);
    font-family: var(--font-ui);
    font-size: 11.5px;
    font-weight: 500;
    padding: 4px 9px;
    border-radius: var(--radius-sm);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    white-space: nowrap;
  }
  .btn:hover { background: var(--bg-tertiary); border-color: var(--accent); }
  .btn:disabled { opacity: 0.45; cursor: not-allowed; }
  .btn-primary { background: var(--accent-bg); border-color: var(--accent); color: var(--accent); font-weight: 600; }
  .btn-sm { padding: 2px 7px; font-size: 11px; }

  .badge {
    display: inline-flex;
    align-items: center;
    padding: 1px 7px;
    border-radius: 999px;
    font-family: var(--font-code);
    font-size: 10.5px;
    font-weight: 600;
    background: var(--bg-tertiary);
    color: var(--text-secondary);
    border: 1px solid var(--border-primary);
    white-space: nowrap;
  }
  .badge-info { background: var(--accent-bg); color: var(--accent); border-color: rgba(9,105,218,0.28); }
  .badge-ok { background: var(--ok-bg); color: var(--ok); border-color: rgba(26,127,55,0.28); }
  .badge-warn { background: var(--warn-bg); color: var(--warn); border-color: rgba(217,119,6,0.35); }
  .badge-danger { background: var(--danger-bg); color: var(--danger); border-color: rgba(207,34,46,0.38); }
  .badge-purple { background: var(--purple-bg); color: var(--purple); border-color: rgba(130,80,223,0.32); }
  .badge-teal { background: var(--teal-bg); color: var(--teal); border-color: rgba(15,118,110,0.32); }

  .card {
    background: var(--bg-secondary);
    border: 1px solid var(--border-primary);
    border-radius: var(--radius-md);
    overflow: hidden;
  }
  .card-head {
    padding: 7px 10px;
    border-bottom: 1px solid var(--border-secondary);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    font-size: 12px;
    font-weight: 650;
  }

  .graph-stage {
    position: relative;
    height: 330px;
    background: var(--bg-primary);
    overflow: hidden;
    cursor: grab;
    user-select: none;
  }
  :root[data-display-mode="fullscreen"] .graph-stage { height: 48vh; }
  .graph-stage:active { cursor: grabbing; }
  .graph-svg { width: 100%; height: 100%; display: block; }

  .graph-hint {
    padding: 5px 10px;
    font-size: 11px;
    color: var(--text-muted);
    background: var(--bg-secondary);
    border-top: 1px solid var(--border-secondary);
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
  }

  .legend { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; font-size: 11px; color: var(--text-secondary); }
  .legend span { display: inline-flex; align-items: center; gap: 4px; }
  .dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; }

  .toolbar {
    padding: 8px 10px;
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    border-bottom: 1px solid var(--border-secondary);
  }
  .search-input {
    flex: 1 1 180px;
    min-width: 140px;
    padding: 4px 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-primary);
    background: var(--bg-primary);
    color: var(--text-primary);
    font-size: 12px;
  }
  .search-input:focus { outline: 2px solid var(--accent-bg); border-color: var(--accent); }

  .pills { display: flex; gap: 4px; flex-wrap: wrap; }
  .pill {
    appearance: none;
    border: 1px solid var(--border-primary);
    background: var(--bg-primary);
    color: var(--text-secondary);
    font-size: 11px;
    font-weight: 600;
    padding: 2px 8px;
    border-radius: 999px;
    cursor: pointer;
  }
  .pill.active { background: var(--accent-bg); color: var(--accent); border-color: var(--accent); }

  .table-wrap {
    overflow-x: auto;
    max-height: 300px;
    overflow-y: auto;
    background: var(--bg-primary);
  }
  :root[data-display-mode="fullscreen"] .table-wrap { max-height: 38vh; }

  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 11.5px;
    font-variant-numeric: tabular-nums;
  }
  th {
    position: sticky;
    top: 0;
    background: var(--bg-secondary);
    color: var(--text-secondary);
    font-size: 11px;
    font-weight: 600;
    text-align: left;
    padding: 6px 8px;
    border-bottom: 1px solid var(--border-primary);
    white-space: nowrap;
    z-index: 1;
  }
  td {
    padding: 5px 8px;
    border-bottom: 1px solid var(--border-secondary);
    white-space: nowrap;
  }
  tbody tr:hover { background: var(--bg-secondary); }
  .mono { font-family: var(--font-code); }
  .addr { font-family: var(--font-code); color: var(--accent); }
  .fn-link {
    font-family: var(--font-code);
    color: var(--purple);
    cursor: pointer;
    text-decoration: underline;
    text-decoration-style: dotted;
  }
  .fn-link:hover { text-decoration-style: solid; }

  .alert {
    padding: 8px 10px;
    border-radius: var(--radius-md);
    font-size: 12px;
    border: 1px solid var(--border-primary);
  }
  .alert-danger { background: var(--danger-bg); border-color: var(--danger); color: var(--danger); }
  .alert-warn { background: var(--warn-bg); border-color: var(--warn); color: var(--warn); }
  .alert-info { background: var(--accent-bg); border-color: var(--accent); color: var(--accent); }

  .empty-state { text-align: center; padding: 28px 14px; color: var(--text-secondary); }
  .empty-state h3 { margin: 0 0 6px; font-size: 14px; color: var(--text-primary); }

  .spinner {
    width: 14px;
    height: 14px;
    border: 2px solid var(--border-primary);
    border-top-color: var(--accent);
    border-radius: 50%;
    animation: spin 0.7s linear infinite;
    display: inline-block;
  }
  @keyframes spin { to { transform: rotate(360deg); } }

  .toast {
    position: fixed;
    bottom: 12px;
    right: 12px;
    background: var(--text-primary);
    color: var(--bg-primary);
    padding: 6px 11px;
    border-radius: var(--radius-sm);
    font-size: 11.5px;
    font-weight: 500;
    opacity: 0;
    pointer-events: none;
    transform: translateY(6px);
    transition: opacity 0.16s ease, transform 0.16s ease;
    z-index: 60;
  }
  .toast.show { opacity: 0.95; transform: translateY(0); }
</style>
</head>
<body>
<div id="app" class="app-shell">
  <div class="empty-state">
    <div class="spinner" style="margin-bottom:10px"></div>
    <h3>Ghidra Call Graph &amp; Cross-References</h3>
    <div>Waiting for reference trace or call graph data...</div>
  </div>
</div>
<div id="toast" class="toast" role="status" aria-live="polite"></div>

<script>
(function () {
  "use strict";

  function escapeHtml(val) {
    if (val === null || val === undefined) return "";
    return String(val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(msg) {
    const el = document.getElementById("toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.remove("show"), 2200);
  }

  function extractPayload(result) {
    if (!result || typeof result !== "object") return null;
    if (result.structuredContent && typeof result.structuredContent === "object") {
      return result.structuredContent;
    }
    if (Array.isArray(result.content)) {
      for (const block of result.content) {
        if (block && block.type === "text" && typeof block.text === "string") {
          const s = block.text.trim();
          if (s.startsWith("{") || s.startsWith("[")) {
            try { return JSON.parse(s); } catch (_) {}
          }
        }
      }
    }
    if (result.call_graph || result.xrefs || result.calling_functions || result.called_functions || result.status) {
      return result;
    }
    return null;
  }

  function extractErrorText(result, payload) {
    if (payload && payload.error) return String(payload.error);
    if (result && Array.isArray(result.content)) {
      const txt = result.content.filter(c => c && c.type === "text").map(c => c.text).join("\n").trim();
      if (txt) return txt;
    }
    return "Tool execution failed.";
  }

  // ---- MCP Apps 2026-01-26 JSON-RPC 2.0 Bridge ----
  class McpAppBridge {
    constructor(appName, handlers) {
      this.appName = appName;
      this.handlers = handlers || {};
      this.nextId = 1;
      this.pending = new Map();
      this.hostContext = { displayMode: "inline" };
      this._resizeObserver = null;
      this._onMessage = this._onMessage.bind(this);
      window.addEventListener("message", this._onMessage);
    }

    _post(msg) {
      try { window.parent.postMessage(msg, "*"); } catch (_) {}
    }

    request(method, params) {
      const id = this.nextId++;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          if (this.pending.has(id)) {
            this.pending.delete(id);
            reject(new Error("Request timed out: " + method));
          }
        }, 45000);
        this.pending.set(id, { resolve, reject, timer });
        this._post({ jsonrpc: "2.0", id, method, params: params || {} });
      });
    }

    notify(method, params) {
      this._post({ jsonrpc: "2.0", method, params: params || {} });
    }

    _onMessage(event) {
      const msg = event && event.data;
      if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") return;

      if (msg.id !== undefined && !msg.method) {
        const entry = this.pending.get(msg.id);
        if (!entry) return;
        clearTimeout(entry.timer);
        this.pending.delete(msg.id);
        if (msg.error) entry.reject(new Error(msg.error.message || "RPC error"));
        else entry.resolve(msg.result);
        return;
      }

      if (msg.id !== undefined && msg.method) {
        if (msg.method === "ui/resource-teardown") {
          this.teardown();
          this._post({ jsonrpc: "2.0", id: msg.id, result: {} });
        } else if (msg.method === "ping") {
          this._post({ jsonrpc: "2.0", id: msg.id, result: {} });
        } else {
          this._post({
            jsonrpc: "2.0",
            id: msg.id,
            error: { code: -32601, message: "Method not found: " + msg.method }
          });
        }
        return;
      }

      const params = msg.params || {};
      switch (msg.method) {
        case "ui/notifications/tool-input":
          if (this.handlers.onToolInput) this.handlers.onToolInput(params, false);
          break;
        case "ui/notifications/tool-input-partial":
          if (this.handlers.onToolInput) this.handlers.onToolInput(params, true);
          break;
        case "ui/notifications/tool-result":
          if (this.handlers.onToolResult) this.handlers.onToolResult(params);
          break;
        case "ui/notifications/tool-cancelled":
          if (this.handlers.onToolCancelled) this.handlers.onToolCancelled(params);
          break;
        case "ui/notifications/host-context-changed":
          this.applyHostContext(params);
          break;
        default:
          break;
      }
    }

    applyHostContext(ctx) {
      if (!ctx || typeof ctx !== "object") return;
      this.hostContext = Object.assign({}, this.hostContext, ctx);
      const root = document.documentElement;
      if (ctx.theme === "dark" || ctx.theme === "light") {
        root.setAttribute("data-theme", ctx.theme);
      }
      if (ctx.displayMode) {
        root.setAttribute("data-display-mode", ctx.displayMode);
      }
      if (ctx.styles && ctx.styles.variables && typeof ctx.styles.variables === "object") {
        for (const [k, v] of Object.entries(ctx.styles.variables)) {
          if (typeof k === "string" && k.startsWith("--") && typeof v === "string") {
            root.style.setProperty(k, v);
          }
        }
      }
      if (ctx.safeAreaInsets && typeof ctx.safeAreaInsets === "object") {
        const s = ctx.safeAreaInsets;
        if (typeof s.top === "number") root.style.setProperty("--safe-top", s.top + "px");
        if (typeof s.right === "number") root.style.setProperty("--safe-right", s.right + "px");
        if (typeof s.bottom === "number") root.style.setProperty("--safe-bottom", s.bottom + "px");
        if (typeof s.left === "number") root.style.setProperty("--safe-left", s.left + "px");
      }
      if (this.handlers.onHostContextChanged) {
        this.handlers.onHostContextChanged(this.hostContext);
      }
    }

    async init() {
      this._setupResizeObserver();
      try {
        const res = await this.request("ui/initialize", {
          appInfo: { name: this.appName, version: "2.0.0" },
          appCapabilities: { availableDisplayModes: ["inline", "fullscreen", "pip"] },
          protocolVersion: "2026-01-26"
        });
        if (res && res.hostContext) this.applyHostContext(res.hostContext);
        this.notify("ui/notifications/initialized", {});
      } catch (_) {}
    }

    async toggleDisplayMode() {
      const current = this.hostContext.displayMode || "inline";
      const next = current === "fullscreen" ? "inline" : "fullscreen";
      try {
        const res = await this.request("ui/request-display-mode", { mode: next });
        this.applyHostContext({ displayMode: (res && res.mode) || next });
      } catch (_) {
        showToast("Display mode switch unavailable");
      }
    }

    async updateModelContext(text, structuredContent) {
      const params = { content: [{ type: "text", text }] };
      if (structuredContent) params.structuredContent = structuredContent;
      try {
        await this.request("ui/update-model-context", params);
        showToast("Synced graph to Claude");
      } catch (_) {}
    }

    async sendMessage(text) {
      try {
        await this.request("ui/message", { role: "user", content: [{ type: "text", text }] });
      } catch (_) {
        showToast("Message dispatch unavailable");
      }
    }

    async callTool(name, args) {
      return this.request("tools/call", { name, arguments: args || {} });
    }

    _setupResizeObserver() {
      if (typeof ResizeObserver === "undefined") return;
      const target = document.getElementById("app") || document.body;
      let rafId = null;
      let lastW = 0, lastH = 0;
      const report = () => {
        rafId = null;
        const rect = target.getBoundingClientRect();
        const width = Math.ceil(Math.max(rect.width, document.documentElement.scrollWidth || 0));
        const height = Math.ceil(Math.max(rect.height, target.scrollHeight || 0));
        if (width !== lastW || height !== lastH) {
          lastW = width;
          lastH = height;
          this.notify("ui/notifications/size-changed", { width, height });
        }
      };
      this._resizeObserver = new ResizeObserver(() => {
        if (!rafId) rafId = requestAnimationFrame(report);
      });
      this._resizeObserver.observe(target);
      report();
    }

    teardown() {
      if (this._resizeObserver) {
        this._resizeObserver.disconnect();
        this._resizeObserver = null;
      }
      for (const [, entry] of this.pending.entries()) clearTimeout(entry.timer);
      this.pending.clear();
      window.removeEventListener("message", this._onMessage);
    }
  }

  // ---- Layered Horizontal Call Graph Layout (Callers Left -> Root Center -> Callees Right) ----
  function buildLayeredGraph(rootInfo, cgData) {
    const nodes = new Map();
    const edges = [];
    const edgeSeen = new Set();

    const rootName = (rootInfo && rootInfo.name) || "root";
    const rootAddr = (rootInfo && rootInfo.address) || "";
    const rootId = "root:" + (rootAddr || rootName);
    nodes.set(rootId, {
      id: rootId,
      name: rootName,
      address: rootAddr,
      signature: (rootInfo && rootInfo.signature) || "",
      isExternal: Boolean(rootInfo && rootInfo.is_external),
      isThunk: Boolean(rootInfo && rootInfo.is_thunk),
      col: 0,
      role: "root"
    });

    function addEdge(fromId, toId) {
      const k = fromId + "->" + toId;
      if (!edgeSeen.has(k)) {
        edgeSeen.add(k);
        edges.push({ from: fromId, to: toId });
      }
    }

    function walkCallers(list, targetId, depth) {
      if (!Array.isArray(list) || depth > 5) return;
      for (const item of list) {
        if (!item) continue;
        const name = item.name || item.address || "unknown";
        const addr = item.address || "";
        const col = -Math.max(1, Number(item.depth) || depth);
        const nid = "L" + col + ":" + (addr || name);
        if (!nodes.has(nid)) {
          nodes.set(nid, {
            id: nid,
            name,
            address: addr,
            signature: item.signature || "",
            isExternal: Boolean(item.is_external),
            isThunk: Boolean(item.is_thunk),
            col,
            role: "caller"
          });
        }
        // Call direction: caller -> target
        addEdge(nid, targetId);
        if (Array.isArray(item.callers) && item.callers.length) {
          walkCallers(item.callers, nid, depth + 1);
        }
      }
    }

    function walkCallees(list, sourceId, depth) {
      if (!Array.isArray(list) || depth > 5) return;
      for (const item of list) {
        if (!item) continue;
        const name = item.name || item.address || "unknown";
        const addr = item.address || "";
        const col = Math.max(1, Number(item.depth) || depth);
        const nid = "R" + col + ":" + (addr || name);
        if (!nodes.has(nid)) {
          nodes.set(nid, {
            id: nid,
            name,
            address: addr,
            signature: item.signature || "",
            isExternal: Boolean(item.is_external),
            isThunk: Boolean(item.is_thunk),
            col,
            role: "callee"
          });
        }
        // Call direction: source -> callee
        addEdge(sourceId, nid);
        if (Array.isArray(item.callees) && item.callees.length) {
          walkCallees(item.callees, nid, depth + 1);
        }
      }
    }

    if (cgData) {
      walkCallers(cgData.callers || [], rootId, 1);
      walkCallees(cgData.callees || [], rootId, 1);
    }

    // Group by column
    const cols = new Map();
    for (const n of nodes.values()) {
      if (!cols.has(n.col)) cols.set(n.col, []);
      cols.get(n.col).push(n);
    }
    const sortedCols = Array.from(cols.keys()).sort((a, b) => a - b);

    const nodeW = 175;
    const nodeH = 44;
    const colGap = 76;
    const rowGap = 16;

    let maxColItems = 1;
    for (const arr of cols.values()) {
      if (arr.length > maxColItems) maxColItems = arr.length;
    }
    const totalH = Math.max(240, maxColItems * nodeH + Math.max(0, maxColItems - 1) * rowGap + 48);
    const totalW = Math.max(520, sortedCols.length * nodeW + Math.max(0, sortedCols.length - 1) * colGap + 60);

    sortedCols.forEach((colKey, idx) => {
      const arr = cols.get(colKey);
      const colHeight = arr.length * nodeH + Math.max(0, arr.length - 1) * rowGap;
      const startY = (totalH - colHeight) / 2;
      const x = 30 + idx * (nodeW + colGap);
      arr.forEach((n, rIdx) => {
        n.x = x;
        n.y = startY + rIdx * (nodeH + rowGap);
        n.w = nodeW;
        n.h = nodeH;
      });
    });

    return {
      nodes: Array.from(nodes.values()),
      byId: nodes,
      edges,
      width: totalW,
      height: totalH,
      callerCount: Array.from(nodes.values()).filter(n => n.role === "caller").length,
      calleeCount: Array.from(nodes.values()).filter(n => n.role === "callee").length
    };
  }

  function classifyRefType(ref) {
    const raw = String(ref.type || "").toUpperCase();
    if (ref.is_call || raw.includes("CALL")) return { key: "CALL", label: raw || "CALL", cls: "badge-purple" };
    if (raw.includes("WRITE")) return { key: "WRITE", label: raw, cls: "badge-warn" };
    if (raw.includes("READ")) return { key: "READ", label: raw, cls: "badge-teal" };
    if (ref.is_jump || raw.includes("JUMP") || raw.includes("BRANCH")) return { key: "JUMP", label: raw || "JUMP", cls: "badge-ok" };
    if (ref.is_data || raw.includes("DATA") || raw.includes("PARAM") || raw.includes("OFFSET")) return { key: "DATA", label: raw || "DATA", cls: "badge-info" };
    return { key: "OTHER", label: raw || "REF", cls: "badge" };
  }

  // ---- Application State ----
  const state = {
    loading: false,
    loadingLabel: "",
    error: null,
    cancelledReason: null,
    programId: "",
    target: "",
    rootFunc: null,
    callGraph: null, // { callers: [], callees: [] }
    xrefs: [],
    xrefSearch: "",
    dirFilter: "all",
    typeFilter: "ALL",
    layout: null,
    transform: { x: 0, y: 0, scale: 1 },
    history: [],
    historyIdx: -1,
    displayMode: "inline"
  };

  function fitGraph() {
    const l = state.layout;
    if (!l) return;
    const stageW = 680;
    const stageH = 320;
    const scale = Math.min(1, Math.max(0.28, Math.min((stageW - 20) / l.width, (stageH - 20) / l.height)));
    const x = Math.round((stageW - l.width * scale) / 2);
    const y = Math.round((stageH - l.height * scale) / 2);
    state.transform = { x, y, scale: Number(scale.toFixed(3)) };
  }

  function ingestData(payload, pushHistory) {
    if (!payload || typeof payload !== "object") return;
    if (payload.status === "error") {
      state.error = payload.error || "Ghidra returned an error.";
      return;
    }
    state.error = null;
    state.cancelledReason = null;

    if (payload.program_id) state.programId = String(payload.program_id);
    if (payload.target) state.target = String(payload.target);

    // Handle combined `both` payload: { xrefs: {...}, call_graph: {...} }
    // OR direct `get_call_graph.py` payload: { function: {...}, call_graph: { callers, callees } }
    // OR direct `get_xrefs.py` payload: { target, address, function, xrefs: [...], calling_functions, called_functions }
    const cgWrapper = payload.call_graph && payload.call_graph.call_graph
      ? payload.call_graph
      : (payload.call_graph && (payload.call_graph.callers || payload.call_graph.callees) ? payload : null);

    const xrWrapper = payload.xrefs && !Array.isArray(payload.xrefs) && Array.isArray(payload.xrefs.xrefs)
      ? payload.xrefs
      : (Array.isArray(payload.xrefs) ? payload : null);

    let rootInfo = null;
    if (cgWrapper && cgWrapper.function && typeof cgWrapper.function === "object") {
      rootInfo = cgWrapper.function;
    } else if (payload.function && typeof payload.function === "object") {
      rootInfo = payload.function;
    } else if (xrWrapper) {
      rootInfo = {
        name: xrWrapper.function || xrWrapper.target || payload.target || "target",
        address: xrWrapper.address || payload.address || ""
      };
    } else if (payload.target || payload.address) {
      rootInfo = { name: payload.target || payload.address, address: payload.address || "" };
    }

    if (rootInfo) {
      state.rootFunc = rootInfo;
      state.target = rootInfo.name || rootInfo.address || state.target;
    }

    if (cgWrapper && cgWrapper.call_graph) {
      state.callGraph = cgWrapper.call_graph;
    } else if (xrWrapper && (Array.isArray(xrWrapper.calling_functions) || Array.isArray(xrWrapper.called_functions))) {
      state.callGraph = {
        callers: xrWrapper.calling_functions || [],
        callees: xrWrapper.called_functions || []
      };
    }

    if (xrWrapper && Array.isArray(xrWrapper.xrefs)) {
      state.xrefs = xrWrapper.xrefs;
    } else if (Array.isArray(payload.xrefs)) {
      state.xrefs = payload.xrefs;
    }

    if (state.rootFunc && state.callGraph) {
      state.layout = buildLayeredGraph(state.rootFunc, state.callGraph);
      fitGraph();
    } else {
      state.layout = null;
    }

    if (pushHistory !== false && state.rootFunc && (state.rootFunc.name || state.rootFunc.address)) {
      const key = state.rootFunc.name || state.rootFunc.address;
      if (state.history[state.historyIdx] !== key) {
        state.history = state.history.slice(0, state.historyIdx + 1);
        state.history.push(key);
        state.historyIdx = state.history.length - 1;
      }
    }
  }

  function renderGraphCard() {
    if (!state.layout) return "";
    const l = state.layout;
    const t = state.transform;

    let svg = '<svg id="cg-svg" class="graph-svg" xmlns="http://www.w3.org/2000/svg">'
      + '<defs>'
      + '<marker id="cg-arr-in" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#3b82f6"/></marker>'
      + '<marker id="cg-arr-out" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#10b981"/></marker>'
      + '</defs>'
      + '<g id="cg-viewport" transform="translate(' + t.x + ',' + t.y + ') scale(' + t.scale + ')">';

    for (const e of l.edges) {
      const src = l.byId.get(e.from);
      const dst = l.byId.get(e.to);
      if (!src || !dst) continue;
      const sx = src.x + src.w;
      const sy = src.y + src.h / 2;
      const dx = dst.x;
      const dy = dst.y + dst.h / 2;
      const midX = (sx + dx) / 2;
      const isIncoming = dst.col <= 0;
      const color = isIncoming ? "#3b82f6" : "#10b981";
      const marker = isIncoming ? "cg-arr-in" : "cg-arr-out";
      const d = "M " + sx + " " + sy + " C " + midX + " " + sy + ", " + midX + " " + dy + ", " + dx + " " + dy;
      svg += '<path d="' + d + '" fill="none" stroke="' + color + '" stroke-width="1.7" opacity="0.82" marker-end="url(#' + marker + ')">'
        + '<title>' + escapeHtml(src.name + " -> " + dst.name) + '</title></path>';
    }

    for (const n of l.nodes) {
      const isRoot = n.role === "root";
      const fill = isRoot ? "var(--accent-bg)" : "var(--bg-secondary)";
      const stroke = isRoot ? "var(--accent)" : (n.role === "caller" ? "#3b82f6" : (n.isExternal ? "#a855f7" : "#10b981"));
      const strokeW = isRoot ? 2.4 : 1.4;
      const dash = n.isExternal ? ' stroke-dasharray="4,2"' : '';
      const label = n.name.length > 21 ? n.name.slice(0, 20) + "…" : n.name;
      const targetVal = n.name || n.address;

      svg += '<g class="cg-node" data-action="recenter" data-target="' + escapeHtml(targetVal) + '" style="cursor:pointer">'
        + '<rect x="' + n.x + '" y="' + n.y + '" width="' + n.w + '" height="' + n.h + '" rx="7" fill="' + fill + '" stroke="' + stroke + '" stroke-width="' + strokeW + '"' + dash + ' />'
        + '<text x="' + (n.x + 10) + '" y="' + (n.y + 18) + '" font-family="var(--font-code)" font-size="11" font-weight="' + (isRoot ? '700' : '600') + '" fill="var(--text-primary)">'
        + escapeHtml(label) + '</text>'
        + '<text x="' + (n.x + 10) + '" y="' + (n.y + 34) + '" font-family="var(--font-code)" font-size="9.5" fill="var(--text-muted)">'
        + escapeHtml(n.address || (n.isExternal ? "EXTERNAL" : ""))
        + (n.isThunk ? " [THUNK]" : "") + '</text>'
        + '<title>' + escapeHtml(n.name + (n.address ? " @ " + n.address : "") + (n.signature ? "\n" + n.signature : "") + "\nClick to recenter call graph") + '</title>'
        + '</g>';
    }

    svg += '</g></svg>';

    return '<div class="card">'
      + '<div class="card-head">'
      + '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">'
      + '<span>Call Graph</span>'
      + '<span class="badge badge-info">' + l.callerCount + ' callers</span>'
      + '<span class="badge badge-ok">' + l.calleeCount + ' callees</span>'
      + '</div>'
      + '<div style="display:flex;gap:4px;align-items:center">'
      + '<button class="btn btn-sm" data-action="cg-zoom" data-dir="in">+</button>'
      + '<button class="btn btn-sm" data-action="cg-zoom" data-dir="out">-</button>'
      + '<button class="btn btn-sm" data-action="cg-zoom" data-dir="fit">Fit</button>'
      + '<button class="btn btn-sm" data-action="cg-zoom" data-dir="reset">1:1</button>'
      + '</div></div>'
      + '<div id="cg-stage" class="graph-stage">' + svg + '</div>'
      + '<div class="graph-hint">'
      + '<div class="legend">'
      + '<span><i class="dot" style="background:#3b82f6"></i>Callers (Left)</span>'
      + '<span><i class="dot" style="background:var(--accent)"></i>Root (Center)</span>'
      + '<span><i class="dot" style="background:#10b981"></i>Callees (Right)</span>'
      + '<span><i class="dot" style="background:#a855f7"></i>External</span>'
      + '</div>'
      + '<span>Click any node to recenter graph &middot; Drag to pan &middot; Scroll to zoom</span>'
      + '</div></div>';
  }

  function renderXrefsCard() {
    if (!state.xrefs.length) return "";
    const q = state.xrefSearch.trim().toLowerCase();
    const filtered = state.xrefs.filter(x => {
      const dir = String(x.direction || "").toLowerCase();
      if (state.dirFilter !== "all" && dir !== state.dirFilter) return false;
      const cls = classifyRefType(x);
      if (state.typeFilter !== "ALL" && cls.key !== state.typeFilter) return false;
      if (!q) return true;
      return (
        (x.from_address || "").toLowerCase().includes(q) ||
        (x.to_address || "").toLowerCase().includes(q) ||
        (x.from_function || "").toLowerCase().includes(q) ||
        (x.to_function || "").toLowerCase().includes(q) ||
        (x.type || "").toLowerCase().includes(q)
      );
    });

    const inCount = state.xrefs.filter(x => x.direction === "to").length;
    const outCount = state.xrefs.filter(x => x.direction === "from").length;

    let html = '<div class="card">'
      + '<div class="card-head">'
      + '<span>Cross-References (' + filtered.length + ' / ' + state.xrefs.length + ')</span>'
      + '<div style="display:flex;gap:5px">'
      + '<span class="badge badge-info">IN ' + inCount + '</span>'
      + '<span class="badge badge-ok">OUT ' + outCount + '</span>'
      + '</div></div>';

    html += '<div class="toolbar">'
      + '<input class="search-input" data-role="xref-search" placeholder="Filter xrefs by address, function, or type..." value="' + escapeHtml(state.xrefSearch) + '" />'
      + '<div class="pills">'
      + [['all', 'All'], ['to', 'Incoming'], ['from', 'Outgoing']].map(([k, lbl]) =>
          '<button class="pill' + (state.dirFilter === k ? ' active' : '') + '" data-action="dir-filter" data-val="' + k + '">' + lbl + '</button>'
        ).join("")
      + '</div>'
      + '<div class="pills">'
      + ['ALL', 'CALL', 'DATA', 'READ', 'WRITE', 'JUMP'].map(t =>
          '<button class="pill' + (state.typeFilter === t ? ' active' : '') + '" data-action="type-filter" data-val="' + t + '">' + t + '</button>'
        ).join("")
      + '</div></div>';

    html += '<div class="table-wrap"><table><thead><tr>'
      + '<th>Dir</th><th>Ref Type</th><th>From</th><th>To</th><th>Action</th>'
      + '</tr></thead><tbody>';

    for (const x of filtered) {
      const refMeta = classifyRefType(x);
      const isIn = x.direction === "to";
      const peerTarget = isIn ? (x.from_function || x.from_address) : (x.to_function || x.to_address);
      html += '<tr>'
        + '<td><span class="badge ' + (isIn ? 'badge-info' : 'badge-ok') + '">' + (isIn ? 'IN' : 'OUT') + '</span></td>'
        + '<td><span class="badge ' + refMeta.cls + '">' + escapeHtml(refMeta.label) + '</span></td>'
        + '<td><span class="addr">' + escapeHtml(x.from_address || "") + '</span>'
        + (x.from_function ? ' <span class="fn-link" data-action="recenter" data-target="' + escapeHtml(x.from_function) + '">' + escapeHtml(x.from_function) + '</span>' : '')
        + '</td>'
        + '<td><span class="addr">' + escapeHtml(x.to_address || "") + '</span>'
        + (x.to_function ? ' <span class="fn-link" data-action="recenter" data-target="' + escapeHtml(x.to_function) + '">' + escapeHtml(x.to_function) + '</span>' : '')
        + '</td>'
        + '<td>'
        + (peerTarget ? '<button class="btn btn-sm" data-action="recenter" data-target="' + escapeHtml(peerTarget) + '">Trace</button>' : '')
        + '</td>'
        + '</tr>';
    }
    html += '</tbody></table></div></div>';
    return html;
  }

  function render() {
    const app = document.getElementById("app");
    if (!app) return;

    const hasData = Boolean(state.layout || state.xrefs.length || state.rootFunc);
    if (!hasData && state.loading) {
      app.innerHTML = '<div class="empty-state"><div class="spinner" style="margin-bottom:10px"></div>'
        + '<h3>Tracing References...</h3><div class="mono">' + escapeHtml(state.loadingLabel || "Building call graph...") + '</div></div>';
      return;
    }
    if (!hasData && state.error) {
      app.innerHTML = '<div class="alert alert-danger">' + escapeHtml(state.error) + '</div>';
      return;
    }
    if (!hasData && state.cancelledReason) {
      app.innerHTML = '<div class="alert alert-warn">Cancelled: ' + escapeHtml(state.cancelledReason) + '</div>';
      return;
    }
    if (!hasData) {
      app.innerHTML = '<div class="empty-state"><h3>Ghidra Call Graph &amp; Cross-References</h3><div>Waiting for call graph or xref data...</div></div>';
      return;
    }

    const r = state.rootFunc || {};
    const isFs = state.displayMode === "fullscreen";
    let html = "";

    if (state.loading) {
      html += '<div class="alert alert-info"><span class="spinner" style="vertical-align:middle;margin-right:6px"></span>'
        + escapeHtml(state.loadingLabel || "Recentering call graph...") + '</div>';
    }
    if (state.error) {
      html += '<div class="alert alert-danger">' + escapeHtml(state.error) + '</div>';
    }
    if (state.cancelledReason) {
      html += '<div class="alert alert-warn">Cancelled: ' + escapeHtml(state.cancelledReason) + '</div>';
    }

    html += '<div class="header"><div class="header-main">'
      + '<div class="title-row">'
      + '<button class="btn btn-sm" data-action="hist-back"' + (state.historyIdx <= 0 ? ' disabled' : '') + ' title="Back">&larr;</button>'
      + '<button class="btn btn-sm" data-action="hist-fwd"' + (state.historyIdx >= state.history.length - 1 ? ' disabled' : '') + ' title="Forward">&rarr;</button>'
      + '<h1 class="title">' + escapeHtml(r.name || state.target || "Target") + '</h1>'
      + (r.address ? '<span class="badge badge-info">' + escapeHtml(r.address) + '</span>' : '')
      + (state.programId ? '<span class="badge">' + escapeHtml(state.programId) + '</span>' : '')
      + '</div>'
      + (r.signature ? '<div class="subtitle" title="' + escapeHtml(r.signature) + '">' + escapeHtml(r.signature) + '</div>' : '')
      + '</div>'
      + '<div class="header-actions">'
      + '<button class="btn btn-primary" data-action="ask-decompile">Decompile Root</button>'
      + '<button class="btn" data-action="push-context">Sync to Claude</button>'
      + '<button class="btn" data-action="toggle-fs">' + (isFs ? 'Exit Fullscreen' : 'Fullscreen') + '</button>'
      + '</div></div>';

    html += renderGraphCard();
    html += renderXrefsCard();

    app.innerHTML = html;
    attachPanZoom();

    if (state._focusSearch) {
      const inp = app.querySelector('[data-role="xref-search"]');
      if (inp) {
        inp.focus();
        try { inp.setSelectionRange(inp.value.length, inp.value.length); } catch (_) {}
      }
    }
  }

  function applyTransformDom() {
    const vp = document.getElementById("cg-viewport");
    if (!vp) return;
    const t = state.transform;
    vp.setAttribute("transform", "translate(" + t.x + "," + t.y + ") scale(" + t.scale + ")");
  }

  function attachPanZoom() {
    const stage = document.getElementById("cg-stage");
    if (!stage) return;
    let dragging = false;
    let sx = 0, sy = 0, ox = 0, oy = 0;

    stage.addEventListener("mousedown", (e) => {
      if (e.target && e.target.closest && e.target.closest(".cg-node")) return;
      dragging = true;
      sx = e.clientX;
      sy = e.clientY;
      ox = state.transform.x;
      oy = state.transform.y;
    });
    window.addEventListener("mousemove", (e) => {
      if (!dragging) return;
      state.transform.x = Math.round(ox + (e.clientX - sx));
      state.transform.y = Math.round(oy + (e.clientY - sy));
      applyTransformDom();
    });
    window.addEventListener("mouseup", () => { dragging = false; });

    stage.addEventListener("wheel", (e) => {
      e.preventDefault();
      const factor = e.deltaY < 0 ? 1.12 : 0.89;
      const rect = stage.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const my = e.clientY - rect.top;
      const oldScale = state.transform.scale;
      const newScale = Math.min(2.5, Math.max(0.22, oldScale * factor));
      state.transform.x = Math.round(mx - ((mx - state.transform.x) * newScale) / oldScale);
      state.transform.y = Math.round(my - ((my - state.transform.y) * newScale) / oldScale);
      state.transform.scale = Number(newScale.toFixed(3));
      applyTransformDom();
    }, { passive: false });
  }

  async function recenterOn(target, pushHistory) {
    if (!target) return;
    if (!state.programId) {
      await bridge.sendMessage("Trace references and call graph for `" + target + "`.");
      return;
    }
    state.loading = true;
    state.loadingLabel = "Recentering call graph on " + target + "...";
    render();
    try {
      const res = await bridge.callTool("ui_refresh_function", {
        program_id: state.programId,
        target: target,
        view: "call_graph"
      });
      state.loading = false;
      const payload = extractPayload(res);
      if (res && res.isError) {
        state.error = extractErrorText(res, payload);
      } else if (payload) {
        ingestData(payload, pushHistory);
        await bridge.updateModelContext(
          "User recentered call graph on `" + target + "` in `" + state.programId + "`.",
          { program_id: state.programId, target: target }
        );
      }
      render();
    } catch (err) {
      state.loading = false;
      state.error = "Recenter failed: " + (err && err.message ? err.message : String(err));
      render();
    }
  }

  document.addEventListener("input", (e) => {
    const t = e.target;
    if (t && t.getAttribute && t.getAttribute("data-role") === "xref-search") {
      state.xrefSearch = t.value;
      state._focusSearch = true;
      render();
    }
  });

  document.addEventListener("click", (e) => {
    state._focusSearch = false;
    const el = e.target && e.target.closest ? e.target.closest("[data-action]") : null;
    if (!el) return;
    const action = el.getAttribute("data-action");

    if (action === "toggle-fs") {
      bridge.toggleDisplayMode();
    } else if (action === "recenter") {
      const target = el.getAttribute("data-target");
      if (target) recenterOn(target, true);
    } else if (action === "hist-back") {
      if (state.historyIdx > 0) {
        state.historyIdx -= 1;
        recenterOn(state.history[state.historyIdx], false);
      }
    } else if (action === "hist-fwd") {
      if (state.historyIdx < state.history.length - 1) {
        state.historyIdx += 1;
        recenterOn(state.history[state.historyIdx], false);
      }
    } else if (action === "dir-filter") {
      state.dirFilter = el.getAttribute("data-val") || "all";
      render();
    } else if (action === "type-filter") {
      state.typeFilter = el.getAttribute("data-val") || "ALL";
      render();
    } else if (action === "cg-zoom") {
      const dir = el.getAttribute("data-dir");
      if (dir === "in") state.transform.scale = Math.min(2.5, Number((state.transform.scale * 1.2).toFixed(3)));
      else if (dir === "out") state.transform.scale = Math.max(0.22, Number((state.transform.scale * 0.82).toFixed(3)));
      else if (dir === "fit") fitGraph();
      else if (dir === "reset") state.transform = { x: 20, y: 16, scale: 1 };
      applyTransformDom();
    } else if (action === "ask-decompile") {
      const root = (state.rootFunc && (state.rootFunc.name || state.rootFunc.address)) || state.target;
      const suffix = state.programId ? " in `" + state.programId + "`" : "";
      bridge.sendMessage("Decompile `" + root + "`" + suffix + " and explain its role in this call graph.");
    } else if (action === "push-context") {
      const root = (state.rootFunc && (state.rootFunc.name || state.rootFunc.address)) || state.target;
      const callers = state.layout ? state.layout.nodes.filter(n => n.role === "caller").map(n => n.name) : [];
      const callees = state.layout ? state.layout.nodes.filter(n => n.role === "callee").map(n => n.name) : [];
      const text = "Call Graph for `" + root + "`" + (state.programId ? " [" + state.programId + "]" : "")
        + " | callers(" + callers.length + "): " + callers.slice(0, 12).join(", ")
        + " | callees(" + callees.length + "): " + callees.slice(0, 12).join(", ")
        + " | xrefs: " + state.xrefs.length;
      bridge.updateModelContext(text, {
        program_id: state.programId,
        root: root,
        callers,
        callees,
        xref_count: state.xrefs.length
      });
    }
  });

  const bridge = new McpAppBridge("ghidra-call-graph", {
    onToolInput(params, isPartial) {
      const args = (params && params.arguments) || {};
      if (args.program_id) state.programId = String(args.program_id);
      if (args.target) state.target = String(args.target);
      state.loading = true;
      state.loadingLabel = (isPartial ? "Preparing " : "Tracing ") + (args.target || "references") + "...";
      state.cancelledReason = null;
      render();
    },
    onToolResult(result) {
      state.loading = false;
      const payload = extractPayload(result);
      if (result && result.isError) {
        state.error = extractErrorText(result, payload);
      } else if (payload) {
        ingestData(payload, true);
      } else {
        state.error = "Received empty or unparseable reference result.";
      }
      render();
    },
    onToolCancelled(params) {
      state.loading = false;
      state.cancelledReason = (params && params.reason) || "Operation cancelled by host.";
      render();
    },
    onHostContextChanged(ctx) {
      state.displayMode = ctx.displayMode || "inline";
      render();
    }
  });

  bridge.init();
})();
</script>
</body>
</html>
"""
