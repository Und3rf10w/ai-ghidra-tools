"""
MCP App UI (`ui://ghidra/binary-overview.html`) for binary analysis overview
and program inspection (`analyze_binary`, `inspect_program`).

Self-contained HTML5/CSS/JS/SVG application implementing the MCP Apps
`io.modelcontextprotocol/ui` (Stable `2026-01-26`) specification with zero
external dependencies.
"""

from __future__ import annotations

UI_BINARY_OVERVIEW_HTML: str = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Ghidra Binary Overview</title>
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
    --warn-bg: rgba(217, 119, 6, 0.16);
    --danger: #cf222e;
    --danger-bg: rgba(207, 34, 46, 0.14);
    --purple: #8250df;
    --purple-bg: rgba(130, 80, 223, 0.12);
    --radius-sm: var(--border-radius-sm, 5px);
    --radius-md: var(--border-radius-md, 8px);
    --radius-lg: var(--border-radius-lg, 10px);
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
    -webkit-font-smoothing: antialiased;
  }

  .app-shell {
    padding: calc(12px + var(--safe-top)) calc(14px + var(--safe-right)) calc(14px + var(--safe-bottom)) calc(14px + var(--safe-left));
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-height: 100%;
  }

  :root[data-display-mode="fullscreen"] .app-shell {
    min-height: 100vh;
  }

  .header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--border-primary);
  }

  .header-main {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
    flex: 1 1 260px;
  }

  .title-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .title {
    font-size: 15px;
    font-weight: 650;
    margin: 0;
    word-break: break-all;
  }

  .subtitle {
    font-family: var(--font-code);
    font-size: 11.5px;
    color: var(--text-secondary);
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .header-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .btn {
    appearance: none;
    border: 1px solid var(--border-primary);
    background: var(--bg-secondary);
    color: var(--text-primary);
    font-family: var(--font-ui);
    font-size: 12px;
    font-weight: 500;
    padding: 5px 10px;
    border-radius: var(--radius-sm);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    transition: background 0.12s ease, border-color 0.12s ease;
    white-space: nowrap;
  }
  .btn:hover { background: var(--bg-tertiary); border-color: var(--accent); }
  .btn:disabled { opacity: 0.5; cursor: not-allowed; }
  .btn-primary {
    background: var(--accent-bg);
    border-color: var(--accent);
    color: var(--accent);
  }
  .btn-sm { padding: 3px 7px; font-size: 11px; }

  .badge {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 7px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 600;
    font-family: var(--font-code);
    letter-spacing: 0.02em;
    border: 1px solid transparent;
    white-space: nowrap;
  }
  .badge-neutral { background: var(--bg-tertiary); color: var(--text-secondary); border-color: var(--border-primary); }
  .badge-info { background: var(--accent-bg); color: var(--accent); border-color: rgba(9,105,218,0.25); }
  .badge-ok { background: var(--ok-bg); color: var(--ok); border-color: rgba(26,127,55,0.28); }
  .badge-warn { background: var(--warn-bg); color: var(--warn); border-color: rgba(217,119,6,0.35); }
  .badge-danger { background: var(--danger-bg); color: var(--danger); border-color: rgba(207,34,46,0.4); }
  .badge-purple { background: var(--purple-bg); color: var(--purple); border-color: rgba(130,80,223,0.3); }

  .stats-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(135px, 1fr));
    gap: 8px;
  }

  .stat-card {
    background: var(--bg-secondary);
    border: 1px solid var(--border-secondary);
    border-radius: var(--radius-md);
    padding: 8px 10px;
    min-width: 0;
  }

  .stat-label {
    font-size: 10.5px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted);
    margin-bottom: 3px;
  }

  .stat-value {
    font-family: var(--font-code);
    font-size: 12.5px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .alert {
    padding: 8px 11px;
    border-radius: var(--radius-md);
    font-size: 12px;
    border: 1px solid var(--border-primary);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }
  .alert-danger { background: var(--danger-bg); border-color: var(--danger); color: var(--danger); }
  .alert-warn { background: var(--warn-bg); border-color: var(--warn); color: var(--warn); }
  .alert-info { background: var(--accent-bg); border-color: var(--accent); color: var(--accent); }

  .card {
    background: var(--bg-secondary);
    border: 1px solid var(--border-primary);
    border-radius: var(--radius-md);
    overflow: hidden;
  }

  .card-header {
    padding: 8px 12px;
    border-bottom: 1px solid var(--border-secondary);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .card-title {
    font-size: 12.5px;
    font-weight: 650;
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .card-body { padding: 10px 12px; }

  /* Memory map bar */
  .mem-bar {
    display: flex;
    width: 100%;
    height: 26px;
    border-radius: var(--radius-sm);
    overflow: hidden;
    border: 1px solid var(--border-primary);
    background: var(--bg-tertiary);
    margin-bottom: 10px;
  }

  .mem-seg {
    height: 100%;
    display: flex;
    align-items: center;
    justify-content: center;
    font-family: var(--font-code);
    font-size: 10.5px;
    font-weight: 600;
    color: #fff;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    padding: 0 4px;
    border-right: 1px solid rgba(0, 0, 0, 0.22);
    cursor: pointer;
    transition: filter 0.12s ease;
    min-width: 16px;
  }
  .mem-seg:last-child { border-right: none; }
  .mem-seg:hover { filter: brightness(1.14); }
  .mem-seg.perm-rwx { background: linear-gradient(135deg, #dc2626, #d97706); }
  .mem-seg.perm-rx { background: #0f766e; }
  .mem-seg.perm-rw { background: #2563eb; }
  .mem-seg.perm-r { background: #64748b; }
  .mem-seg.perm-x { background: #9333ea; }
  .mem-seg.perm-none { background: #475569; }

  .mem-legend {
    display: flex;
    gap: 12px;
    flex-wrap: wrap;
    font-size: 11px;
    color: var(--text-secondary);
    margin-bottom: 8px;
  }
  .legend-item { display: inline-flex; align-items: center; gap: 5px; }
  .legend-dot { width: 10px; height: 10px; border-radius: 2px; display: inline-block; }

  /* Tabs */
  .tabs {
    display: flex;
    gap: 4px;
    border-bottom: 1px solid var(--border-primary);
    padding: 0 2px;
    overflow-x: auto;
  }
  .tab {
    appearance: none;
    border: none;
    background: transparent;
    color: var(--text-secondary);
    font-family: var(--font-ui);
    font-size: 12.5px;
    font-weight: 600;
    padding: 7px 11px;
    cursor: pointer;
    border-bottom: 2px solid transparent;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    white-space: nowrap;
  }
  .tab:hover { color: var(--text-primary); }
  .tab.active {
    color: var(--accent);
    border-bottom-color: var(--accent);
  }
  .tab-count {
    font-family: var(--font-code);
    font-size: 10.5px;
    padding: 1px 6px;
    border-radius: 999px;
    background: var(--bg-tertiary);
    color: var(--text-secondary);
  }

  .toolbar {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    margin-bottom: 8px;
  }

  .search-input {
    flex: 1 1 180px;
    min-width: 140px;
    padding: 5px 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-primary);
    background: var(--bg-primary);
    color: var(--text-primary);
    font-family: var(--font-ui);
    font-size: 12.5px;
  }
  .search-input:focus { outline: 2px solid var(--accent-bg); border-color: var(--accent); }

  .filter-pills { display: flex; gap: 4px; flex-wrap: wrap; }
  .pill {
    appearance: none;
    border: 1px solid var(--border-primary);
    background: var(--bg-primary);
    color: var(--text-secondary);
    font-size: 11px;
    font-weight: 600;
    padding: 3px 8px;
    border-radius: 999px;
    cursor: pointer;
  }
  .pill.active { background: var(--accent-bg); color: var(--accent); border-color: var(--accent); }

  .table-wrap {
    overflow-x: auto;
    max-height: 360px;
    overflow-y: auto;
    border: 1px solid var(--border-secondary);
    border-radius: var(--radius-sm);
    background: var(--bg-primary);
  }
  :root[data-display-mode="fullscreen"] .table-wrap {
    max-height: 58vh;
  }

  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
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
    vertical-align: middle;
  }
  tr:last-child td { border-bottom: none; }
  tbody tr:hover { background: var(--bg-secondary); }
  tr.row-clickable { cursor: pointer; }
  tr.row-rwx { background: var(--danger-bg); }
  tr.row-rwx:hover { filter: brightness(0.97); }

  .mono { font-family: var(--font-code); font-variant-numeric: tabular-nums; }
  .addr { font-family: var(--font-code); color: var(--accent); font-size: 11.5px; white-space: nowrap; }
  .sig { font-family: var(--font-code); font-size: 11px; color: var(--text-secondary); max-width: 340px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

  .preview-box {
    margin-top: 10px;
    border: 1px solid var(--accent);
    border-radius: var(--radius-md);
    background: var(--bg-primary);
    overflow: hidden;
  }
  .preview-head {
    padding: 7px 10px;
    background: var(--accent-bg);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    font-size: 12px;
    font-weight: 600;
  }
  .preview-code {
    margin: 0;
    padding: 10px;
    font-family: var(--font-code);
    font-size: 11.5px;
    line-height: 1.5;
    max-height: 240px;
    overflow: auto;
    white-space: pre;
    color: var(--text-primary);
  }

  .empty-state {
    text-align: center;
    padding: 32px 16px;
    color: var(--text-secondary);
  }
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
    z-index: 50;
  }
  .toast.show { opacity: 0.95; transform: translateY(0); }

  .class-item {
    border-bottom: 1px solid var(--border-secondary);
    padding: 8px 10px;
  }
  .class-item:last-child { border-bottom: none; }
  .class-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }
  .method-list {
    margin: 6px 0 0 12px;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .method-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-size: 11.5px;
    padding: 3px 6px;
    border-radius: var(--radius-sm);
    cursor: pointer;
  }
  .method-row:hover { background: var(--bg-secondary); }
</style>
</head>
<body>
<div id="app" class="app-shell">
  <div class="empty-state">
    <div class="spinner" style="margin-bottom:10px"></div>
    <h3>Ghidra Binary Overview</h3>
    <div>Waiting for binary analysis or program inspection data...</div>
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

  function formatBytes(n) {
    const num = Number(n);
    if (!Number.isFinite(num) || num < 0) return "-";
    if (num < 1024) return num + " B";
    if (num < 1024 * 1024) return (num / 1024).toFixed(1) + " KB";
    if (num < 1024 * 1024 * 1024) return (num / (1024 * 1024)).toFixed(2) + " MB";
    return (num / (1024 * 1024 * 1024)).toFixed(2) + " GB";
  }

  function showToast(msg) {
    const el = document.getElementById("toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.remove("show"), 2200);
  }

  async function copyText(text) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        showToast("Copied: " + text.slice(0, 40));
        return;
      }
    } catch (_) {}
    showToast("Copy unavailable");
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
    if (
      result.status || result.memory_blocks || result.functions ||
      result.imports || result.exports || result.classes || result.projects ||
      result.program_id || result.program_name
    ) {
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
      try {
        window.parent.postMessage(msg, "*");
      } catch (_) {}
    }

    request(method, params) {
      const id = this.nextId++;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          if (this.pending.has(id)) {
            this.pending.delete(id);
            reject(new Error("Request timed out: " + method));
          }
        }, 30000);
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

      // Response to our outbound request
      if (msg.id !== undefined && !msg.method) {
        const entry = this.pending.get(msg.id);
        if (!entry) return;
        clearTimeout(entry.timer);
        this.pending.delete(msg.id);
        if (msg.error) {
          entry.reject(new Error(msg.error.message || "RPC error"));
        } else {
          entry.resolve(msg.result);
        }
        return;
      }

      // Inbound host request (has both id and method)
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

      // Inbound host notifications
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
        if (res && res.hostContext) {
          this.applyHostContext(res.hostContext);
        }
        this.notify("ui/notifications/initialized", {});
      } catch (_) {
        // Standalone preview mode without a parent host
      }
    }

    async toggleDisplayMode() {
      const current = this.hostContext.displayMode || "inline";
      const next = current === "fullscreen" ? "inline" : "fullscreen";
      try {
        const res = await this.request("ui/request-display-mode", { mode: next });
        if (res && res.mode) {
          this.applyHostContext({ displayMode: res.mode });
        } else {
          this.applyHostContext({ displayMode: next });
        }
      } catch (err) {
        showToast("Display mode switch not supported");
      }
    }

    async updateModelContext(text, structuredContent) {
      const params = { content: [{ type: "text", text }] };
      if (structuredContent) params.structuredContent = structuredContent;
      try {
        await this.request("ui/update-model-context", params);
        showToast("Updated Claude context");
      } catch (_) {
        showToast("Context update unavailable");
      }
    }

    async sendMessage(text) {
      try {
        await this.request("ui/message", {
          role: "user",
          content: [{ type: "text", text }]
        });
        showToast("Sent to Claude");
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
      let lastW = 0;
      let lastH = 0;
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
      for (const [, entry] of this.pending.entries()) {
        clearTimeout(entry.timer);
      }
      this.pending.clear();
      window.removeEventListener("message", this._onMessage);
    }
  }

  // ---- Application State ----
  const state = {
    loading: false,
    loadingLabel: "",
    cancelledReason: null,
    error: null,
    programId: "",
    meta: null,
    memoryBlocks: [],
    functions: [],
    functionTotal: 0,
    imports: [],
    exports: [],
    entryPoints: [],
    classes: [],
    vtables: [],
    projects: [],
    activeTab: "memory",
    search: "",
    funcFilter: "all",
    symFilter: "all",
    preview: null, // { loading, target, c_code, signature, address, error }
    displayMode: "inline"
  };

  function normalizeBlock(b) {
    const perms = b && typeof b.permissions === "object" ? b.permissions : b || {};
    const r = Boolean(perms.read);
    const w = Boolean(perms.write);
    const x = Boolean(perms.execute);
    const code = (r ? "R" : "") + (w ? "W" : "") + (x ? "X" : "") || "---";
    return {
      name: b.name || "(unnamed)",
      start: b.start || "",
      end: b.end || "",
      size: Number(b.size) || 0,
      read: r,
      write: w,
      execute: x,
      permCode: code,
      isRwx: w && x,
      initialized: b.initialized !== undefined ? Boolean(b.initialized) : Boolean(b.is_initialized),
      type: b.type || ""
    };
  }

  function ingestData(payload) {
    if (!payload || typeof payload !== "object") return;
    if (payload.status === "error") {
      state.error = payload.error || "Unknown Ghidra error";
      return;
    }
    state.error = null;
    state.cancelledReason = null;

    if (payload.program_id) state.programId = String(payload.program_id);
    else if (payload.project_name && payload.program_name) {
      state.programId = payload.project_name + "/" + payload.program_name;
    }

    // Metadata fields
    const metaFields = [
      "program_name", "project_name", "language", "compiler",
      "executable_format", "executable_path", "image_base",
      "min_address", "max_address", "function_count", "md5", "cached",
      "total_memory_size"
    ];
    const hasMeta = metaFields.some(k => payload[k] !== undefined);
    if (hasMeta) {
      state.meta = Object.assign({}, state.meta || {}, payload);
    }

    // Memory blocks
    const rawBlocks = Array.isArray(payload.memory_blocks)
      ? payload.memory_blocks
      : (payload.memory && Array.isArray(payload.memory.memory_blocks) ? payload.memory.memory_blocks : null);
    if (rawBlocks) {
      state.memoryBlocks = rawBlocks.map(normalizeBlock);
    }

    // Functions
    const rawFuncs = Array.isArray(payload.functions)
      ? payload.functions
      : (payload.data && Array.isArray(payload.data.functions) ? payload.data.functions : null);
    if (rawFuncs) {
      state.functions = rawFuncs;
      state.functionTotal = Number(payload.total_count || rawFuncs.length);
    }

    // Symbols
    if (Array.isArray(payload.imports)) state.imports = payload.imports;
    if (Array.isArray(payload.exports)) state.exports = payload.exports;
    if (Array.isArray(payload.entry_points)) state.entryPoints = payload.entry_points;
    if (payload.symbols && typeof payload.symbols === "object" && !Array.isArray(payload.symbols)) {
      if (Array.isArray(payload.symbols.imports)) state.imports = payload.symbols.imports;
      if (Array.isArray(payload.symbols.exports)) state.exports = payload.symbols.exports;
      if (Array.isArray(payload.symbols.entry_points)) state.entryPoints = payload.symbols.entry_points;
    }

    // Classes
    if (Array.isArray(payload.classes)) state.classes = payload.classes;
    if (Array.isArray(payload.vtables)) state.vtables = payload.vtables;

    // Cached projects
    if (Array.isArray(payload.projects)) state.projects = payload.projects;
    else if (Array.isArray(payload.cached_projects)) state.projects = payload.cached_projects;

    // Pick best default tab based on payload contents
    if (rawFuncs && rawFuncs.length && !rawBlocks) {
      state.activeTab = "functions";
    } else if ((payload.imports || payload.exports || payload.entry_points) && !rawBlocks) {
      state.activeTab = "symbols";
    } else if ((payload.classes || payload.vtables) && !rawBlocks) {
      state.activeTab = "classes";
    } else if ((payload.projects || payload.cached_projects) && !rawBlocks) {
      state.activeTab = "projects";
    } else if (state.memoryBlocks.length) {
      state.activeTab = "memory";
    } else if (state.functions.length) {
      state.activeTab = "functions";
    } else if (state.projects.length) {
      state.activeTab = "projects";
    }
  }

  function permBadgeHtml(blk) {
    if (blk.isRwx) {
      return '<span class="badge badge-danger" title="Writable and Executable (security risk)">' + escapeHtml(blk.permCode) + ' !</span>';
    }
    if (blk.execute) {
      return '<span class="badge badge-ok">' + escapeHtml(blk.permCode) + '</span>';
    }
    if (blk.write) {
      return '<span class="badge badge-info">' + escapeHtml(blk.permCode) + '</span>';
    }
    return '<span class="badge badge-neutral">' + escapeHtml(blk.permCode) + '</span>';
  }

  function permSegClass(blk) {
    if (blk.isRwx) return "perm-rwx";
    if (blk.read && blk.execute) return "perm-rx";
    if (blk.read && blk.write) return "perm-rw";
    if (blk.execute) return "perm-x";
    if (blk.read) return "perm-r";
    return "perm-none";
  }

  function renderMemorySection() {
    if (!state.memoryBlocks.length) {
      return '<div class="empty-state">No memory segments loaded for this view.</div>';
    }
    const rwxBlocks = state.memoryBlocks.filter(b => b.isRwx);
    const totalSize = state.memoryBlocks.reduce((acc, b) => acc + Math.max(b.size, 1), 0);
    // Log-weighted width so tiny sections remain clickable
    const weights = state.memoryBlocks.map(b => Math.log2(Math.max(b.size, 16) + 1));
    const totalW = weights.reduce((a, b) => a + b, 0) || 1;

    let html = "";
    if (rwxBlocks.length) {
      html += '<div class="alert alert-danger" style="margin-bottom:10px">'
        + '<span><strong>RWX / WX Segments Detected (' + rwxBlocks.length + '):</strong> '
        + rwxBlocks.map(b => '<span class="mono">' + escapeHtml(b.name) + ' (' + escapeHtml(b.permCode) + ')</span>').join(", ")
        + '</span>'
        + '<button class="btn btn-sm" data-action="ask-rwx">Ask Claude to Inspect RWX</button>'
        + '</div>';
    }

    html += '<div class="mem-legend">'
      + '<span class="legend-item"><i class="legend-dot" style="background:#0f766e"></i>RX (Code)</span>'
      + '<span class="legend-item"><i class="legend-dot" style="background:#2563eb"></i>RW (Data)</span>'
      + '<span class="legend-item"><i class="legend-dot" style="background:#64748b"></i>R (Read-only)</span>'
      + '<span class="legend-item"><i class="legend-dot" style="background:#dc2626"></i>RWX/WX (Alert)</span>'
      + '<span class="legend-item" style="margin-left:auto">Total: <strong class="mono">' + escapeHtml(formatBytes(totalSize)) + '</strong> (' + state.memoryBlocks.length + ' segments)</span>'
      + '</div>';

    html += '<div class="mem-bar" role="img" aria-label="Memory segment map">';
    state.memoryBlocks.forEach((b, i) => {
      const pct = ((weights[i] / totalW) * 100).toFixed(2);
      const title = b.name + " [" + b.start + " - " + b.end + "] " + formatBytes(b.size) + " (" + b.permCode + ")";
      html += '<div class="mem-seg ' + permSegClass(b) + '" style="flex:' + pct + ' 1 0%" title="' + escapeHtml(title) + '" data-action="select-seg" data-seg="' + escapeHtml(b.name) + '" data-addr="' + escapeHtml(b.start) + '">'
        + escapeHtml(b.name) + '</div>';
    });
    html += '</div>';

    const q = state.search.trim().toLowerCase();
    const filtered = state.memoryBlocks.filter(b =>
      !q || b.name.toLowerCase().includes(q) || b.start.toLowerCase().includes(q) || b.permCode.toLowerCase().includes(q)
    );

    html += '<div class="toolbar">'
      + '<input class="search-input" data-role="search" placeholder="Filter segments by name, address, or perms (e.g. RWX, .text)..." value="' + escapeHtml(state.search) + '" />'
      + '</div>';

    html += '<div class="table-wrap"><table><thead><tr>'
      + '<th>Segment</th><th>Start</th><th>End</th><th>Size</th><th>Perms</th><th>Init</th>'
      + '</tr></thead><tbody>';
    for (const b of filtered) {
      html += '<tr class="' + (b.isRwx ? 'row-rwx ' : '') + 'row-clickable" data-action="select-seg" data-seg="' + escapeHtml(b.name) + '" data-addr="' + escapeHtml(b.start) + '">'
        + '<td class="mono" style="font-weight:600">' + escapeHtml(b.name) + '</td>'
        + '<td class="addr">' + escapeHtml(b.start) + '</td>'
        + '<td class="addr">' + escapeHtml(b.end) + '</td>'
        + '<td class="mono">' + escapeHtml(formatBytes(b.size)) + '</td>'
        + '<td>' + permBadgeHtml(b) + '</td>'
        + '<td>' + (b.initialized ? '<span class="badge badge-neutral">YES</span>' : '<span class="badge badge-warn">BSS/UNINIT</span>') + '</td>'
        + '</tr>';
    }
    html += '</tbody></table></div>';
    return html;
  }

  function renderFunctionsSection() {
    if (!state.functions.length) {
      return '<div class="empty-state">No function list in this payload. Ask Claude to run <code>inspect_program</code> with <code>view="functions"</code>.</div>';
    }
    const q = state.search.trim().toLowerCase();
    const filtered = state.functions.filter(f => {
      if (state.funcFilter === "user" && (f.is_external || f.is_thunk)) return false;
      if (state.funcFilter === "external" && !f.is_external) return false;
      if (state.funcFilter === "thunk" && !f.is_thunk) return false;
      if (!q) return true;
      return (
        (f.name || "").toLowerCase().includes(q) ||
        (f.address || "").toLowerCase().includes(q) ||
        (f.signature || "").toLowerCase().includes(q)
      );
    });

    let html = '<div class="toolbar">'
      + '<input class="search-input" data-role="search" placeholder="Search functions by name, address, or signature..." value="' + escapeHtml(state.search) + '" />'
      + '<div class="filter-pills">'
      + ['all', 'user', 'external', 'thunk'].map(k =>
          '<button class="pill' + (state.funcFilter === k ? ' active' : '') + '" data-action="func-filter" data-val="' + k + '">'
          + (k === 'all' ? 'All' : k.charAt(0).toUpperCase() + k.slice(1)) + '</button>'
        ).join("")
      + '</div></div>';

    html += '<div class="table-wrap"><table><thead><tr>'
      + '<th>Function</th><th>Address</th><th>Size</th><th>Signature</th><th>Actions</th>'
      + '</tr></thead><tbody>';

    for (const f of filtered) {
      const target = f.name || f.address || "";
      const tags = [];
      if (f.is_external) tags.push('<span class="badge badge-purple">EXT</span>');
      if (f.is_thunk) tags.push('<span class="badge badge-warn">THUNK</span>');
      html += '<tr class="row-clickable" data-action="preview-func" data-target="' + escapeHtml(target) + '">'
        + '<td class="mono" style="font-weight:600">' + escapeHtml(f.name || "(unnamed)") + (tags.length ? ' ' + tags.join(' ') : '') + '</td>'
        + '<td class="addr">' + escapeHtml(f.address || "") + '</td>'
        + '<td class="mono">' + escapeHtml(f.size !== undefined ? String(f.size) : "-") + '</td>'
        + '<td class="sig" title="' + escapeHtml(f.signature || "") + '">' + escapeHtml(f.signature || "") + '</td>'
        + '<td style="white-space:nowrap">'
        + '<button class="btn btn-sm btn-primary" data-action="preview-func" data-target="' + escapeHtml(target) + '">Decompile</button> '
        + '<button class="btn btn-sm" data-action="ask-decompile" data-target="' + escapeHtml(target) + '">Ask Claude</button>'
        + '</td>'
        + '</tr>';
    }
    html += '</tbody></table></div>';
    html += '<div style="margin-top:6px;font-size:11px;color:var(--text-muted)">Showing ' + filtered.length + ' of ' + state.functions.length
      + (state.functionTotal > state.functions.length ? ' (' + state.functionTotal + ' total in binary)' : '') + '</div>';
    return html;
  }

  function renderSymbolsSection() {
    const all = [];
    for (const ep of state.entryPoints) {
      all.push({ kind: "entry", name: ep.name, address: ep.address, detail: ep.signature || "Entry Point" });
    }
    for (const imp of state.imports) {
      all.push({ kind: "import", name: imp.name, address: imp.address || "", detail: imp.library || imp.original_name || "External" });
    }
    for (const exp of state.exports) {
      all.push({ kind: "export", name: exp.name, address: exp.address || "", detail: exp.signature || (exp.is_entry_point ? "Entry" : "Export") });
    }
    if (!all.length) {
      return '<div class="empty-state">No symbols loaded in this payload.</div>';
    }
    const q = state.search.trim().toLowerCase();
    const filtered = all.filter(s => {
      if (state.symFilter !== "all" && s.kind !== state.symFilter) return false;
      if (!q) return true;
      return (s.name || "").toLowerCase().includes(q) || (s.address || "").toLowerCase().includes(q) || (s.detail || "").toLowerCase().includes(q);
    });

    let html = '<div class="toolbar">'
      + '<input class="search-input" data-role="search" placeholder="Search imports, exports, libraries, addresses..." value="' + escapeHtml(state.search) + '" />'
      + '<div class="filter-pills">'
      + [['all', 'All'], ['import', 'Imports'], ['export', 'Exports'], ['entry', 'Entries']].map(([k, lbl]) =>
          '<button class="pill' + (state.symFilter === k ? ' active' : '') + '" data-action="sym-filter" data-val="' + k + '">' + lbl + '</button>'
        ).join("")
      + '</div></div>';

    html += '<div class="table-wrap"><table><thead><tr>'
      + '<th>Kind</th><th>Symbol</th><th>Address</th><th>Library / Signature</th><th>Action</th>'
      + '</tr></thead><tbody>';
    for (const s of filtered) {
      const badgeCls = s.kind === "import" ? "badge-purple" : (s.kind === "entry" ? "badge-ok" : "badge-info");
      html += '<tr>'
        + '<td><span class="badge ' + badgeCls + '">' + escapeHtml(s.kind.toUpperCase()) + '</span></td>'
        + '<td class="mono" style="font-weight:600">' + escapeHtml(s.name) + '</td>'
        + '<td class="addr">' + escapeHtml(s.address) + '</td>'
        + '<td class="sig" title="' + escapeHtml(s.detail) + '">' + escapeHtml(s.detail) + '</td>'
        + '<td><button class="btn btn-sm" data-action="ask-symbol" data-target="' + escapeHtml(s.name) + '" data-kind="' + escapeHtml(s.kind) + '">Trace</button></td>'
        + '</tr>';
    }
    html += '</tbody></table></div>';
    return html;
  }

  function renderClassesSection() {
    if (!state.classes.length && !state.vtables.length) {
      return '<div class="empty-state">No C++ / Objective-C classes or vtables in this payload.</div>';
    }
    const q = state.search.trim().toLowerCase();
    const filtered = state.classes.filter(c =>
      !q || (c.full_name || c.name || "").toLowerCase().includes(q) ||
      (c.methods || []).some(m => (m.name || "").toLowerCase().includes(q))
    );

    let html = '<div class="toolbar">'
      + '<input class="search-input" data-role="search" placeholder="Search classes or methods..." value="' + escapeHtml(state.search) + '" />'
      + '</div>';

    if (filtered.length) {
      html += '<div class="table-wrap">';
      for (const c of filtered) {
        const methods = Array.isArray(c.methods) ? c.methods : [];
        html += '<div class="class-item">'
          + '<div class="class-head">'
          + '<span class="mono" style="font-weight:650">' + escapeHtml(c.full_name || c.name) + '</span>'
          + '<span class="badge badge-neutral">' + methods.length + ' methods</span>'
          + '</div>';
        if (methods.length) {
          html += '<ul class="method-list">';
          for (const m of methods.slice(0, 25)) {
            html += '<li class="method-row" data-action="preview-func" data-target="' + escapeHtml(m.name || m.address || "") + '">'
              + '<span class="mono">' + escapeHtml(m.name) + (m.is_virtual ? ' <span class="badge badge-purple">virtual</span>' : '') + '</span>'
              + '<span class="addr">' + escapeHtml(m.address || "") + '</span>'
              + '</li>';
          }
          html += '</ul>';
        }
        html += '</div>';
      }
      html += '</div>';
    }

    if (state.vtables.length) {
      html += '<div style="margin-top:10px;font-weight:650;font-size:12px">Vtables (' + state.vtables.length + ')</div>'
        + '<div class="table-wrap" style="margin-top:6px"><table><thead><tr><th>Vtable</th><th>Address</th><th>Entries</th></tr></thead><tbody>';
      for (const v of state.vtables) {
        html += '<tr><td class="mono">' + escapeHtml(v.name) + '</td><td class="addr">' + escapeHtml(v.address || "") + '</td><td class="mono">' + escapeHtml(String(v.entry_count || (v.entries ? v.entries.length : 0))) + '</td></tr>';
      }
      html += '</tbody></table></div>';
    }
    return html;
  }

  function renderProjectsSection() {
    if (!state.projects.length) {
      return '<div class="empty-state">No cached projects found in workspace.</div>';
    }
    const q = state.search.trim().toLowerCase();
    const filtered = state.projects.filter(p =>
      !q || (p.program_id || "").toLowerCase().includes(q) || (p.project_name || "").toLowerCase().includes(q) || (p.language || "").toLowerCase().includes(q)
    );

    let html = '<div class="toolbar">'
      + '<input class="search-input" data-role="search" placeholder="Filter cached Ghidra projects..." value="' + escapeHtml(state.search) + '" />'
      + '</div>';

    html += '<div class="table-wrap"><table><thead><tr>'
      + '<th>Program ID</th><th>Arch / Language</th><th>Format</th><th>Functions</th><th>Action</th>'
      + '</tr></thead><tbody>';
    for (const p of filtered) {
      const pid = p.program_id || (p.project_name + (p.program_name ? "/" + p.program_name : ""));
      html += '<tr>'
        + '<td class="mono" style="font-weight:600">' + escapeHtml(pid) + '</td>'
        + '<td class="mono">' + escapeHtml(p.language || "-") + '</td>'
        + '<td>' + escapeHtml(p.executable_format || "-") + '</td>'
        + '<td class="mono">' + escapeHtml(p.function_count !== undefined && p.function_count !== null ? String(p.function_count) : "-") + '</td>'
        + '<td><button class="btn btn-sm btn-primary" data-action="inspect-project" data-pid="' + escapeHtml(pid) + '">Inspect</button></td>'
        + '</tr>';
    }
    html += '</tbody></table></div>';
    return html;
  }

  function renderPreviewDrawer() {
    const pv = state.preview;
    if (!pv) return "";
    let body = "";
    if (pv.loading) {
      body = '<div style="padding:14px;display:flex;align-items:center;gap:8px;color:var(--text-secondary)"><span class="spinner"></span>Decompiling <span class="mono">' + escapeHtml(pv.target) + '</span>...</div>';
    } else if (pv.error) {
      body = '<div style="padding:10px;color:var(--danger)">' + escapeHtml(pv.error) + '</div>';
    } else {
      body = '<pre class="preview-code">' + escapeHtml(pv.c_code || "// No C code returned") + '</pre>';
    }
    return '<div class="preview-box">'
      + '<div class="preview-head">'
      + '<span>Quick Preview: <span class="mono">' + escapeHtml(pv.target) + '</span>'
      + (pv.address ? ' <span class="badge badge-neutral">' + escapeHtml(pv.address) + '</span>' : '') + '</span>'
      + '<span style="display:flex;gap:6px">'
      + '<button class="btn btn-sm btn-primary" data-action="ask-decompile" data-target="' + escapeHtml(pv.target) + '">Analyze in Chat</button>'
      + '<button class="btn btn-sm" data-action="close-preview">Close</button>'
      + '</span></div>'
      + body + '</div>';
  }

  function render() {
    const app = document.getElementById("app");
    if (!app) return;

    const hasAnyData = Boolean(
      state.meta || state.memoryBlocks.length || state.functions.length ||
      state.imports.length || state.exports.length || state.classes.length || state.projects.length
    );

    if (!hasAnyData && state.loading) {
      app.innerHTML = '<div class="empty-state">'
        + '<div class="spinner" style="margin-bottom:10px"></div>'
        + '<h3>Analyzing Binary...</h3>'
        + '<div class="mono">' + escapeHtml(state.loadingLabel || "Running Ghidra headless...") + '</div>'
        + '</div>';
      return;
    }

    if (!hasAnyData && state.error) {
      app.innerHTML = '<div class="alert alert-danger"><span>' + escapeHtml(state.error) + '</span></div>';
      return;
    }

    if (!hasAnyData && state.cancelledReason) {
      app.innerHTML = '<div class="alert alert-warn"><span>Analysis cancelled: ' + escapeHtml(state.cancelledReason) + '</span></div>';
      return;
    }

    if (!hasAnyData) {
      app.innerHTML = '<div class="empty-state"><h3>Ghidra Binary Overview</h3><div>Waiting for binary analysis or program inspection results...</div></div>';
      return;
    }

    const m = state.meta || {};
    const title = m.program_name || state.programId || (state.projects.length ? "Workspace Projects" : "Binary Overview");
    const isFs = state.displayMode === "fullscreen";

    let html = "";

    if (state.loading) {
      html += '<div class="alert alert-info"><span><span class="spinner" style="vertical-align:middle;margin-right:6px"></span>'
        + escapeHtml(state.loadingLabel || "Updating...") + '</span></div>';
    }
    if (state.error) {
      html += '<div class="alert alert-danger"><span>' + escapeHtml(state.error) + '</span></div>';
    }
    if (state.cancelledReason) {
      html += '<div class="alert alert-warn"><span>Cancelled: ' + escapeHtml(state.cancelledReason) + '</span></div>';
    }

    // Header
    html += '<div class="header"><div class="header-main">'
      + '<div class="title-row">'
      + '<h1 class="title">' + escapeHtml(title) + '</h1>'
      + (m.cached === true ? '<span class="badge badge-ok">CACHED</span>' : (m.cached === false ? '<span class="badge badge-info">FRESH</span>' : ''))
      + (m.executable_format ? '<span class="badge badge-neutral">' + escapeHtml(m.executable_format) + '</span>' : '')
      + '</div>'
      + '<div class="subtitle">'
      + (state.programId ? '<span>ID: <strong>' + escapeHtml(state.programId) + '</strong> <button class="btn btn-sm" data-action="copy" data-val="' + escapeHtml(state.programId) + '">Copy</button></span>' : '')
      + (m.md5 ? '<span title="' + escapeHtml(m.md5) + '">MD5: ' + escapeHtml(String(m.md5).slice(0, 12)) + '...</span>' : '')
      + '</div></div>'
      + '<div class="header-actions">'
      + '<button class="btn" data-action="push-context">Sync to Claude</button>'
      + '<button class="btn" data-action="toggle-fs">' + (isFs ? 'Exit Fullscreen' : 'Fullscreen') + '</button>'
      + '</div></div>';

    // KPI metadata cards
    if (state.meta) {
      const fnCount = m.function_count !== undefined ? m.function_count : (state.functionTotal || state.functions.length);
      html += '<div class="stats-grid">'
        + '<div class="stat-card"><div class="stat-label">Architecture</div><div class="stat-value" title="' + escapeHtml(m.language || "-") + '">' + escapeHtml(m.language || "-") + '</div></div>'
        + '<div class="stat-card"><div class="stat-label">Compiler</div><div class="stat-value">' + escapeHtml(m.compiler || "-") + '</div></div>'
        + '<div class="stat-card"><div class="stat-label">Image Base</div><div class="stat-value">' + escapeHtml(m.image_base || "-") + '</div></div>'
        + '<div class="stat-card"><div class="stat-label">Functions</div><div class="stat-value">' + escapeHtml(fnCount !== undefined ? String(fnCount) : "-") + '</div></div>'
        + '<div class="stat-card"><div class="stat-label">Segments</div><div class="stat-value">' + escapeHtml(String(state.memoryBlocks.length)) + '</div></div>'
        + '</div>';
    }

    // Tabs
    const symCount = state.imports.length + state.exports.length + state.entryPoints.length;
    const tabs = [];
    if (state.memoryBlocks.length || state.activeTab === "memory") {
      tabs.push({ id: "memory", label: "Memory Map", count: state.memoryBlocks.length });
    }
    if (state.functions.length || state.activeTab === "functions") {
      tabs.push({ id: "functions", label: "Functions", count: state.functions.length });
    }
    if (symCount || state.activeTab === "symbols") {
      tabs.push({ id: "symbols", label: "Symbols", count: symCount });
    }
    if (state.classes.length || state.vtables.length || state.activeTab === "classes") {
      tabs.push({ id: "classes", label: "Classes", count: state.classes.length });
    }
    if (state.projects.length || state.activeTab === "projects") {
      tabs.push({ id: "projects", label: "Projects", count: state.projects.length });
    }
    if (!tabs.length) {
      tabs.push({ id: "memory", label: "Memory Map", count: 0 });
    }

    html += '<div class="tabs" role="tablist">';
    for (const t of tabs) {
      html += '<button class="tab' + (state.activeTab === t.id ? ' active' : '') + '" role="tab" data-action="tab" data-tab="' + t.id + '">'
        + escapeHtml(t.label) + '<span class="tab-count">' + t.count + '</span></button>';
    }
    html += '</div>';

    // Active panel
    html += '<div class="card"><div class="card-body">';
    if (state.activeTab === "memory") html += renderMemorySection();
    else if (state.activeTab === "functions") html += renderFunctionsSection();
    else if (state.activeTab === "symbols") html += renderSymbolsSection();
    else if (state.activeTab === "classes") html += renderClassesSection();
    else if (state.activeTab === "projects") html += renderProjectsSection();
    html += '</div></div>';

    html += renderPreviewDrawer();

    app.innerHTML = html;

    // Restore focus to search input if user was typing
    const searchEl = app.querySelector('input[data-role="search"]');
    if (searchEl && state._focusSearch) {
      searchEl.focus();
      const len = searchEl.value.length;
      try { searchEl.setSelectionRange(len, len); } catch (_) {}
    }
  }

  async function handlePreviewFunction(target) {
    if (!target) return;
    if (!state.programId) {
      await bridge.sendMessage("Decompile function `" + target + "` and explain what it does.");
      return;
    }
    state.preview = { loading: true, target, c_code: "", address: "", error: null };
    render();
    try {
      const res = await bridge.callTool("ui_refresh_function", {
        program_id: state.programId,
        target: target,
        view: "decompile"
      });
      const payload = extractPayload(res);
      if (res && res.isError) {
        state.preview = { loading: false, target, error: extractErrorText(res, payload) };
      } else if (payload && (payload.c_code || (payload.decompile && payload.decompile.c_code))) {
        const d = payload.decompile || payload;
        state.preview = {
          loading: false,
          target: d.function_name || target,
          address: d.address || "",
          signature: d.signature || "",
          c_code: d.c_code || ""
        };
      } else {
        state.preview = { loading: false, target, error: (payload && payload.error) || "No decompiled output returned." };
      }
      render();
    } catch (err) {
      // Fallback: ask Claude to decompile it
      state.preview = null;
      render();
      await bridge.sendMessage("Decompile `" + target + "` in program `" + state.programId + "`.");
    }
  }

  // Event delegation
  document.addEventListener("input", (e) => {
    const t = e.target;
    if (t && t.getAttribute && t.getAttribute("data-role") === "search") {
      state.search = t.value;
      state._focusSearch = true;
      render();
    }
  });

  document.addEventListener("click", (e) => {
    state._focusSearch = false;
    const btn = e.target && e.target.closest ? e.target.closest("[data-action]") : null;
    if (!btn) return;
    const action = btn.getAttribute("data-action");
    if (action === "toggle-fs") {
      bridge.toggleDisplayMode();
    } else if (action === "copy") {
      copyText(btn.getAttribute("data-val") || "");
    } else if (action === "tab") {
      state.activeTab = btn.getAttribute("data-tab") || "memory";
      state.search = "";
      render();
    } else if (action === "func-filter") {
      state.funcFilter = btn.getAttribute("data-val") || "all";
      render();
    } else if (action === "sym-filter") {
      state.symFilter = btn.getAttribute("data-val") || "all";
      render();
    } else if (action === "preview-func") {
      e.stopPropagation();
      handlePreviewFunction(btn.getAttribute("data-target"));
    } else if (action === "ask-decompile") {
      e.stopPropagation();
      const target = btn.getAttribute("data-target") || "";
      const suffix = state.programId ? " in `" + state.programId + "`" : "";
      bridge.sendMessage("Decompile and explain function `" + target + "`" + suffix + ".");
    } else if (action === "ask-symbol") {
      const target = btn.getAttribute("data-target") || "";
      const kind = btn.getAttribute("data-kind") || "symbol";
      const suffix = state.programId ? " in `" + state.programId + "`" : "";
      bridge.sendMessage("Trace references and usage of " + kind + " `" + target + "`" + suffix + ".");
    } else if (action === "ask-rwx") {
      const rwx = state.memoryBlocks.filter(b => b.isRwx).map(b => b.name + "@" + b.start).join(", ");
      const suffix = state.programId ? " in `" + state.programId + "`" : "";
      bridge.sendMessage("Investigate the writable+executable segments (" + rwx + ")" + suffix + " for potential shellcode, JIT, or unpacking behavior.");
    } else if (action === "select-seg") {
      const seg = btn.getAttribute("data-seg") || "";
      const addr = btn.getAttribute("data-addr") || "";
      bridge.updateModelContext(
        "User selected memory segment " + seg + " at " + addr + (state.programId ? " (" + state.programId + ")" : ""),
        { program_id: state.programId, segment: seg, address: addr }
      );
    } else if (action === "inspect-project") {
      const pid = btn.getAttribute("data-pid") || "";
      bridge.sendMessage("Inspect the cached Ghidra program `" + pid + "` (memory map and top functions).");
    } else if (action === "close-preview") {
      state.preview = null;
      render();
    } else if (action === "push-context") {
      const m = state.meta || {};
      const rwx = state.memoryBlocks.filter(b => b.isRwx).map(b => b.name);
      const summary = "Binary Overview: " + (state.programId || m.program_name || "unknown")
        + " | arch=" + (m.language || "?")
        + " | format=" + (m.executable_format || "?")
        + " | functions=" + (m.function_count ?? state.functions.length)
        + " | segments=" + state.memoryBlocks.length
        + (rwx.length ? " | RWX=" + rwx.join(",") : "");
      bridge.updateModelContext(summary, {
        program_id: state.programId,
        language: m.language,
        function_count: m.function_count ?? state.functions.length,
        rwx_segments: rwx
      });
    }
  });

  const bridge = new McpAppBridge("ghidra-binary-overview", {
    onToolInput(params, isPartial) {
      const args = (params && params.arguments) || {};
      if (args.program_id) state.programId = String(args.program_id);
      const target = args.binary_path || args.program_id || args.view || "binary";
      state.loading = true;
      state.loadingLabel = (isPartial ? "Preparing " : "Loading ") + String(target) + "...";
      state.cancelledReason = null;
      render();
    },
    onToolResult(result) {
      state.loading = false;
      const payload = extractPayload(result);
      if (result && result.isError) {
        state.error = extractErrorText(result, payload);
      } else if (payload) {
        ingestData(payload);
      } else {
        state.error = "Received empty or unparseable tool result.";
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
