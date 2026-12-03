"""
MCP App UI (`ui://ghidra/code-viewer.html`) for interactive code inspection
(`inspect_code`: decompiled C, disassembly, and control flow graph).

Self-contained HTML5/CSS/JS/SVG application implementing the MCP Apps
`io.modelcontextprotocol/ui` (Stable `2026-01-26`) specification with zero
external dependencies.
"""

from __future__ import annotations

UI_CODE_VIEWER_HTML: str = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Ghidra Code Viewer</title>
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
    --radius-sm: var(--border-radius-sm, 5px);
    --radius-md: var(--border-radius-md, 8px);
    --font-ui: var(--font-sans, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif);
    --font-code: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace);
    /* Syntax tokens (light) */
    --syn-kw: #cf222e;
    --syn-type: #0550ae;
    --syn-str: #0a3069;
    --syn-num: #0550ae;
    --syn-cmt: #6e7781;
    --syn-fn: #8250df;
    --syn-pre: #953800;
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
      --purple: #d2a8ff;
      --syn-kw: #ff7b72;
      --syn-type: #79c0ff;
      --syn-str: #a5d6ff;
      --syn-num: #79c0ff;
      --syn-cmt: #8b949e;
      --syn-fn: #d2a8ff;
      --syn-pre: #ffa657;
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
    --purple: #d2a8ff;
    --syn-kw: #ff7b72;
    --syn-type: #79c0ff;
    --syn-str: #a5d6ff;
    --syn-num: #79c0ff;
    --syn-cmt: #8b949e;
    --syn-fn: #d2a8ff;
    --syn-pre: #ffa657;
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

  :root[data-display-mode="fullscreen"] .app-shell {
    min-height: 100vh;
  }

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
  .signature {
    font-family: var(--font-code);
    font-size: 11px;
    color: var(--text-secondary);
    margin-top: 3px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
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
  }
  .badge-info { background: var(--accent-bg); color: var(--accent); border-color: rgba(9,105,218,0.28); }

  /* Tabs */
  .tab-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    border-bottom: 1px solid var(--border-primary);
    flex-wrap: wrap;
  }
  .tabs { display: flex; gap: 2px; overflow-x: auto; }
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
  .tab.active { color: var(--accent); border-bottom-color: var(--accent); }
  .tab-pill {
    font-family: var(--font-code);
    font-size: 10px;
    padding: 1px 5px;
    border-radius: 999px;
    background: var(--bg-tertiary);
    color: var(--text-secondary);
  }

  /* Quick Annotate bar */
  .annotate-bar {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    background: var(--bg-secondary);
    border: 1px solid var(--border-primary);
    border-radius: var(--radius-md);
    padding: 7px 9px;
  }
  .annotate-bar label {
    font-size: 11px;
    font-weight: 650;
    color: var(--text-secondary);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  .input, .select {
    border: 1px solid var(--border-primary);
    background: var(--bg-primary);
    color: var(--text-primary);
    border-radius: var(--radius-sm);
    padding: 4px 7px;
    font-size: 12px;
    font-family: var(--font-code);
  }
  .input:focus, .select:focus { outline: 2px solid var(--accent-bg); border-color: var(--accent); }
  .input-target { width: 145px; }
  .input-value { flex: 1 1 160px; min-width: 130px; font-family: var(--font-ui); }

  /* Decompile split view */
  .decompile-layout {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 215px;
    gap: 10px;
    align-items: start;
  }
  @media (max-width: 680px) {
    .decompile-layout { grid-template-columns: minmax(0, 1fr); }
  }

  .code-panel {
    border: 1px solid var(--border-primary);
    border-radius: var(--radius-md);
    background: var(--bg-primary);
    overflow: auto;
    max-height: 430px;
  }
  :root[data-display-mode="fullscreen"] .code-panel { max-height: 68vh; }

  .code-table {
    width: 100%;
    border-collapse: collapse;
    font-family: var(--font-code);
    font-size: 12px;
    line-height: 1.5;
  }
  .code-row { cursor: default; }
  .code-row:hover { background: var(--bg-secondary); }
  .code-row.selected { background: var(--accent-bg); }
  .ln {
    width: 42px;
    min-width: 42px;
    text-align: right;
    padding: 0 8px 0 6px;
    color: var(--text-muted);
    user-select: none;
    border-right: 1px solid var(--border-secondary);
    vertical-align: top;
    font-variant-numeric: tabular-nums;
    cursor: pointer;
  }
  .code-cell {
    padding: 0 10px;
    white-space: pre;
    vertical-align: top;
  }

  .tok-kw { color: var(--syn-kw); font-weight: 600; }
  .tok-type { color: var(--syn-type); }
  .tok-str { color: var(--syn-str); }
  .tok-num { color: var(--syn-num); }
  .tok-cmt { color: var(--syn-cmt); font-style: italic; }
  .tok-pre { color: var(--syn-pre); }
  .tok-fn {
    color: var(--syn-fn);
    cursor: pointer;
    text-decoration: underline;
    text-decoration-style: dotted;
    text-underline-offset: 2px;
  }
  .tok-fn:hover { text-decoration-style: solid; }

  .sidebar {
    border: 1px solid var(--border-primary);
    border-radius: var(--radius-md);
    background: var(--bg-secondary);
    overflow: hidden;
    max-height: 430px;
    display: flex;
    flex-direction: column;
  }
  :root[data-display-mode="fullscreen"] .sidebar { max-height: 68vh; }
  .sidebar-head {
    padding: 7px 9px;
    font-size: 11.5px;
    font-weight: 650;
    border-bottom: 1px solid var(--border-secondary);
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  .sidebar-list { overflow-y: auto; padding: 4px; display: flex; flex-direction: column; gap: 3px; }
  .var-item {
    padding: 5px 7px;
    border-radius: var(--radius-sm);
    background: var(--bg-primary);
    border: 1px solid var(--border-secondary);
    cursor: pointer;
    font-family: var(--font-code);
    font-size: 11px;
  }
  .var-item:hover { border-color: var(--accent); }
  .var-name { font-weight: 700; color: var(--text-primary); }
  .var-meta { color: var(--text-secondary); font-size: 10.5px; margin-top: 1px; word-break: break-all; }

  /* Disassembly */
  .disasm-wrap {
    border: 1px solid var(--border-primary);
    border-radius: var(--radius-md);
    overflow: auto;
    max-height: 430px;
    background: var(--bg-primary);
  }
  :root[data-display-mode="fullscreen"] .disasm-wrap { max-height: 68vh; }

  .disasm-table {
    width: 100%;
    border-collapse: collapse;
    font-family: var(--font-code);
    font-size: 11.5px;
    font-variant-numeric: tabular-nums;
  }
  .disasm-table th {
    position: sticky;
    top: 0;
    background: var(--bg-secondary);
    color: var(--text-secondary);
    font-family: var(--font-ui);
    font-size: 11px;
    font-weight: 600;
    text-align: left;
    padding: 6px 8px;
    border-bottom: 1px solid var(--border-primary);
    z-index: 1;
  }
  .disasm-table td {
    padding: 3.5px 8px;
    border-bottom: 1px solid var(--border-secondary);
    white-space: nowrap;
  }
  .disasm-table tbody tr { cursor: pointer; }
  .disasm-table tbody tr:hover { background: var(--bg-secondary); }
  .disasm-table tbody tr.selected { background: var(--accent-bg); }
  .asm-addr { color: var(--accent); }
  .asm-bytes { color: var(--text-muted); font-size: 11px; }
  .asm-mnem { font-weight: 700; }
  .asm-mnem.mn-call { color: var(--syn-fn); }
  .asm-mnem.mn-jmp { color: var(--warn); }
  .asm-mnem.mn-ret { color: var(--danger); }
  .asm-mnem.mn-cmp { color: var(--ok); }
  .asm-mnem.mn-stack { color: var(--syn-type); }
  .asm-ops { color: var(--text-primary); }
  .asm-cmt { color: var(--syn-cmt); font-style: italic; }

  /* CFG Viewer */
  .cfg-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    padding: 6px 8px;
    background: var(--bg-secondary);
    border: 1px solid var(--border-primary);
    border-bottom: none;
    border-radius: var(--radius-md) var(--radius-md) 0 0;
    font-size: 11px;
  }
  .cfg-legend { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; color: var(--text-secondary); }
  .cfg-legend span { display: inline-flex; align-items: center; gap: 4px; }
  .cfg-swatch { width: 12px; height: 3px; border-radius: 2px; display: inline-block; }

  .cfg-stage {
    position: relative;
    height: 410px;
    border: 1px solid var(--border-primary);
    border-radius: 0 0 var(--radius-md) var(--radius-md);
    background: var(--bg-primary);
    overflow: hidden;
    cursor: grab;
    user-select: none;
  }
  :root[data-display-mode="fullscreen"] .cfg-stage { height: 64vh; }
  .cfg-stage:active { cursor: grabbing; }
  .cfg-svg { width: 100%; height: 100%; display: block; }

  .cfg-inspector {
    margin-top: 8px;
    border: 1px solid var(--border-primary);
    border-radius: var(--radius-md);
    background: var(--bg-secondary);
    padding: 8px 10px;
  }
  .cfg-inspector pre {
    margin: 6px 0 0;
    padding: 7px 9px;
    background: var(--bg-primary);
    border: 1px solid var(--border-secondary);
    border-radius: var(--radius-sm);
    font-family: var(--font-code);
    font-size: 11px;
    max-height: 150px;
    overflow: auto;
  }

  .alert {
    padding: 8px 10px;
    border-radius: var(--radius-md);
    font-size: 12px;
    border: 1px solid var(--border-primary);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .alert-danger { background: var(--danger-bg); border-color: var(--danger); color: var(--danger); }
  .alert-warn { background: var(--warn-bg); border-color: var(--warn); color: var(--warn); }
  .alert-info { background: var(--accent-bg); border-color: var(--accent); color: var(--accent); }

  .empty-state { text-align: center; padding: 30px 14px; color: var(--text-secondary); }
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
    <h3>Ghidra Code Viewer</h3>
    <div>Waiting for decompilation, disassembly, or CFG data...</div>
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
    showToast._t = setTimeout(() => el.classList.remove("show"), 2300);
  }

  async function copyText(text) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        showToast("Copied to clipboard");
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
    if (result.c_code || result.instructions || result.basic_blocks || result.decompile || result.disassembly || result.cfg || result.status) {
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
      } catch (_) {}
    }

    async sendMessage(text) {
      try {
        await this.request("ui/message", { role: "user", content: [{ type: "text", text }] });
      } catch (_) {
        showToast("Unable to send message to host");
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

  // ---- Lightweight XSS-safe C Syntax Highlighter ----
  const C_KEYWORDS = new Set([
    "if", "else", "for", "while", "do", "switch", "case", "default", "break",
    "continue", "return", "goto", "sizeof", "struct", "union", "enum", "typedef",
    "const", "static", "extern", "volatile", "register", "inline", "restrict",
    "true", "false", "NULL", "nullptr"
  ]);
  const C_TYPES = new Set([
    "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned",
    "bool", "_Bool", "size_t", "ssize_t", "ptrdiff_t", "intptr_t", "uintptr_t",
    "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "undefined", "undefined1", "undefined2", "undefined4", "undefined8", "undefined16",
    "byte", "sbyte", "ushort", "uint", "ulong", "ulonglong", "longlong", "code", "pointer",
    "wchar_t", "wchar16", "wchar32", "BOOL", "BYTE", "WORD", "DWORD", "QWORD",
    "HANDLE", "LPVOID", "LPCSTR", "LPSTR", "LPCWSTR", "LPWSTR", "FILE"
  ]);

  const C_TOKEN_RE = /\/\*[\s\S]*?\*\/|\/\/[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|#[ \t]*[A-Za-z_]\w*|0[xX][0-9a-fA-F]+[uUlL]*|\b\d+(?:\.\d+)?[uUlLfF]*\b|[A-Za-z_][A-Za-z0-9_:]*/g;

  function highlightCLine(line, inBlockComment) {
    let out = "";
    let idx = 0;
    const len = line.length;

    if (inBlockComment) {
      const end = line.indexOf("*/");
      if (end === -1) {
        return { html: '<span class="tok-cmt">' + escapeHtml(line) + '</span>', inBlockComment: true };
      }
      out += '<span class="tok-cmt">' + escapeHtml(line.slice(0, end + 2)) + '</span>';
      idx = end + 2;
      inBlockComment = false;
    }

    const rest = line.slice(idx);
    let last = 0;
    C_TOKEN_RE.lastIndex = 0;
    let m;
    while ((m = C_TOKEN_RE.exec(rest)) !== null) {
      if (m.index > last) {
        const plain = rest.slice(last, m.index);
        // Check unclosed block comment start
        const bcStart = plain.indexOf("/*");
        if (bcStart !== -1) {
          out += escapeHtml(plain.slice(0, bcStart));
          out += '<span class="tok-cmt">' + escapeHtml(plain.slice(bcStart) + rest.slice(m.index)) + '</span>';
          return { html: out, inBlockComment: true };
        }
        out += escapeHtml(plain);
      }

      const tok = m[0];
      const nextPos = m.index + tok.length;
      if (tok.startsWith("/*") || tok.startsWith("//")) {
        out += '<span class="tok-cmt">' + escapeHtml(tok) + '</span>';
      } else if (tok.startsWith('"') || tok.startsWith("'")) {
        out += '<span class="tok-str">' + escapeHtml(tok) + '</span>';
      } else if (tok.startsWith("#")) {
        out += '<span class="tok-pre">' + escapeHtml(tok) + '</span>';
      } else if (/^(?:0[xX]|\d)/.test(tok)) {
        out += '<span class="tok-num">' + escapeHtml(tok) + '</span>';
      } else if (C_KEYWORDS.has(tok)) {
        out += '<span class="tok-kw">' + escapeHtml(tok) + '</span>';
      } else if (C_TYPES.has(tok)) {
        out += '<span class="tok-type">' + escapeHtml(tok) + '</span>';
      } else {
        // Check if followed by '(' (function call / declaration)
        const after = rest.slice(nextPos);
        if (/^[ \t]*\(/.test(after)) {
          out += '<span class="tok-fn" data-action="jump-fn" data-target="' + escapeHtml(tok) + '" title="Inspect ' + escapeHtml(tok) + '">' + escapeHtml(tok) + '</span>';
        } else {
          out += escapeHtml(tok);
        }
      }
      last = nextPos;
    }

    if (last < rest.length) {
      const tail = rest.slice(last);
      const bcStart = tail.indexOf("/*");
      if (bcStart !== -1) {
        out += escapeHtml(tail.slice(0, bcStart));
        out += '<span class="tok-cmt">' + escapeHtml(tail.slice(bcStart)) + '</span>';
        inBlockComment = true;
      } else {
        out += escapeHtml(tail);
      }
    }

    return { html: out || " ", inBlockComment };
  }

  function mnemonicClass(m) {
    const u = String(m || "").toUpperCase();
    if (u.startsWith("CALL") || u === "BL" || u === "BLR" || u === "BLX" || u === "JAL" || u === "JALR") return "mn-call";
    if (u.startsWith("RET") || u === "BX" || u === "IRET") return "mn-ret";
    if (u.startsWith("J") || u === "B" || u.startsWith("B.") || u.startsWith("CBZ") || u.startsWith("CBNZ") || u.startsWith("BEQ") || u.startsWith("BNE")) return "mn-jmp";
    if (u.startsWith("CMP") || u.startsWith("TEST") || u.startsWith("TST")) return "mn-cmp";
    if (u.startsWith("PUSH") || u.startsWith("POP") || u === "LEAVE" || u === "ENTER") return "mn-stack";
    return "";
  }

  // ---- CFG Layout & SVG Renderer ----
  function edgeStyleForType(type, isBackEdge) {
    if (isBackEdge) return { color: "#ef4444", dash: "5,3", marker: "arr-back", label: "loop" };
    const t = String(type || "").toUpperCase();
    if (t.includes("CONDITIONAL")) return { color: "#10b981", dash: "", marker: "arr-cond", label: "cond" };
    if (t.includes("FALL_THROUGH") || t.includes("FALLTHROUGH")) return { color: "#3b82f6", dash: "", marker: "arr-fall", label: "fall" };
    if (t.includes("CALL")) return { color: "#a855f7", dash: "3,2", marker: "arr-call", label: "call" };
    if (t.includes("UNCONDITIONAL") || t.includes("JUMP")) return { color: "#f59e0b", dash: "", marker: "arr-jump", label: "jmp" };
    return { color: "#64748b", dash: "", marker: "arr-other", label: t.toLowerCase() };
  }

  function computeCfgLayout(blocks, edges, entryAddress) {
    const byId = new Map();
    blocks.forEach((b, i) => {
      const id = String(b.start || b.name || i);
      byId.set(id, { id, block: b, index: i, layer: -1, col: 0, x: 0, y: 0, w: 230, h: 64 });
    });

    const adj = new Map();
    const indeg = new Map();
    for (const id of byId.keys()) { adj.set(id, []); indeg.set(id, 0); }

    const validEdges = [];
    for (const e of (edges || [])) {
      const from = String(e.from || "");
      const to = String(e.to || "");
      if (byId.has(from) && byId.has(to)) {
        adj.get(from).push(to);
        indeg.set(to, (indeg.get(to) || 0) + 1);
        validEdges.push({ from, to, type: e.type || "" });
      }
    }

    // Choose roots: matching entryAddress, then indegree 0, then first block
    const roots = [];
    if (entryAddress && byId.has(String(entryAddress))) roots.push(String(entryAddress));
    for (const [id, deg] of indeg.entries()) {
      if (deg === 0 && !roots.includes(id)) roots.push(id);
    }
    if (!roots.length && byId.size) roots.push(Array.from(byId.keys())[0]);

    // BFS layering with cycle safety
    const queue = [];
    for (const r of roots) {
      byId.get(r).layer = 0;
      queue.push(r);
    }
    const visitedOrder = new Set(roots);
    while (queue.length) {
      const cur = queue.shift();
      const curLayer = byId.get(cur).layer;
      for (const nxt of adj.get(cur) || []) {
        const node = byId.get(nxt);
        if (!visitedOrder.has(nxt)) {
          node.layer = curLayer + 1;
          visitedOrder.add(nxt);
          queue.push(nxt);
        }
      }
    }
    // Any unreachable blocks
    for (const node of byId.values()) {
      if (node.layer < 0) node.layer = 0;
    }

    // Group by layer & compute node sizes
    const layers = new Map();
    for (const node of byId.values()) {
      const insns = Array.isArray(node.block.instructions) ? node.block.instructions : [];
      const shown = Math.min(insns.length, 6);
      const extra = insns.length > 6 ? 1 : 0;
      node.h = 30 + (shown + extra) * 15 + 10;
      node.w = 240;
      if (!layers.has(node.layer)) layers.set(node.layer, []);
      layers.get(node.layer).push(node);
    }

    const sortedLayers = Array.from(layers.keys()).sort((a, b) => a - b);
    const gapX = 36;
    const gapY = 48;
    let curY = 24;
    let maxW = 0;

    // First compute layer widths to center them
    const layerWidths = new Map();
    for (const l of sortedLayers) {
      const row = layers.get(l);
      const w = row.length * 240 + Math.max(0, row.length - 1) * gapX;
      layerWidths.set(l, w);
      if (w > maxW) maxW = w;
    }
    const canvasW = Math.max(maxW + 80, 540);

    for (const l of sortedLayers) {
      const row = layers.get(l);
      const rowW = layerWidths.get(l);
      let curX = (canvasW - rowW) / 2;
      let maxH = 0;
      for (const node of row) {
        node.x = curX;
        node.y = curY;
        curX += node.w + gapX;
        if (node.h > maxH) maxH = node.h;
      }
      curY += maxH + gapY;
    }

    return {
      nodes: Array.from(byId.values()),
      byId,
      edges: validEdges,
      width: canvasW,
      height: Math.max(curY + 24, 300)
    };
  }

  // ---- Application State ----
  const state = {
    loading: false,
    loadingLabel: "",
    error: null,
    cancelledReason: null,
    programId: "",
    target: "",
    functionName: "",
    address: "",
    signature: "",
    activeTab: "decompile",
    decompile: null,     // { c_code, local_variables, function_name, address, signature }
    disassembly: null,   // { instructions, instruction_count, truncated, function_name, address }
    cfg: null,           // { basic_blocks, edges, block_count, edge_count, function_name, address }
    disasmFilter: "",
    selectedLine: null,
    selectedAddr: "",
    selectedBlockId: null,
    annotateMode: "rename_symbol",
    annotateTarget: "",
    annotateValue: "",
    commentType: "eol",
    annotating: false,
    history: [],
    historyIdx: -1,
    cfgTransform: { x: 0, y: 0, scale: 1 },
    cfgLayout: null,
    displayMode: "inline"
  };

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

    const dec = payload.decompile && typeof payload.decompile === "object"
      ? payload.decompile
      : (payload.c_code !== undefined ? payload : null);
    const dis = payload.disassembly && typeof payload.disassembly === "object"
      ? payload.disassembly
      : (Array.isArray(payload.instructions) ? payload : null);
    const cfg = payload.cfg && typeof payload.cfg === "object"
      ? payload.cfg
      : (Array.isArray(payload.basic_blocks) ? payload : null);

    const newFn = (dec && dec.function_name) || (dis && dis.function_name) || (cfg && cfg.function_name) || payload.function_name || payload.target || "";
    const newAddr = (dec && dec.address) || (dis && dis.address) || (cfg && cfg.address) || payload.address || "";
    const newSig = (dec && dec.signature) || (dis && dis.signature) || payload.signature || "";

    // If switched to a different function, clear stale tabs from previous function
    const fnChanged = Boolean(newFn && state.functionName && newFn !== state.functionName);
    if (fnChanged) {
      state.decompile = null;
      state.disassembly = null;
      state.cfg = null;
      state.selectedLine = null;
      state.selectedAddr = "";
      state.selectedBlockId = null;
      state.cfgLayout = null;
    }

    if (newFn) {
      state.functionName = newFn;
      if (!state.target || fnChanged) state.target = newFn;
    }
    if (newAddr) state.address = newAddr;
    if (newSig) state.signature = newSig;

    if (dec) state.decompile = dec;
    if (dis) state.disassembly = dis;
    if (cfg) {
      state.cfg = cfg;
      state.cfgLayout = computeCfgLayout(cfg.basic_blocks || [], cfg.edges || [], state.address);
      fitCfgLayout();
    }

    if (!state.annotateTarget || fnChanged) {
      state.annotateTarget = state.functionName || state.address || "";
    }

    // Track navigation history
    if (pushHistory !== false && state.functionName) {
      const curHist = state.history[state.historyIdx];
      if (!curHist || curHist !== state.functionName) {
        state.history = state.history.slice(0, state.historyIdx + 1);
        state.history.push(state.functionName);
        state.historyIdx = state.history.length - 1;
      }
    }

    // Choose best tab if requested view or current tab has no data
    const reqView = payload.view;
    if (reqView === "decompile" && state.decompile) state.activeTab = "decompile";
    else if (reqView === "disassembly" && state.disassembly) state.activeTab = "disassembly";
    else if (reqView === "cfg" && state.cfg) state.activeTab = "cfg";
    else {
      if (state.activeTab === "decompile" && !state.decompile) {
        if (state.disassembly) state.activeTab = "disassembly";
        else if (state.cfg) state.activeTab = "cfg";
      } else if (state.activeTab === "disassembly" && !state.disassembly) {
        if (state.decompile) state.activeTab = "decompile";
        else if (state.cfg) state.activeTab = "cfg";
      } else if (state.activeTab === "cfg" && !state.cfg) {
        if (state.decompile) state.activeTab = "decompile";
        else if (state.disassembly) state.activeTab = "disassembly";
      }
    }
  }

  function fitCfgLayout() {
    const layout = state.cfgLayout;
    if (!layout) return;
    const stageW = 680;
    const stageH = 400;
    const scale = Math.min(1, Math.max(0.28, Math.min((stageW - 24) / layout.width, (stageH - 24) / layout.height)));
    const x = Math.round((stageW - layout.width * scale) / 2);
    const y = 12;
    state.cfgTransform = { x, y, scale: Number(scale.toFixed(3)) };
  }

  function renderDecompileTab() {
    if (!state.decompile || !state.decompile.c_code) {
      return '<div class="empty-state">'
        + '<div>Decompiled C has not been loaded for this function.</div>'
        + (state.programId && state.target ? '<div style="margin-top:10px"><button class="btn btn-primary" data-action="fetch-view" data-view="decompile">Load Decompiled C</button></div>' : '')
        + '</div>';
    }

    const lines = String(state.decompile.c_code).split("\n");
    let inBlock = false;
    let rowsHtml = "";
    for (let i = 0; i < lines.length; i++) {
      const res = highlightCLine(lines[i], inBlock);
      inBlock = res.inBlockComment;
      const lineNo = i + 1;
      const sel = state.selectedLine === lineNo ? " selected" : "";
      rowsHtml += '<tr class="code-row' + sel + '" data-line="' + lineNo + '">'
        + '<td class="ln" data-action="select-line" data-line="' + lineNo + '">' + lineNo + '</td>'
        + '<td class="code-cell">' + res.html + '</td>'
        + '</tr>';
    }

    const locals = Array.isArray(state.decompile.local_variables) ? state.decompile.local_variables : [];
    let sideHtml = '<div class="sidebar"><div class="sidebar-head">'
      + '<span>Local Variables</span><span class="tab-pill">' + locals.length + '</span></div>'
      + '<div class="sidebar-list">';
    if (!locals.length) {
      sideHtml += '<div style="padding:10px;color:var(--text-muted);font-size:11.5px">No local symbols reported.</div>';
    } else {
      for (const v of locals) {
        sideHtml += '<div class="var-item" data-action="pick-target" data-target="' + escapeHtml(v.name || "") + '" title="Click to populate rename target">'
          + '<div class="var-name">' + escapeHtml(v.name || "(var)") + '</div>'
          + '<div class="var-meta">' + escapeHtml(v.type || "?")
          + (v.storage ? ' &middot; ' + escapeHtml(v.storage) : '')
          + (v.size !== undefined ? ' (' + escapeHtml(String(v.size)) + 'B)' : '') + '</div>'
          + '</div>';
      }
    }
    sideHtml += '</div></div>';

    return '<div class="decompile-layout">'
      + '<div class="code-panel"><table class="code-table"><tbody>' + rowsHtml + '</tbody></table></div>'
      + sideHtml
      + '</div>';
  }

  function renderDisassemblyTab() {
    if (!state.disassembly || !Array.isArray(state.disassembly.instructions)) {
      return '<div class="empty-state">'
        + '<div>Disassembly has not been loaded for this function.</div>'
        + (state.programId && state.target ? '<div style="margin-top:10px"><button class="btn btn-primary" data-action="fetch-view" data-view="disassembly">Load Disassembly</button></div>' : '')
        + '</div>';
    }

    const q = state.disasmFilter.trim().toLowerCase();
    const insns = state.disassembly.instructions.filter(ins =>
      !q ||
      (ins.address || "").toLowerCase().includes(q) ||
      (ins.mnemonic || "").toLowerCase().includes(q) ||
      (ins.operands || "").toLowerCase().includes(q) ||
      (ins.comment || "").toLowerCase().includes(q)
    );

    let html = '<div style="display:flex;gap:8px;align-items:center;margin-bottom:8px;flex-wrap:wrap">'
      + '<input class="input" style="flex:1 1 200px" data-role="disasm-filter" placeholder="Filter instructions by address, mnemonic, operand, comment..." value="' + escapeHtml(state.disasmFilter) + '" />'
      + '<span style="font-size:11px;color:var(--text-muted)">Showing ' + insns.length + ' / ' + state.disassembly.instructions.length
      + (state.disassembly.truncated ? ' (truncated)' : '') + '</span>'
      + '</div>';

    html += '<div class="disasm-wrap"><table class="disasm-table"><thead><tr>'
      + '<th>Address</th><th>Bytes</th><th>Mnemonic</th><th>Operands</th><th>Comment / Flows</th>'
      + '</tr></thead><tbody>';

    for (const ins of insns) {
      const addr = ins.address || "";
      const sel = state.selectedAddr === addr ? " selected" : "";
      const flows = Array.isArray(ins.flows_to) && ins.flows_to.length ? "-> " + ins.flows_to.join(", ") : "";
      const cmt = [ins.comment ? "; " + ins.comment : "", flows].filter(Boolean).join("  ");
      html += '<tr class="' + sel + '" data-action="select-asm" data-addr="' + escapeHtml(addr) + '">'
        + '<td class="asm-addr">' + escapeHtml(addr) + '</td>'
        + '<td class="asm-bytes">' + escapeHtml(ins.bytes || "") + '</td>'
        + '<td class="asm-mnem ' + mnemonicClass(ins.mnemonic) + '">' + escapeHtml(ins.mnemonic || "") + '</td>'
        + '<td class="asm-ops">' + escapeHtml(ins.operands || "") + '</td>'
        + '<td class="asm-cmt">' + escapeHtml(cmt) + '</td>'
        + '</tr>';
    }
    html += '</tbody></table></div>';
    return html;
  }

  function renderCfgTab() {
    if (!state.cfg || !Array.isArray(state.cfg.basic_blocks) || !state.cfg.basic_blocks.length) {
      return '<div class="empty-state">'
        + '<div>Control Flow Graph has not been loaded for this function.</div>'
        + (state.programId && state.target ? '<div style="margin-top:10px"><button class="btn btn-primary" data-action="fetch-view" data-view="cfg">Load Control Flow Graph</button></div>' : '')
        + '</div>';
    }

    if (!state.cfgLayout) {
      state.cfgLayout = computeCfgLayout(state.cfg.basic_blocks, state.cfg.edges || [], state.address);
      fitCfgLayout();
    }
    const layout = state.cfgLayout;
    const t = state.cfgTransform;

    let svg = '<svg id="cfg-svg" class="cfg-svg" xmlns="http://www.w3.org/2000/svg">'
      + '<defs>'
      + '<marker id="arr-cond" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#10b981"/></marker>'
      + '<marker id="arr-fall" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#3b82f6"/></marker>'
      + '<marker id="arr-jump" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#f59e0b"/></marker>'
      + '<marker id="arr-call" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#a855f7"/></marker>'
      + '<marker id="arr-back" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444"/></marker>'
      + '<marker id="arr-other" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/></marker>'
      + '</defs>'
      + '<g id="cfg-viewport" transform="translate(' + t.x + ',' + t.y + ') scale(' + t.scale + ')">';

    // Draw edges first
    for (const e of layout.edges) {
      const src = layout.byId.get(e.from);
      const dst = layout.byId.get(e.to);
      if (!src || !dst) continue;
      const isBack = dst.layer <= src.layer;
      const st = edgeStyleForType(e.type, isBack);
      const isHl = state.selectedBlockId && (e.from === state.selectedBlockId || e.to === state.selectedBlockId);
      const strokeW = isHl ? 2.6 : 1.7;
      const opacity = state.selectedBlockId && !isHl ? 0.32 : 0.92;

      let d = "";
      if (isBack) {
        const sx = src.x + src.w;
        const sy = src.y + src.h * 0.65;
        const dx = dst.x + dst.w;
        const dy = dst.y + 18;
        const bulge = Math.max(sx, dx) + 46;
        d = "M " + sx + " " + sy + " C " + bulge + " " + sy + ", " + bulge + " " + dy + ", " + dx + " " + dy;
      } else {
        const sx = src.x + src.w / 2;
        const sy = src.y + src.h;
        const dx = dst.x + dst.w / 2;
        const dy = dst.y;
        const midY = (sy + dy) / 2;
        d = "M " + sx + " " + sy + " C " + sx + " " + midY + ", " + dx + " " + midY + ", " + dx + " " + dy;
      }

      svg += '<path d="' + d + '" fill="none" stroke="' + st.color + '" stroke-width="' + strokeW + '"'
        + (st.dash ? ' stroke-dasharray="' + st.dash + '"' : '')
        + ' opacity="' + opacity + '" marker-end="url(#' + st.marker + ')">'
        + '<title>' + escapeHtml(e.from + " -> " + e.to + " (" + (e.type || "flow") + ")") + '</title></path>';
    }

    // Draw basic block nodes
    for (const node of layout.nodes) {
      const b = node.block;
      const isSel = state.selectedBlockId === node.id;
      const isEntry = node.id === state.address || node.layer === 0 && node.index === 0;
      const stroke = isSel ? "var(--accent)" : (isEntry ? "#10b981" : "var(--border-primary)");
      const strokeW = isSel ? 2.2 : 1.2;
      const insns = Array.isArray(b.instructions) ? b.instructions : [];
      const preview = insns.slice(0, 6);

      svg += '<g class="cfg-node" data-action="select-block" data-block="' + escapeHtml(node.id) + '" style="cursor:pointer">'
        + '<rect x="' + node.x + '" y="' + node.y + '" width="' + node.w + '" height="' + node.h + '" rx="6" fill="var(--bg-secondary)" stroke="' + stroke + '" stroke-width="' + strokeW + '" />'
        + '<rect x="' + node.x + '" y="' + node.y + '" width="' + node.w + '" height="22" rx="6" fill="var(--bg-tertiary)" />'
        + '<rect x="' + node.x + '" y="' + (node.y + 16) + '" width="' + node.w + '" height="6" fill="var(--bg-tertiary)" />'
        + '<text x="' + (node.x + 8) + '" y="' + (node.y + 15) + '" font-family="var(--font-code)" font-size="10.5" font-weight="700" fill="var(--accent)">'
        + escapeHtml(String(b.start || b.name || "").slice(0, 22)) + '</text>'
        + '<text x="' + (node.x + node.w - 8) + '" y="' + (node.y + 15) + '" text-anchor="end" font-family="var(--font-code)" font-size="9.5" fill="var(--text-muted)">'
        + escapeHtml(String(insns.length) + " insns") + '</text>';

      let ty = node.y + 36;
      for (const ins of preview) {
        const line = String(ins.text || ((ins.mnemonic || "") + " " + (ins.operands || ""))).trim();
        const clipped = line.length > 32 ? line.slice(0, 31) + "…" : line;
        svg += '<text x="' + (node.x + 8) + '" y="' + ty + '" font-family="var(--font-code)" font-size="10" fill="var(--text-primary)">'
          + escapeHtml(clipped) + '</text>';
        ty += 15;
      }
      if (insns.length > 6) {
        svg += '<text x="' + (node.x + 8) + '" y="' + ty + '" font-family="var(--font-code)" font-size="9.5" fill="var(--text-muted)">+' + (insns.length - 6) + ' more instructions...</text>';
      }
      svg += '</g>';
    }

    svg += '</g></svg>';

    let inspectorHtml = "";
    if (state.selectedBlockId && layout.byId.has(state.selectedBlockId)) {
      const b = layout.byId.get(state.selectedBlockId).block;
      const insns = Array.isArray(b.instructions) ? b.instructions : [];
      const text = insns.map(i => (i.address ? i.address + "  " : "") + (i.text || i.mnemonic || "")).join("\n");
      inspectorHtml = '<div class="cfg-inspector">'
        + '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">'
        + '<span class="mono" style="font-weight:700">Block ' + escapeHtml(b.start || b.name) + ' (' + insns.length + ' instructions, ' + escapeHtml(String(b.size || 0)) + 'B)</span>'
        + '<button class="btn btn-sm btn-primary" data-action="ask-block" data-block="' + escapeHtml(b.start || b.name) + '">Ask Claude about Block</button>'
        + '</div>'
        + '<pre>' + escapeHtml(text || "(no instructions)") + '</pre>'
        + '</div>';
    }

    return '<div class="cfg-toolbar">'
      + '<div class="cfg-legend">'
      + '<span><i class="cfg-swatch" style="background:#10b981"></i>Conditional</span>'
      + '<span><i class="cfg-swatch" style="background:#3b82f6"></i>Fall-through</span>'
      + '<span><i class="cfg-swatch" style="background:#f59e0b"></i>Unconditional</span>'
      + '<span><i class="cfg-swatch" style="background:#a855f7"></i>Call</span>'
      + '<span><i class="cfg-swatch" style="border-top:2px dashed #ef4444;height:0"></i>Loop/Back</span>'
      + '</div>'
      + '<div style="display:flex;gap:4px;align-items:center">'
      + '<button class="btn btn-sm" data-action="cfg-zoom" data-dir="in">+</button>'
      + '<button class="btn btn-sm" data-action="cfg-zoom" data-dir="out">-</button>'
      + '<button class="btn btn-sm" data-action="cfg-zoom" data-dir="fit">Fit</button>'
      + '<button class="btn btn-sm" data-action="cfg-zoom" data-dir="reset">1:1</button>'
      + '</div></div>'
      + '<div id="cfg-stage" class="cfg-stage">' + svg + '</div>'
      + inspectorHtml;
  }

  function render() {
    const app = document.getElementById("app");
    if (!app) return;

    const hasData = Boolean(state.decompile || state.disassembly || state.cfg);
    if (!hasData && state.loading) {
      app.innerHTML = '<div class="empty-state"><div class="spinner" style="margin-bottom:10px"></div>'
        + '<h3>Inspecting Code...</h3><div class="mono">' + escapeHtml(state.loadingLabel || "Running Ghidra...") + '</div></div>';
      return;
    }
    if (!hasData && state.error) {
      app.innerHTML = '<div class="alert alert-danger"><span>' + escapeHtml(state.error) + '</span></div>';
      return;
    }
    if (!hasData && state.cancelledReason) {
      app.innerHTML = '<div class="alert alert-warn"><span>Cancelled: ' + escapeHtml(state.cancelledReason) + '</span></div>';
      return;
    }
    if (!hasData) {
      app.innerHTML = '<div class="empty-state"><h3>Ghidra Code Viewer</h3><div>Waiting for decompile, disassembly, or CFG output...</div></div>';
      return;
    }

    const isFs = state.displayMode === "fullscreen";
    const decLines = state.decompile && state.decompile.c_code ? String(state.decompile.c_code).split("\n").length : 0;
    const asmCount = state.disassembly && Array.isArray(state.disassembly.instructions) ? state.disassembly.instructions.length : 0;
    const cfgBlocks = state.cfg && Array.isArray(state.cfg.basic_blocks) ? state.cfg.basic_blocks.length : 0;

    let html = "";
    if (state.loading) {
      html += '<div class="alert alert-info"><span><span class="spinner" style="vertical-align:middle;margin-right:6px"></span>'
        + escapeHtml(state.loadingLabel || "Refreshing...") + '</span></div>';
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
      + '<button class="btn btn-sm" data-action="hist-back"' + (state.historyIdx <= 0 ? ' disabled' : '') + ' title="Previous function">&larr;</button>'
      + '<button class="btn btn-sm" data-action="hist-fwd"' + (state.historyIdx >= state.history.length - 1 ? ' disabled' : '') + ' title="Next function">&rarr;</button>'
      + '<h1 class="title">' + escapeHtml(state.functionName || state.target || "Function") + '</h1>'
      + (state.address ? '<span class="badge badge-info">' + escapeHtml(state.address) + '</span>' : '')
      + (state.programId ? '<span class="badge">' + escapeHtml(state.programId) + '</span>' : '')
      + '</div>'
      + (state.signature ? '<div class="signature" title="' + escapeHtml(state.signature) + '">' + escapeHtml(state.signature) + '</div>' : '')
      + '</div>'
      + '<div class="header-actions">'
      + '<button class="btn btn-primary" data-action="send-selection">Send Selection to Claude</button>'
      + '<button class="btn" data-action="copy-code">Copy</button>'
      + '<button class="btn" data-action="toggle-fs">' + (isFs ? 'Exit Fullscreen' : 'Fullscreen') + '</button>'
      + '</div></div>';

    // Tab bar
    html += '<div class="tab-bar"><div class="tabs" role="tablist">'
      + '<button class="tab' + (state.activeTab === 'decompile' ? ' active' : '') + '" data-action="tab" data-tab="decompile">Decompiled C <span class="tab-pill">' + (decLines || '-') + '</span></button>'
      + '<button class="tab' + (state.activeTab === 'disassembly' ? ' active' : '') + '" data-action="tab" data-tab="disassembly">Disassembly <span class="tab-pill">' + (asmCount || '-') + '</span></button>'
      + '<button class="tab' + (state.activeTab === 'cfg' ? ' active' : '') + '" data-action="tab" data-tab="cfg">CFG <span class="tab-pill">' + (cfgBlocks || '-') + '</span></button>'
      + '</div>'
      + '<div style="display:flex;gap:5px;padding-bottom:4px">'
      + (state.programId && state.target ? '<button class="btn btn-sm" data-action="refresh-active">Refresh</button>' : '')
      + '</div></div>';

    // Quick-Annotate Bar
    html += '<form class="annotate-bar" id="annotate-form">'
      + '<label for="ann-mode">Annotate</label>'
      + '<select id="ann-mode" class="select" data-role="ann-mode">'
      + '<option value="rename_symbol"' + (state.annotateMode === 'rename_symbol' ? ' selected' : '') + '>Rename Symbol</option>'
      + '<option value="add_comment"' + (state.annotateMode === 'add_comment' ? ' selected' : '') + '>Add Comment</option>'
      + '</select>'
      + '<input class="input input-target" data-role="ann-target" placeholder="' + (state.annotateMode === 'add_comment' ? 'Address (0x...)' : 'Symbol or addr') + '" value="' + escapeHtml(state.annotateTarget) + '" />'
      + (state.annotateMode === 'add_comment'
          ? '<select class="select" data-role="ann-ctype">'
            + ['eol', 'pre', 'post', 'plate', 'repeatable'].map(ct =>
                '<option value="' + ct + '"' + (state.commentType === ct ? ' selected' : '') + '>' + ct.toUpperCase() + '</option>'
              ).join("")
            + '</select>'
          : '')
      + '<input class="input input-value" data-role="ann-value" placeholder="' + (state.annotateMode === 'add_comment' ? 'Comment text...' : 'New symbol name...') + '" value="' + escapeHtml(state.annotateValue) + '" />'
      + '<button type="submit" class="btn btn-primary"' + (state.annotating || !state.programId ? ' disabled' : '') + '>' + (state.annotating ? 'Saving...' : 'Apply') + '</button>'
      + '</form>';

    // Tab content
    if (state.activeTab === "decompile") html += renderDecompileTab();
    else if (state.activeTab === "disassembly") html += renderDisassemblyTab();
    else if (state.activeTab === "cfg") html += renderCfgTab();

    app.innerHTML = html;

    if (state.activeTab === "cfg") attachCfgPanZoom();
    if (state._focusDisasmFilter) {
      const f = app.querySelector('[data-role="disasm-filter"]');
      if (f) {
        f.focus();
        try { f.setSelectionRange(f.value.length, f.value.length); } catch (_) {}
      }
    }
  }

  function applyCfgTransformDom() {
    const vp = document.getElementById("cfg-viewport");
    if (!vp) return;
    const t = state.cfgTransform;
    vp.setAttribute("transform", "translate(" + t.x + "," + t.y + ") scale(" + t.scale + ")");
  }

  function attachCfgPanZoom() {
    const stage = document.getElementById("cfg-stage");
    if (!stage) return;
    let dragging = false;
    let startX = 0, startY = 0, origX = 0, origY = 0;

    stage.addEventListener("mousedown", (e) => {
      if (e.target && e.target.closest && e.target.closest(".cfg-node")) return;
      dragging = true;
      startX = e.clientX;
      startY = e.clientY;
      origX = state.cfgTransform.x;
      origY = state.cfgTransform.y;
    });
    window.addEventListener("mousemove", (e) => {
      if (!dragging) return;
      state.cfgTransform.x = Math.round(origX + (e.clientX - startX));
      state.cfgTransform.y = Math.round(origY + (e.clientY - startY));
      applyCfgTransformDom();
    });
    window.addEventListener("mouseup", () => { dragging = false; });

    stage.addEventListener("wheel", (e) => {
      e.preventDefault();
      const factor = e.deltaY < 0 ? 1.12 : 0.89;
      const rect = stage.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const my = e.clientY - rect.top;
      const oldScale = state.cfgTransform.scale;
      const newScale = Math.min(2.5, Math.max(0.2, oldScale * factor));
      state.cfgTransform.x = Math.round(mx - ((mx - state.cfgTransform.x) * newScale) / oldScale);
      state.cfgTransform.y = Math.round(my - ((my - state.cfgTransform.y) * newScale) / oldScale);
      state.cfgTransform.scale = Number(newScale.toFixed(3));
      applyCfgTransformDom();
    }, { passive: false });
  }

  async function refreshFunction(target, view, pushHistory) {
    if (!state.programId || !target) {
      await bridge.sendMessage("Inspect `" + (target || state.functionName) + "` (" + view + ").");
      return;
    }
    state.loading = true;
    state.loadingLabel = "Loading " + view + " for " + target + "...";
    render();
    try {
      const res = await bridge.callTool("ui_refresh_function", {
        program_id: state.programId,
        target: target,
        view: view
      });
      state.loading = false;
      const payload = extractPayload(res);
      if (res && res.isError) {
        state.error = extractErrorText(res, payload);
      } else if (payload) {
        payload.view = view === "all" ? state.activeTab : view;
        ingestData(payload, pushHistory);
      }
      render();
    } catch (err) {
      state.loading = false;
      state.error = "Refresh failed: " + (err && err.message ? err.message : String(err));
      render();
    }
  }

  async function submitAnnotation() {
    if (!state.programId) {
      showToast("No program_id available for annotation");
      return;
    }
    const target = state.annotateTarget.trim();
    const value = state.annotateValue.trim();
    if (!target || !value) {
      showToast("Provide both target and value");
      return;
    }
    state.annotating = true;
    render();
    const args = {
      program_id: state.programId,
      action: state.annotateMode,
      target: target,
      value: value
    };
    if (state.annotateMode === "add_comment") {
      args.comment_type = state.commentType;
    }
    try {
      const res = await bridge.callTool("ui_quick_annotate", args);
      const payload = extractPayload(res);
      state.annotating = false;
      if (res && res.isError) {
        state.error = extractErrorText(res, payload);
        render();
        return;
      }
      if (payload && payload.status === "error") {
        state.error = payload.error || "Annotation failed";
        render();
        return;
      }
      const desc = state.annotateMode === "rename_symbol"
        ? "Renamed symbol `" + target + "` -> `" + value + "` in `" + state.programId + "`."
        : "Added " + state.commentType.toUpperCase() + " comment at `" + target + "` in `" + state.programId + "`: " + value;
      showToast(state.annotateMode === "rename_symbol" ? "Symbol renamed" : "Comment added");
      await bridge.updateModelContext(desc, {
        program_id: state.programId,
        annotation: args
      });
      // If we renamed the current function itself, update target
      if (state.annotateMode === "rename_symbol" && (target === state.functionName || target === state.address)) {
        state.functionName = value;
        state.target = value;
        state.annotateTarget = value;
      }
      state.annotateValue = "";
      await refreshFunction(state.target || state.functionName, state.activeTab, false);
    } catch (err) {
      state.annotating = false;
      state.error = "Annotation error: " + (err && err.message ? err.message : String(err));
      render();
    }
  }

  function gatherSelectionText() {
    const sel = window.getSelection ? String(window.getSelection()).trim() : "";
    if (sel) return { kind: "highlighted text", snippet: sel };
    if (state.activeTab === "decompile" && state.selectedLine && state.decompile && state.decompile.c_code) {
      const lines = String(state.decompile.c_code).split("\n");
      const start = Math.max(0, state.selectedLine - 3);
      const end = Math.min(lines.length, state.selectedLine + 4);
      return {
        kind: "C lines " + (start + 1) + "-" + end,
        snippet: lines.slice(start, end).map((l, i) => (start + i + 1) + ": " + l).join("\n")
      };
    }
    if (state.activeTab === "disassembly" && state.selectedAddr && state.disassembly) {
      const ins = (state.disassembly.instructions || []).find(i => i.address === state.selectedAddr);
      if (ins) {
        return {
          kind: "instruction " + ins.address,
          snippet: ins.address + "  " + (ins.mnemonic || "") + " " + (ins.operands || "")
        };
      }
    }
    if (state.activeTab === "cfg" && state.selectedBlockId && state.cfgLayout && state.cfgLayout.byId.has(state.selectedBlockId)) {
      const b = state.cfgLayout.byId.get(state.selectedBlockId).block;
      const txt = (b.instructions || []).map(i => (i.address ? i.address + " " : "") + (i.text || "")).join("\n");
      return { kind: "CFG basic block " + b.start, snippet: txt };
    }
    const fallback = (state.decompile && state.decompile.c_code)
      ? String(state.decompile.c_code).slice(0, 800)
      : (state.signature || state.functionName);
    return { kind: "function " + (state.functionName || state.target), snippet: fallback };
  }

  // Event listeners
  document.addEventListener("input", (e) => {
    const t = e.target;
    if (!t || !t.getAttribute) return;
    const role = t.getAttribute("data-role");
    if (role === "disasm-filter") {
      state.disasmFilter = t.value;
      state._focusDisasmFilter = true;
      render();
    } else if (role === "ann-target") {
      state.annotateTarget = t.value;
    } else if (role === "ann-value") {
      state.annotateValue = t.value;
    }
  });

  document.addEventListener("change", (e) => {
    const t = e.target;
    if (!t || !t.getAttribute) return;
    const role = t.getAttribute("data-role");
    if (role === "ann-mode") {
      state.annotateMode = t.value;
      if (state.annotateMode === "add_comment" && (state.selectedAddr || state.address)) {
        state.annotateTarget = state.selectedAddr || state.address;
      } else if (state.annotateMode === "rename_symbol" && state.functionName) {
        state.annotateTarget = state.functionName;
      }
      render();
    } else if (role === "ann-ctype") {
      state.commentType = t.value;
    }
  });

  document.addEventListener("submit", (e) => {
    if (e.target && e.target.id === "annotate-form") {
      e.preventDefault();
      submitAnnotation();
    }
  });

  document.addEventListener("click", (e) => {
    state._focusDisasmFilter = false;
    const el = e.target && e.target.closest ? e.target.closest("[data-action]") : null;
    if (!el) return;
    const action = el.getAttribute("data-action");

    if (action === "toggle-fs") {
      bridge.toggleDisplayMode();
    } else if (action === "tab") {
      const nextTab = el.getAttribute("data-tab") || "decompile";
      state.activeTab = nextTab;
      render();
      const missing = (nextTab === "decompile" && !state.decompile) ||
        (nextTab === "disassembly" && !state.disassembly) ||
        (nextTab === "cfg" && !state.cfg);
      if (missing && state.programId && (state.target || state.functionName)) {
        refreshFunction(state.target || state.functionName, nextTab, false);
      }
    } else if (action === "fetch-view") {
      const view = el.getAttribute("data-view") || state.activeTab;
      refreshFunction(state.target || state.functionName, view, false);
    } else if (action === "refresh-active") {
      refreshFunction(state.target || state.functionName, state.activeTab, false);
    } else if (action === "jump-fn") {
      const fn = el.getAttribute("data-target");
      if (fn && fn !== state.functionName) {
        refreshFunction(fn, state.activeTab, true);
      }
    } else if (action === "hist-back") {
      if (state.historyIdx > 0) {
        state.historyIdx -= 1;
        refreshFunction(state.history[state.historyIdx], state.activeTab, false);
      }
    } else if (action === "hist-fwd") {
      if (state.historyIdx < state.history.length - 1) {
        state.historyIdx += 1;
        refreshFunction(state.history[state.historyIdx], state.activeTab, false);
      }
    } else if (action === "select-line") {
      state.selectedLine = Number(el.getAttribute("data-line"));
      render();
    } else if (action === "pick-target") {
      state.annotateMode = "rename_symbol";
      state.annotateTarget = el.getAttribute("data-target") || "";
      render();
      showToast("Target set: " + state.annotateTarget);
    } else if (action === "select-asm") {
      const addr = el.getAttribute("data-addr") || "";
      state.selectedAddr = addr;
      state.annotateTarget = addr;
      state.annotateMode = "add_comment";
      render();
    } else if (action === "select-block") {
      const bid = el.getAttribute("data-block") || "";
      state.selectedBlockId = state.selectedBlockId === bid ? null : bid;
      if (state.selectedBlockId) {
        state.annotateTarget = state.selectedBlockId;
      }
      render();
    } else if (action === "cfg-zoom") {
      const dir = el.getAttribute("data-dir");
      if (dir === "in") state.cfgTransform.scale = Math.min(2.5, Number((state.cfgTransform.scale * 1.2).toFixed(3)));
      else if (dir === "out") state.cfgTransform.scale = Math.max(0.2, Number((state.cfgTransform.scale * 0.82).toFixed(3)));
      else if (dir === "fit") fitCfgLayout();
      else if (dir === "reset") state.cfgTransform = { x: 20, y: 12, scale: 1 };
      applyCfgTransformDom();
    } else if (action === "ask-block") {
      const bid = el.getAttribute("data-block") || "";
      const sel = gatherSelectionText();
      bridge.updateModelContext("Selected CFG block " + bid + " in " + state.functionName + ":\n" + sel.snippet, {
        program_id: state.programId,
        function_name: state.functionName,
        block: bid
      });
      bridge.sendMessage("Explain what basic block `" + bid + "` in `" + state.functionName + "` does:\n```asm\n" + sel.snippet + "\n```");
    } else if (action === "send-selection") {
      const sel = gatherSelectionText();
      const ctxMsg = "Code Viewer Selection (" + sel.kind + ") in " + (state.functionName || state.target)
        + (state.programId ? " [" + state.programId + "]" : "") + ":\n" + sel.snippet;
      bridge.updateModelContext(ctxMsg, {
        program_id: state.programId,
        function_name: state.functionName,
        address: state.address,
        view: state.activeTab,
        selection: sel.snippet
      });
      bridge.sendMessage("Analyze this " + sel.kind + " from `" + (state.functionName || state.target) + "`:\n```\n" + sel.snippet + "\n```");
      showToast("Selection sent to Claude");
    } else if (action === "copy-code") {
      if (state.activeTab === "decompile" && state.decompile) copyText(state.decompile.c_code || "");
      else if (state.activeTab === "disassembly" && state.disassembly) {
        const txt = (state.disassembly.instructions || []).map(i => (i.address || "") + "  " + (i.mnemonic || "") + " " + (i.operands || "")).join("\n");
        copyText(txt);
      } else if (state.activeTab === "cfg" && state.cfg) {
        copyText(JSON.stringify(state.cfg, null, 2));
      }
    }
  });

  const bridge = new McpAppBridge("ghidra-code-viewer", {
    onToolInput(params, isPartial) {
      const args = (params && params.arguments) || {};
      if (args.program_id) state.programId = String(args.program_id);
      if (args.target) state.target = String(args.target);
      if (args.view && ["decompile", "disassembly", "cfg"].includes(args.view)) {
        state.activeTab = args.view;
      }
      state.loading = true;
      state.loadingLabel = (isPartial ? "Preparing " : "Loading ") + (args.view || "code") + " for " + (args.target || "function") + "...";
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
        state.error = "Received empty or unparseable code result.";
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
