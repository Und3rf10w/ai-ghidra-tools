"""
Token-efficient Ghidra MCP 2026-07-28 Tool Registry & Execution Engine.

Design principles:
- 8 model-visible orthogonal tools (down from 18), cutting prompt schema tokens >55%
- 2 app-only UI helper tools (_meta.ui.visibility = ["app"]) with ZERO LLM token cost
- Stateless handle `program_id` ("<project>/<program>") annotated with `x-mcp-header: Program-Id`
- JSON Schema 2020-12 `inputSchema` & `outputSchema` on every tool
- Token-efficient compact text summary + exact `structuredContent` + `resource_link`
- Paginated outputs everywhere (no unbounded string/function dumps)
- Batch annotation (`annotate_program`) collapses 10-20 RE edits into 1 round trip
- MRTR (`resultType: "input_required"`) form elicitation for destructive `patch_bytes`
  with HMAC-SHA256 signed `requestState` bound to principal + request digest
- Async `io.modelcontextprotocol/tasks` support for long-running operations
"""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from apps import (
    UI_BINARY_OVERVIEW_URI,
    UI_CALL_GRAPH_URI,
    UI_CODE_VIEWER_URI,
    ui_tool_meta,
)
from config import EXT_TASKS, ServerConfig, safe_path_segment
from events import EventBus
from ghidra_bridge import GhidraBridge, GhidraError, make_program_id, parse_program_id
from protocol import (
    INVALID_PARAMS,
    MISSING_REQUIRED_CLIENT_CAPABILITY,
    MCPProtocolError,
    RequestContext,
    complete_result,
    compute_request_digest,
    sign_request_state,
    validate_x_mcp_param_headers,
    verify_request_state,
)
from subscriptions import SubscriptionHub
from tasks import TaskHandle, TaskManager


JSON_SCHEMA_2020_12 = "https://json-schema.org/draft/2020-12/schema"

ProgressEmitter = Callable[[float, Optional[float], str], Awaitable[None]]
LogEmitter = Callable[[str, str, Any], Awaitable[None]]


def _program_id_schema(required_desc: str = "Stateless program handle ('<project>/<program>') from analyze_binary") -> Dict[str, Any]:
    return {
        "type": "string",
        "description": required_desc,
        "x-mcp-header": "Program-Id",
    }


def _compact_json(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"))


def _tool_error(message: str, details: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    structured: Dict[str, Any] = {"status": "error", "error": message}
    if details:
        structured.update(details)
    return {
        "resultType": "complete",
        "isError": True,
        "content": [{"type": "text", "text": f"Error: {message}"}],
        "structuredContent": structured,
    }


def _tool_ok(
    summary_text: str,
    structured: Dict[str, Any],
    *,
    resource_links: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    content: List[Dict[str, Any]] = [{"type": "text", "text": summary_text}]
    if resource_links:
        content.extend(resource_links)
    return {
        "resultType": "complete",
        "content": content,
        "structuredContent": structured,
    }


def _make_resource_link(uri: str, name: str, description: str, mime_type: str = "application/json") -> Dict[str, Any]:
    return {
        "type": "resource_link",
        "uri": uri,
        "name": name,
        "description": description,
        "mimeType": mime_type,
    }


# ---------------------------------------------------------------------------
# Tool Definitions (8 model-visible + 2 app-only)
# ---------------------------------------------------------------------------

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "analyze_binary",
        "title": "Analyze Binary",
        "description": (
            "Import and analyze a binary with Ghidra (or return cached analysis). "
            "Returns a stateless program_id ('<project>/<program>') and metadata. "
            "Supports background execution via io.modelcontextprotocol/tasks."
        ),
        "inputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["binary_path"],
            "properties": {
                "binary_path": {
                    "type": "string",
                    "description": "Path to the executable, library, or firmware file.",
                },
                "project_name": {
                    "type": "string",
                    "description": "Optional Ghidra project name (auto-derived from SHA-256 hash if omitted).",
                },
                "analysis_mode": {
                    "type": "string",
                    "enum": ["default", "minimal"],
                    "default": "default",
                    "description": "'minimal' skips heavy analyzers for faster initial import.",
                    "x-mcp-header": "Analysis-Mode",
                },
                "force": {
                    "type": "boolean",
                    "default": False,
                    "description": "Re-import and re-analyze even if cached.",
                },
                "timeout": {
                    "type": "integer",
                    "minimum": 10,
                    "maximum": 3600,
                    "default": 600,
                    "description": "Max analysis time in seconds.",
                },
                "async_task": {
                    "type": "boolean",
                    "default": False,
                    "description": "Run asynchronously as an MCP Task (requires io.modelcontextprotocol/tasks).",
                },
            },
            "additionalProperties": False,
        },
        "outputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["status"],
            "properties": {
                "status": {"type": "string"},
                "program_id": {"type": "string"},
                "project_name": {"type": "string"},
                "program_name": {"type": "string"},
                "language": {"type": "string"},
                "compiler": {"type": "string"},
                "executable_format": {"type": "string"},
                "image_base": {"type": "string"},
                "function_count": {"type": "integer"},
                "cached": {"type": "boolean"},
                "memory_blocks": {"type": "array", "items": {"type": "object"}},
                "dumps_dir": {"type": "string"},
                "findings_dir": {"type": "string"},
                "findings_index": {"type": "string"},
                "error": {"type": "string"},
            },
        },
        "annotations": {
            "title": "Analyze Binary",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "_meta": ui_tool_meta(UI_BINARY_OVERVIEW_URI, ["model", "app"]),
    },
    {
        "name": "inspect_program",
        "title": "Inspect Program Metadata & Catalogs",
        "description": (
            "Query program catalogs with pagination and compact output: "
            "'projects' (list cached binaries), 'functions', 'symbols' (imports/exports), "
            "'classes', or 'memory_map'."
        ),
        "inputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["view"],
            "properties": {
                "view": {
                    "type": "string",
                    "enum": ["projects", "functions", "symbols", "classes", "memory_map"],
                    "description": "Which catalog or overview to fetch.",
                    "x-mcp-header": "View",
                },
                "program_id": _program_id_schema(
                    "Stateless program handle ('<project>/<program>'). Required for all views except 'projects'."
                ),
                "filter": {
                    "type": "string",
                    "description": "Optional regex filter for function, symbol, or class names.",
                },
                "symbol_type": {
                    "type": "string",
                    "enum": ["all", "imports", "exports"],
                    "default": "all",
                    "description": "Used when view='symbols'.",
                },
                "detail": {
                    "type": "string",
                    "enum": ["compact", "full"],
                    "default": "compact",
                    "description": "'compact' omits bulky parameter/vtable details to save tokens.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "default": 50,
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 0,
                },
            },
            "additionalProperties": False,
        },
        "outputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["status", "view"],
            "properties": {
                "status": {"type": "string"},
                "view": {"type": "string"},
                "program_id": {"type": "string"},
                "total_count": {"type": "integer"},
                "returned_count": {"type": "integer"},
                "offset": {"type": "integer"},
                "limit": {"type": "integer"},
                "has_more": {"type": "boolean"},
                "items": {"type": "array", "items": {"type": "object"}},
                "error": {"type": "string"},
            },
        },
        "annotations": {
            "title": "Inspect Program",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "_meta": ui_tool_meta(UI_BINARY_OVERVIEW_URI, ["model", "app"]),
    },
    {
        "name": "inspect_code",
        "title": "Inspect Decompilation, Disassembly & CFG",
        "description": (
            "Decompile a function to C pseudocode, disassemble instructions, or extract "
            "its control-flow graph (basic blocks + edges). Large outputs (or output_mode='file') "
            "write to the plugin data/temp dumps directory and return the file path + preview for Grep. "
            "Opens interactive Code/CFG Studio in MCP Apps."
        ),
        "inputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["program_id", "target"],
            "properties": {
                "program_id": _program_id_schema(),
                "target": {
                    "type": "string",
                    "description": "Function name or hex address (e.g. 'main' or '0x401000').",
                    "x-mcp-header": "Target",
                },
                "view": {
                    "type": "string",
                    "enum": ["decompile", "disassembly", "cfg", "all"],
                    "default": "decompile",
                    "x-mcp-header": "View",
                },
                "end_address": {
                    "type": "string",
                    "description": "Optional end address for range disassembly.",
                },
                "max_instructions": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 5000,
                    "default": 80,
                },
                "include_locals": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include local variable table in decompilation.",
                },
                "include_cfg_instructions": {
                    "type": "boolean",
                    "default": False,
                    "description": "Include full per-block instruction listings in CFG (false saves tokens).",
                },
                "output_mode": {
                    "type": "string",
                    "enum": ["auto", "file", "inline"],
                    "default": "auto",
                    "description": (
                        "'auto' writes large dumps to disk (plugin data/temp dir) and returns the path + preview "
                        "to Grep; 'file' always writes to disk; 'inline' forces full inline output."
                    ),
                },
            },
            "additionalProperties": False,
        },
        "outputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["status", "program_id", "target", "view"],
            "properties": {
                "status": {"type": "string"},
                "program_id": {"type": "string"},
                "target": {"type": "string"},
                "view": {"type": "string"},
                "decompile": {"type": "object"},
                "disassembly": {"type": "object"},
                "cfg": {"type": "object"},
                "dump_paths": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                },
                "error": {"type": "string"},
            },
        },
        "annotations": {
            "title": "Inspect Code",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "_meta": ui_tool_meta(UI_CODE_VIEWER_URI, ["model", "app"]),
    },
    {
        "name": "trace_references",
        "title": "Trace Xrefs & Call Graph",
        "description": (
            "Trace cross-references (to/from/both) and/or caller/callee call graphs "
            "for a function or address. Opens interactive Call Graph Explorer in MCP Apps."
        ),
        "inputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["program_id", "target"],
            "properties": {
                "program_id": _program_id_schema(),
                "target": {
                    "type": "string",
                    "description": "Function name or address (e.g. 'strcpy' or '0x401200').",
                    "x-mcp-header": "Target",
                },
                "mode": {
                    "type": "string",
                    "enum": ["xrefs", "call_graph", "both"],
                    "default": "both",
                },
                "direction": {
                    "type": "string",
                    "enum": ["to", "from", "both"],
                    "default": "both",
                },
                "depth": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 5,
                    "default": 2,
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "default": 50,
                },
            },
            "additionalProperties": False,
        },
        "outputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["status", "program_id", "target", "mode"],
            "properties": {
                "status": {"type": "string"},
                "program_id": {"type": "string"},
                "target": {"type": "string"},
                "mode": {"type": "string"},
                "xrefs": {"type": "object"},
                "call_graph": {"type": "object"},
                "error": {"type": "string"},
            },
        },
        "annotations": {
            "title": "Trace References",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "_meta": ui_tool_meta(UI_CALL_GRAPH_URI, ["model", "app"]),
    },
    {
        "name": "search_binary",
        "title": "Search Strings, Bytes & Read Data",
        "description": (
            "Paginated search for strings or wildcard hex byte patterns (e.g. '48 ?? e5'), "
            "or read/interpret data at an address."
        ),
        "inputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["program_id", "mode"],
            "properties": {
                "program_id": _program_id_schema(),
                "mode": {
                    "type": "string",
                    "enum": ["strings", "bytes", "data"],
                    "x-mcp-header": "Mode",
                },
                "pattern": {
                    "type": "string",
                    "description": "Regex (mode='strings') or hex byte pattern with '??' wildcards (mode='bytes').",
                },
                "min_length": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 4,
                    "description": "Minimum string length (mode='strings').",
                },
                "address": {
                    "type": "string",
                    "description": "Target address (required for mode='data').",
                },
                "start_address": {"type": "string"},
                "end_address": {"type": "string"},
                "length_or_type": {
                    "type": "string",
                    "default": "32",
                    "description": "Byte length or type ('16', 'int', 'pointer', 'string') for mode='data'.",
                },
                "format": {
                    "type": "string",
                    "enum": ["hex", "decimal", "ascii", "unicode"],
                    "default": "hex",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "default": 50,
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 0,
                },
                "async_task": {
                    "type": "boolean",
                    "default": False,
                    "description": "Run search asynchronously via io.modelcontextprotocol/tasks.",
                },
            },
            "additionalProperties": False,
        },
        "outputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["status", "program_id", "mode"],
            "properties": {
                "status": {"type": "string"},
                "program_id": {"type": "string"},
                "mode": {"type": "string"},
                "total_count": {"type": "integer"},
                "returned_count": {"type": "integer"},
                "offset": {"type": "integer"},
                "limit": {"type": "integer"},
                "has_more": {"type": "boolean"},
                "results": {"type": "array", "items": {"type": "object"}},
                "data": {"type": "object"},
                "error": {"type": "string"},
            },
        },
        "annotations": {
            "title": "Search Binary",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "annotate_program",
        "title": "Batch Annotate Program",
        "description": (
            "Apply one or more non-destructive reverse-engineering annotations in a single "
            "call: rename_symbol, add_comment, or set_function_signature."
        ),
        "inputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["program_id", "operations"],
            "properties": {
                "program_id": _program_id_schema(),
                "operations": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 50,
                    "items": {
                        "type": "object",
                        "required": ["action", "target"],
                        "properties": {
                            "action": {
                                "type": "string",
                                "enum": [
                                    "rename_symbol",
                                    "add_comment",
                                    "set_function_signature",
                                ],
                            },
                            "target": {
                                "type": "string",
                                "description": "Function/symbol name or hex address.",
                            },
                            "new_name": {"type": "string"},
                            "comment": {"type": "string"},
                            "comment_type": {
                                "type": "string",
                                "enum": ["eol", "pre", "post", "plate", "repeatable"],
                                "default": "eol",
                            },
                            "signature": {
                                "type": "string",
                                "description": "C signature (e.g. 'int auth(char *user, int len)').",
                            },
                        },
                        "additionalProperties": False,
                    },
                },
            },
            "additionalProperties": False,
        },
        "outputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["status", "program_id", "applied", "failed", "results"],
            "properties": {
                "status": {"type": "string"},
                "program_id": {"type": "string"},
                "applied": {"type": "integer"},
                "failed": {"type": "integer"},
                "results": {"type": "array", "items": {"type": "object"}},
            },
        },
        "annotations": {
            "title": "Annotate Program",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "patch_bytes",
        "title": "Patch Program Bytes",
        "description": (
            "Modify raw bytes at an address inside the Ghidra project database. "
            "Destructive operation; requests user confirmation via MRTR form elicitation "
            "when client supports elicitation.form and confirm is not set."
        ),
        "inputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["program_id", "address", "bytes"],
            "properties": {
                "program_id": _program_id_schema(),
                "address": {
                    "type": "string",
                    "description": "Hex address to patch (e.g. '0x401080').",
                },
                "bytes": {
                    "type": "string",
                    "description": "Hex string of bytes to write (e.g. '90909090').",
                },
                "confirm": {
                    "type": "boolean",
                    "default": False,
                    "description": "Skip MRTR confirmation prompt when explicitly confirmed.",
                },
            },
            "additionalProperties": False,
        },
        "outputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["status", "program_id"],
            "properties": {
                "status": {"type": "string"},
                "program_id": {"type": "string"},
                "address": {"type": "string"},
                "bytes": {"type": "string"},
                "original_bytes": {"type": "string"},
                "patched_bytes": {"type": "string"},
                "error": {"type": "string"},
            },
        },
        "annotations": {
            "title": "Patch Bytes",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
    },
    {
        "name": "emulate_function",
        "title": "Emulate Function (P-Code)",
        "description": (
            "Execute a function in Ghidra's P-code emulator with custom initial registers "
            "and memory. Supports async execution via io.modelcontextprotocol/tasks."
        ),
        "inputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["program_id", "target"],
            "properties": {
                "program_id": _program_id_schema(),
                "target": {
                    "type": "string",
                    "description": "Function name or address to emulate.",
                    "x-mcp-header": "Target",
                },
                "registers": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "Initial register map (e.g. {'rdi': '0x1000', 'rsi': '0x20'}).",
                },
                "memory": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "Initial memory map (address -> hex bytes).",
                },
                "max_steps": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100000,
                    "default": 1000,
                },
                "async_task": {
                    "type": "boolean",
                    "default": False,
                    "description": "Run asynchronously as an MCP Task.",
                },
            },
            "additionalProperties": False,
        },
        "outputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["status", "program_id", "target"],
            "properties": {
                "status": {"type": "string"},
                "program_id": {"type": "string"},
                "target": {"type": "string"},
                "steps_executed": {"type": "integer"},
                "final_registers": {"type": "object"},
                "return_value": {"type": "string"},
                "error": {"type": "string"},
            },
        },
        "annotations": {
            "title": "Emulate Function",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    # ------------------------------------------------------------------
    # App-Only Tools (visibility: ["app"] -> hidden from LLM context!)
    # ------------------------------------------------------------------
    {
        "name": "ui_refresh_function",
        "title": "UI: Refresh Function View",
        "description": "App-only helper allowing MCP App views to navigate to another function without model tokens.",
        "inputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["program_id", "target"],
            "properties": {
                "program_id": _program_id_schema(),
                "target": {"type": "string"},
                "view": {
                    "type": "string",
                    "enum": ["decompile", "disassembly", "cfg", "all", "call_graph"],
                    "default": "all",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "_meta": ui_tool_meta(visibility=["app"]),
    },
    {
        "name": "ui_quick_annotate",
        "title": "UI: Quick Annotate",
        "description": "App-only helper allowing MCP App views to rename symbols or add comments directly.",
        "inputSchema": {
            "$schema": JSON_SCHEMA_2020_12,
            "type": "object",
            "required": ["program_id", "action", "target", "value"],
            "properties": {
                "program_id": _program_id_schema(),
                "action": {
                    "type": "string",
                    "enum": ["rename_symbol", "add_comment"],
                },
                "target": {"type": "string"},
                "value": {"type": "string"},
                "comment_type": {
                    "type": "string",
                    "enum": ["eol", "pre", "post", "plate", "repeatable"],
                    "default": "eol",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "_meta": ui_tool_meta(visibility=["app"]),
    },
]

TOOLS_BY_NAME: Dict[str, Dict[str, Any]] = {t["name"]: t for t in TOOLS}


# ---------------------------------------------------------------------------
# Tool Dispatcher
# ---------------------------------------------------------------------------


class ToolService:
    """Executes consolidated Ghidra tools with Tasks, Events, MRTR, and token efficiency."""

    def __init__(
        self,
        config: ServerConfig,
        bridge_provider: Callable[[], GhidraBridge],
        task_manager: TaskManager,
        event_bus: EventBus,
        subscriptions: SubscriptionHub,
    ):
        self.config = config
        self._get_bridge = bridge_provider
        self.tasks = task_manager
        self.events = event_bus
        self.subscriptions = subscriptions

    def list_tools(self) -> List[Dict[str, Any]]:
        return list(TOOLS)

    async def call_tool(
        self,
        ctx: RequestContext,
        server_info: Dict[str, Any],
        *,
        emit_progress: Optional[ProgressEmitter] = None,
        emit_log: Optional[LogEmitter] = None,
    ) -> Dict[str, Any]:
        name = ctx.params.get("name")
        if not isinstance(name, str) or name not in TOOLS_BY_NAME:
            raise MCPProtocolError(INVALID_PARAMS, f"Unknown tool: '{name}'")

        tool_def = TOOLS_BY_NAME[name]
        arguments = ctx.params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise MCPProtocolError(INVALID_PARAMS, "'arguments' must be an object")

        # Validate SEP-2243 Mcp-Param-{Name} headers
        validate_x_mcp_param_headers(ctx.headers_lower, arguments, tool_def["inputSchema"])

        if emit_log and ctx.should_log("info"):
            await emit_log("info", "ghidra.tools", {"tool": name, "args_keys": sorted(arguments.keys())})

        try:
            if name == "analyze_binary":
                return await self._call_analyze_binary(ctx, arguments, server_info, emit_progress)
            if name == "inspect_program":
                return await self._call_inspect_program(arguments, server_info)
            if name == "inspect_code":
                return await self._call_inspect_code(arguments, server_info)
            if name == "trace_references":
                return await self._call_trace_references(arguments, server_info)
            if name == "search_binary":
                return await self._call_search_binary(ctx, arguments, server_info, emit_progress)
            if name == "annotate_program":
                return await self._call_annotate_program(arguments, server_info)
            if name == "patch_bytes":
                return await self._call_patch_bytes(ctx, arguments, server_info)
            if name == "emulate_function":
                return await self._call_emulate_function(ctx, arguments, server_info, emit_progress)
            if name == "ui_refresh_function":
                return await self._call_ui_refresh(arguments, server_info)
            if name == "ui_quick_annotate":
                return await self._call_ui_quick_annotate(arguments, server_info)
        except MCPProtocolError:
            raise
        except ValueError as exc:
            return self._attach_meta(_tool_error(str(exc)), server_info)
        except GhidraError as exc:
            return self._attach_meta(_tool_error(str(exc)), server_info)
        except Exception as exc:
            return self._attach_meta(_tool_error(f"Unexpected error: {exc}"), server_info)

        raise MCPProtocolError(INVALID_PARAMS, f"Unhandled tool: '{name}'")

    @staticmethod
    def _attach_meta(result: Dict[str, Any], server_info: Dict[str, Any]) -> Dict[str, Any]:
        if result.get("resultType") == "complete":
            meta = dict(result.get("_meta") or {})
            meta["io.modelcontextprotocol/serverInfo"] = server_info
            result["_meta"] = meta
        return result

    # ------------------------------------------------------------------
    # Plugin data / temp directory helpers (disk dumps & split findings)
    # ------------------------------------------------------------------

    def _ensure_program_workspace(
        self,
        project: str,
        program: str,
        metadata: Dict[str, Any],
    ) -> Tuple[str, str, str]:
        """
        Ensure per-program dumps/ and findings/ (index.md + topics/) directories
        exist under the configured plugin data or temp directory.
        Never overwrites an existing findings index.
        """
        dumps_dir = self.config.program_dumps_dir(project, program)
        findings_dir = self.config.program_findings_dir(project, program)
        topics_dir = findings_dir / "topics"
        findings_index = findings_dir / "index.md"

        try:
            dumps_dir.mkdir(parents=True, exist_ok=True)
            topics_dir.mkdir(parents=True, exist_ok=True)
            if not findings_index.exists():
                pid = metadata.get("program_id") or make_program_id(project, program)
                index_content = (
                    f"# Findings Index: {program}\n\n"
                    f"- **program_id**: `{pid}`\n"
                    f"- **format**: `{metadata.get('executable_format') or 'unknown'}` | "
                    f"**language**: `{metadata.get('language') or 'unknown'}` | "
                    f"**compiler**: `{metadata.get('compiler') or 'unknown'}`\n"
                    f"- **image_base**: `{metadata.get('image_base') or '?'}` | "
                    f"**functions**: `{metadata.get('function_count', 0)}`\n"
                    f"- **dumps_dir**: `{dumps_dir}`\n\n"
                    "## Topics\n\n"
                    "Store detailed notes in focused files under `topics/<topic>.md` "
                    "(e.g. `topics/attack-surface.md`, `topics/memory-corruption.md`, "
                    "`topics/crypto.md`, `topics/iocs.md`) and keep this index concise (< 4 KB).\n\n"
                    "| Topic | File | Summary |\n"
                    "|---|---|---|\n\n"
                    "## Confirmed Findings\n\n"
                    "| ID | Severity | Address / Function | Topic File | Summary |\n"
                    "|---|---|---|---|---|\n"
                )
                findings_index.write_text(index_content, encoding="utf-8", newline="\n")
        except OSError:
            pass

        return str(dumps_dir), str(findings_dir), str(findings_index)

    def _should_spill(self, output_mode: str, *, line_count: int, char_count: int) -> bool:
        if output_mode == "file":
            return True
        if output_mode == "inline":
            return False
        return (
            line_count > self.config.dump_line_threshold
            or char_count > self.config.dump_char_threshold
        )

    def _write_dump_file(
        self,
        project: str,
        program: str,
        filename: str,
        content: str,
    ) -> Tuple[Path, int, int]:
        dumps_dir = self.config.program_dumps_dir(project, program)
        dumps_dir.mkdir(parents=True, exist_ok=True)
        path = (dumps_dir / filename).resolve()
        # Defensive containment check
        path.relative_to(dumps_dir.resolve())
        path.write_text(content, encoding="utf-8", newline="\n")
        line_count = content.count("\n") + (0 if not content or content.endswith("\n") else 1)
        size_bytes = len(content.encode("utf-8"))
        return path, line_count, size_bytes

    @staticmethod
    def _format_disassembly_lines(insts: List[Dict[str, Any]]) -> List[str]:
        lines: List[str] = []
        for ins in insts:
            addr = ins.get("address", "")
            raw_bytes = ins.get("bytes", "")
            mnemonic = ins.get("mnemonic", "")
            operands = ins.get("operands", ins.get("text", ""))
            base = f"{addr}  {raw_bytes:<16} {mnemonic} {operands}".rstrip()
            extras: List[str] = []
            if ins.get("comment"):
                extras.append(str(ins["comment"]))
            if ins.get("flows_to"):
                flows = ins["flows_to"]
                if isinstance(flows, list) and flows:
                    extras.append("-> " + ", ".join(str(f) for f in flows))
            if extras:
                base = f"{base}  ; {' | '.join(extras)}"
            lines.append(base)
        return lines

    @staticmethod
    def _format_decompile_file(
        program_id: str, target: str, dec: Dict[str, Any]
    ) -> str:
        header = [
            f"// Program: {program_id}",
            f"// Function: {dec.get('function_name', target)} @ {dec.get('address', '?')}",
        ]
        if dec.get("signature"):
            header.append(f"// Signature: {dec['signature']}")
        locals_list = dec.get("local_variables")
        if isinstance(locals_list, list) and locals_list:
            header.append(f"// Locals ({len(locals_list)}):")
            for lv in locals_list:
                if isinstance(lv, dict):
                    header.append(
                        f"//   {lv.get('type', '?')} {lv.get('name', '?')} (size={lv.get('size', '?')})"
                    )
        body = str(dec.get("c_code", ""))
        return "\n".join(header) + "\n\n" + body + ("" if body.endswith("\n") else "\n")

    # ------------------------------------------------------------------
    # Tool implementations
    # ------------------------------------------------------------------

    async def _call_analyze_binary(
        self,
        ctx: RequestContext,
        args: Dict[str, Any],
        server_info: Dict[str, Any],
        emit_progress: Optional[ProgressEmitter],
    ) -> Dict[str, Any]:
        binary_path = args.get("binary_path")
        if not isinstance(binary_path, str) or not binary_path:
            raise MCPProtocolError(INVALID_PARAMS, "Missing required 'binary_path'")

        project_name = args.get("project_name")
        analysis_mode = args.get("analysis_mode", "default")
        force = bool(args.get("force", False))
        timeout = int(args.get("timeout", 600))
        want_async = bool(args.get("async_task", False))

        if want_async and not ctx.has_extension(EXT_TASKS):
            raise MCPProtocolError(
                MISSING_REQUIRED_CLIENT_CAPABILITY,
                f"async_task=true requires client capability '{EXT_TASKS}'",
                data={"requiredCapabilities": {"extensions": {EXT_TASKS: {}}}},
                http_status=400,
            )

        async def _run_analysis(
            on_prog: Optional[ProgressEmitter] = None,
            task_handle: Optional[TaskHandle] = None,
        ) -> Dict[str, Any]:
            bridge = self._get_bridge()
            if task_handle:
                await task_handle.set_status_message(f"Analyzing {binary_path} ({analysis_mode})")

            async def _prog(cur: float, tot: Optional[float], msg: str) -> None:
                if on_prog:
                    await on_prog(cur, tot, msg)
                if task_handle:
                    await task_handle.set_status_message(msg)

            raw = await bridge.analyze_binary_async(
                binary_path=binary_path,
                project_name=project_name,
                timeout=timeout,
                force=force,
                analysis_mode=analysis_mode,
                on_progress=_prog,
            )
            if raw.get("status") != "success":
                return _tool_error(str(raw.get("error", "Analysis failed")), {"raw": raw})

            proj = raw.get("project_name", "")
            prog = raw.get("program_name", "")
            pid = raw.get("program_id") or make_program_id(proj, prog)
            blocks = raw.get("memory_blocks", [])
            structured = {
                "status": "success",
                "program_id": pid,
                "project_name": proj,
                "program_name": prog,
                "language": raw.get("language", ""),
                "compiler": raw.get("compiler", ""),
                "executable_format": raw.get("executable_format", ""),
                "image_base": raw.get("image_base", ""),
                "function_count": int(raw.get("function_count", 0)),
                "cached": bool(raw.get("cached", False)),
                "memory_blocks": blocks,
            }
            dumps_dir, findings_dir, findings_index = self._ensure_program_workspace(
                proj, prog, structured
            )
            structured["dumps_dir"] = dumps_dir
            structured["findings_dir"] = findings_dir
            structured["findings_index"] = findings_index
            summary = (
                f"Analyzed `{pid}` ({structured['executable_format']}, {structured['language']}, "
                f"{structured['function_count']} funcs, {len(blocks)} sections, "
                f"base {structured['image_base']}, cached={structured['cached']}).\n"
                f"Dumps dir: `{dumps_dir}` | Findings index: `{findings_index}` "
                f"(split topic notes under `topics/<topic>.md`)."
            )
            links = [
                _make_resource_link(
                    f"ghidra://{proj}/{prog}/overview",
                    f"{prog} overview",
                    "Cached program metadata & section summary",
                ),
                _make_resource_link(
                    f"ghidra://{proj}/{prog}/memory-map",
                    f"{prog} memory map",
                    "Memory blocks with R/W/X permissions",
                ),
            ]
            await self.events.emit(
                "ghidra.analysis.completed",
                {
                    "program_id": pid,
                    "status": "success",
                    "language": structured["language"],
                    "function_count": structured["function_count"],
                    "cached": structured["cached"],
                },
            )
            await self.subscriptions.notify_resources_list_changed()
            return _tool_ok(summary, structured, resource_links=links)

        if want_async:
            return self.tasks.create_task(
                ctx=ctx,
                tool_name="analyze_binary",
                runner=lambda handle: _run_analysis(task_handle=handle),
                server_info=server_info,
                status_message=f"Queued analysis of {binary_path}",
            )

        res = await _run_analysis(on_prog=emit_progress)
        return self._attach_meta(res, server_info)

    async def _call_inspect_program(
        self, args: Dict[str, Any], server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        view = args.get("view")
        if view not in ("projects", "functions", "symbols", "classes", "memory_map"):
            raise MCPProtocolError(INVALID_PARAMS, f"Invalid inspect_program view: '{view}'")

        limit = max(1, min(200, int(args.get("limit", 50))))
        offset = max(0, int(args.get("offset", 0)))
        detail = args.get("detail", "compact")
        filter_pat = args.get("filter")
        bridge = self._get_bridge()

        if view == "projects":
            projects = bridge.list_cached_projects()
            page = projects[offset : offset + limit]
            structured = {
                "status": "success",
                "view": "projects",
                "total_count": len(projects),
                "returned_count": len(page),
                "offset": offset,
                "limit": limit,
                "has_more": offset + len(page) < len(projects),
                "items": page,
            }
            lines = [f"Cached projects ({len(page)}/{len(projects)}):"]
            for p in page:
                lines.append(
                    f"- {p.get('program_id') or p.get('project_name')} "
                    f"[{p.get('language') or '?'}, {p.get('function_count', '?')} funcs]"
                )
            return self._attach_meta(_tool_ok("\n".join(lines), structured), server_info)

        program_id = args.get("program_id")
        if not isinstance(program_id, str) or not program_id:
            raise MCPProtocolError(
                INVALID_PARAMS, f"'program_id' is required for view='{view}'"
            )
        project, program = parse_program_id(program_id)

        if view == "functions":
            raw = await bridge.list_functions_async(
                project, program, filter_pattern=filter_pat, limit=limit, offset=offset
            )
            if raw.get("status") != "success":
                return self._attach_meta(_tool_error(str(raw.get("error", "Failed"))), server_info)
            funcs = raw.get("functions", [])
            if detail == "compact":
                funcs = [
                    {
                        "name": f.get("name"),
                        "address": f.get("address"),
                        "size": f.get("size"),
                        "signature": f.get("signature"),
                    }
                    for f in funcs
                ]
            total = int(raw.get("total_count", len(funcs)))
            structured = {
                "status": "success",
                "view": "functions",
                "program_id": program_id,
                "total_count": total,
                "returned_count": len(funcs),
                "offset": offset,
                "limit": limit,
                "has_more": bool(raw.get("has_more", offset + len(funcs) < total)),
                "items": funcs,
            }
            lines = [f"Functions in `{program_id}` ({len(funcs)}/{total}, offset={offset}):"]
            for f in funcs[:20]:
                lines.append(f"  {f.get('address')}  {f.get('name')} ({f.get('size', '?')}B)")
            if len(funcs) > 20:
                lines.append(f"  ... +{len(funcs) - 20} more in structuredContent")
            return self._attach_meta(_tool_ok("\n".join(lines), structured), server_info)

        if view == "symbols":
            sym_type = args.get("symbol_type", "all")
            raw = await bridge.get_symbols_async(project, program, symbol_type=sym_type)
            if raw.get("status") != "success":
                return self._attach_meta(_tool_error(str(raw.get("error", "Failed"))), server_info)
            items: List[Dict[str, Any]] = []
            for imp in raw.get("imports", []):
                items.append({"kind": "import", **imp})
            for exp in raw.get("exports", []):
                items.append({"kind": "export", **exp})
            if filter_pat:
                rx = re.compile(filter_pat)
                items = [i for i in items if rx.search(str(i.get("name", "")))]
            total = len(items)
            page = items[offset : offset + limit]
            structured = {
                "status": "success",
                "view": "symbols",
                "program_id": program_id,
                "total_count": total,
                "returned_count": len(page),
                "offset": offset,
                "limit": limit,
                "has_more": offset + len(page) < total,
                "items": page,
            }
            lines = [f"Symbols ({sym_type}) in `{program_id}` ({len(page)}/{total}):"]
            for s in page[:25]:
                lib = f" [{s['library']}]" if s.get("library") else ""
                lines.append(f"  [{s['kind']}] {s.get('name')}{lib} @ {s.get('address', '-')}")
            if len(page) > 25:
                lines.append(f"  ... +{len(page) - 25} more in structuredContent")
            return self._attach_meta(_tool_ok("\n".join(lines), structured), server_info)

        if view == "classes":
            raw = await bridge.list_classes_async(project, program, filter_pattern=filter_pat)
            if raw.get("status") != "success":
                return self._attach_meta(_tool_error(str(raw.get("error", "Failed"))), server_info)
            classes = raw.get("classes", [])
            if detail == "compact":
                classes = [
                    {
                        "name": c.get("name"),
                        "method_count": len(c.get("methods", [])),
                        "vtable": c.get("vtable"),
                    }
                    for c in classes
                ]
            total = len(classes)
            page = classes[offset : offset + limit]
            structured = {
                "status": "success",
                "view": "classes",
                "program_id": program_id,
                "total_count": total,
                "returned_count": len(page),
                "offset": offset,
                "limit": limit,
                "has_more": offset + len(page) < total,
                "items": page,
            }
            summary = f"Classes in `{program_id}`: {len(page)}/{total} returned."
            return self._attach_meta(_tool_ok(summary, structured), server_info)

        # view == "memory_map"
        raw = await bridge.get_memory_map_async(project, program)
        if raw.get("status") != "success":
            return self._attach_meta(_tool_error(str(raw.get("error", "Failed"))), server_info)
        blocks = raw.get("blocks") or raw.get("memory_blocks") or []
        total = len(blocks)
        page = blocks[offset : offset + limit]
        structured = {
            "status": "success",
            "view": "memory_map",
            "program_id": program_id,
            "total_count": total,
            "returned_count": len(page),
            "offset": offset,
            "limit": limit,
            "has_more": offset + len(page) < total,
            "items": page,
        }
        lines = [f"Memory map for `{program_id}` ({len(page)}/{total} blocks):"]
        for b in page:
            perms = (
                ("R" if b.get("read") else "-")
                + ("W" if b.get("write") else "-")
                + ("X" if b.get("execute") else "-")
            )
            lines.append(
                f"  {b.get('name', '?'):<16} {b.get('start')}..{b.get('end')} ({b.get('size', 0)}B) {perms}"
            )
        return self._attach_meta(_tool_ok("\n".join(lines), structured), server_info)

    async def _call_inspect_code(
        self, args: Dict[str, Any], server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        program_id = args.get("program_id")
        target = args.get("target")
        if not isinstance(program_id, str) or not isinstance(target, str):
            raise MCPProtocolError(INVALID_PARAMS, "Missing required 'program_id' and 'target'")
        project, program = parse_program_id(program_id)
        view = args.get("view", "decompile")
        if view not in ("decompile", "disassembly", "cfg", "all"):
            raise MCPProtocolError(INVALID_PARAMS, f"Invalid inspect_code view: '{view}'")

        output_mode = args.get("output_mode", "auto")
        if output_mode not in ("auto", "file", "inline"):
            raise MCPProtocolError(
                INVALID_PARAMS, f"Invalid inspect_code output_mode: '{output_mode}'"
            )

        include_locals = bool(args.get("include_locals", True))
        include_cfg_inst = bool(args.get("include_cfg_instructions", False))
        end_addr = args.get("end_address")
        max_inst = max(1, min(5000, int(args.get("max_instructions", 80))))

        bridge = self._get_bridge()
        structured: Dict[str, Any] = {
            "status": "success",
            "program_id": program_id,
            "target": target,
            "view": view,
        }
        text_parts: List[str] = []
        dump_paths: Dict[str, str] = {}
        safe_target = safe_path_segment(target, fallback="target")

        if view in ("decompile", "all"):
            dec = await bridge.decompile_function_async(project, program, target)
            if dec.get("status") != "success":
                return self._attach_meta(_tool_error(str(dec.get("error", "Decompile failed"))), server_info)
            if not include_locals:
                dec = {k: v for k, v in dec.items() if k != "local_variables"}

            c_code = str(dec.get("c_code", ""))
            c_lines = c_code.splitlines()
            if self._should_spill(output_mode, line_count=len(c_lines), char_count=len(c_code)):
                file_text = self._format_decompile_file(program_id, target, dec)
                dump_path, line_count, size_bytes = self._write_dump_file(
                    project, program, f"{safe_target}.c", file_text
                )
                dump_paths["decompile"] = str(dump_path)
                preview_lines = c_lines[:20]
                preview = "\n".join(preview_lines)
                locals_list = dec.get("local_variables")
                structured["decompile"] = {
                    "status": "success",
                    "spilled_to_disk": True,
                    "dump_path": str(dump_path),
                    "function_name": dec.get("function_name", target),
                    "address": dec.get("address", ""),
                    "signature": dec.get("signature", ""),
                    "line_count": line_count,
                    "size_bytes": size_bytes,
                    "local_variable_count": len(locals_list) if isinstance(locals_list, list) else 0,
                    "preview": preview,
                }
                more_lines = max(0, len(c_lines) - len(preview_lines))
                text_parts.append(
                    f"// Decompiled {dec.get('function_name', target)} @ {dec.get('address', '?')} "
                    f"({len(c_lines)} C lines, {size_bytes}B) written to: {dump_path}\n"
                    f"// Use Grep or Read(offset, limit) on this file instead of loading full code into context.\n"
                    f"{preview}"
                    + (f"\n// ... (+{more_lines} more C lines in {dump_path})" if more_lines else "")
                )
            else:
                structured["decompile"] = dec
                text_parts.append(
                    f"// {dec.get('function_name', target)} @ {dec.get('address', '?')}\n"
                    f"{c_code}"
                )

        if view in ("disassembly", "all"):
            dis = await bridge.get_disassembly_async(
                project, program, target, end_address=end_addr, max_instructions=max_inst
            )
            if dis.get("status") != "success":
                return self._attach_meta(_tool_error(str(dis.get("error", "Disassembly failed"))), server_info)
            insts = dis.get("instructions", [])
            asm_lines = self._format_disassembly_lines(insts)
            asm_body = "\n".join(asm_lines)
            if self._should_spill(output_mode, line_count=len(insts), char_count=len(asm_body)):
                header_lines = [
                    f"; Program: {program_id}",
                    f"; Target: {dis.get('function_name', target)} ({len(insts)} instructions)",
                ]
                if dis.get("signature"):
                    header_lines.append(f"; Signature: {dis['signature']}")
                if end_addr:
                    header_lines.append(f"; Range: {target} .. {end_addr}")
                if dis.get("truncated"):
                    header_lines.append(f"; Note: truncated at max_instructions={max_inst}")
                file_text = "\n".join(header_lines) + "\n" + asm_body + "\n"
                if end_addr:
                    safe_end = safe_path_segment(end_addr, fallback="end")
                    asm_filename = f"{safe_target}_to_{safe_end}.asm"
                else:
                    asm_filename = f"{safe_target}.asm"
                dump_path, line_count, size_bytes = self._write_dump_file(
                    project, program, asm_filename, file_text
                )
                dump_paths["disassembly"] = str(dump_path)
                preview_lines = asm_lines[:15]
                preview = "\n".join(preview_lines)
                structured["disassembly"] = {
                    "status": "success",
                    "spilled_to_disk": True,
                    "dump_path": str(dump_path),
                    "function_name": dis.get("function_name", target),
                    "instruction_count": len(insts),
                    "line_count": line_count,
                    "size_bytes": size_bytes,
                    "truncated": bool(dis.get("truncated", False)),
                    "start_address": insts[0].get("address", "") if insts else "",
                    "end_address": insts[-1].get("address", "") if insts else "",
                    "preview": preview,
                }
                more_insts = max(0, len(insts) - len(preview_lines))
                lines = [
                    f"; Disassembly of {target} ({len(insts)} instructions, {size_bytes}B) written to: {dump_path}",
                    "; Use Grep or Read(offset, limit) on this file instead of loading full disassembly into context.",
                    *preview_lines,
                ]
                if more_insts:
                    lines.append(f"; ... (+{more_insts} more instructions in {dump_path})")
                text_parts.append("\n".join(lines))
            else:
                structured["disassembly"] = dis
                lines = [f"; Disassembly of {target} ({len(insts)} instructions):"]
                for asm_line in asm_lines[:40]:
                    lines.append(f"  {asm_line}")
                if len(asm_lines) > 40:
                    lines.append(f"  ; ... +{len(asm_lines) - 40} more in structuredContent")
                text_parts.append("\n".join(lines))

        if view in ("cfg", "all"):
            cfg = await bridge.get_basic_blocks_async(project, program, target)
            if cfg.get("status") != "success":
                return self._attach_meta(_tool_error(str(cfg.get("error", "CFG extraction failed"))), server_info)
            if not include_cfg_inst and isinstance(cfg.get("basic_blocks"), list):
                cfg = dict(cfg)
                cfg["basic_blocks"] = [
                    {k: v for k, v in b.items() if k != "instructions"}
                    for b in cfg["basic_blocks"]
                ]
            compact_cfg_str = _compact_json(cfg)
            block_count = int(cfg.get("block_count", len(cfg.get("basic_blocks", []))))
            if self._should_spill(output_mode, line_count=block_count, char_count=len(compact_cfg_str)):
                pretty_cfg = json.dumps(cfg, indent=2) + "\n"
                dump_path, line_count, size_bytes = self._write_dump_file(
                    project, program, f"{safe_target}.cfg.json", pretty_cfg
                )
                dump_paths["cfg"] = str(dump_path)
                structured["cfg"] = {
                    "status": "success",
                    "spilled_to_disk": True,
                    "dump_path": str(dump_path),
                    "function_name": cfg.get("function_name", target),
                    "address": cfg.get("address", ""),
                    "block_count": block_count,
                    "edge_count": int(cfg.get("edge_count", len(cfg.get("edges", [])))),
                    "line_count": line_count,
                    "size_bytes": size_bytes,
                }
                text_parts.append(
                    f"CFG for `{cfg.get('function_name', target)}`: "
                    f"{block_count} blocks, {cfg.get('edge_count', 0)} edges ({size_bytes}B) "
                    f"written to: {dump_path}\n"
                    "Use Grep or Read(offset, limit) on this file to inspect blocks/edges."
                )
            else:
                structured["cfg"] = cfg
                text_parts.append(
                    f"CFG for `{cfg.get('function_name', target)}`: "
                    f"{cfg.get('block_count', 0)} blocks, {cfg.get('edge_count', 0)} edges."
                )

        if dump_paths:
            structured["dump_paths"] = dump_paths

        links = [
            _make_resource_link(
                f"ghidra://{project}/{program}/functions/{target}/decompiled",
                f"{target} (C)",
                "Decompiled C pseudocode",
                mime_type="text/x-c",
            )
        ]
        return self._attach_meta(
            _tool_ok("\n\n".join(text_parts), structured, resource_links=links),
            server_info,
        )

    async def _call_trace_references(
        self, args: Dict[str, Any], server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        program_id = args.get("program_id")
        target = args.get("target")
        if not isinstance(program_id, str) or not isinstance(target, str):
            raise MCPProtocolError(INVALID_PARAMS, "Missing required 'program_id' and 'target'")
        project, program = parse_program_id(program_id)
        mode = args.get("mode", "both")
        direction = args.get("direction", "both")
        depth = max(1, min(5, int(args.get("depth", 2))))
        limit = max(1, min(200, int(args.get("limit", 50))))

        bridge = self._get_bridge()
        structured: Dict[str, Any] = {
            "status": "success",
            "program_id": program_id,
            "target": target,
            "mode": mode,
        }
        parts: List[str] = []

        if mode in ("xrefs", "both"):
            xrefs = await bridge.get_xrefs_async(project, program, target, direction=direction)
            if xrefs.get("status") == "success":
                for key in ("references_to", "references_from"):
                    if isinstance(xrefs.get(key), list):
                        xrefs[key] = xrefs[key][:limit]
                structured["xrefs"] = xrefs
                in_n = len(xrefs.get("references_to", []))
                out_n = len(xrefs.get("references_from", []))
                parts.append(f"Xrefs for `{target}`: {in_n} incoming, {out_n} outgoing.")
            elif mode == "xrefs":
                return self._attach_meta(_tool_error(str(xrefs.get("error", "Xrefs failed"))), server_info)

        if mode in ("call_graph", "both"):
            cg = await bridge.get_call_graph_async(project, program, target, depth=depth)
            if cg.get("status") == "success":
                structured["call_graph"] = cg
                graph = cg.get("call_graph", {})
                parts.append(
                    f"Call graph (depth={depth}): "
                    f"{len(graph.get('callers', []))} callers, "
                    f"{len(graph.get('callees', []))} callees."
                )
            elif mode == "call_graph":
                return self._attach_meta(_tool_error(str(cg.get("error", "Call graph failed"))), server_info)

        return self._attach_meta(_tool_ok("\n".join(parts) or f"Traced `{target}`.", structured), server_info)

    async def _call_search_binary(
        self,
        ctx: RequestContext,
        args: Dict[str, Any],
        server_info: Dict[str, Any],
        emit_progress: Optional[ProgressEmitter],
    ) -> Dict[str, Any]:
        program_id = args.get("program_id")
        mode = args.get("mode")
        if not isinstance(program_id, str) or mode not in ("strings", "bytes", "data"):
            raise MCPProtocolError(
                INVALID_PARAMS, "Required: 'program_id' and mode in ('strings', 'bytes', 'data')"
            )
        project, program = parse_program_id(program_id)
        limit = max(1, min(200, int(args.get("limit", 50))))
        offset = max(0, int(args.get("offset", 0)))
        want_async = bool(args.get("async_task", False))

        if want_async and not ctx.has_extension(EXT_TASKS):
            raise MCPProtocolError(
                MISSING_REQUIRED_CLIENT_CAPABILITY,
                f"async_task=true requires client capability '{EXT_TASKS}'",
                data={"requiredCapabilities": {"extensions": {EXT_TASKS: {}}}},
                http_status=400,
            )

        async def _run(task_handle: Optional[TaskHandle] = None) -> Dict[str, Any]:
            bridge = self._get_bridge()
            if task_handle:
                await task_handle.set_status_message(f"Searching {mode} in {program_id}")
            if emit_progress:
                await emit_progress(0.2, 1.0, f"Searching {mode} in {program_id}")

            if mode == "strings":
                raw = await bridge.search_strings_async(
                    project,
                    program,
                    min_length=int(args.get("min_length", 4)),
                    pattern=args.get("pattern"),
                )
                if raw.get("status") != "success":
                    return _tool_error(str(raw.get("error", "String search failed")))
                all_strings = raw.get("strings", [])
                total = len(all_strings)
                page = all_strings[offset : offset + limit]
                structured = {
                    "status": "success",
                    "program_id": program_id,
                    "mode": "strings",
                    "total_count": total,
                    "returned_count": len(page),
                    "offset": offset,
                    "limit": limit,
                    "has_more": offset + len(page) < total,
                    "results": page,
                }
                lines = [f"Strings in `{program_id}` ({len(page)}/{total}, offset={offset}):"]
                for s in page[:25]:
                    val = str(s.get("value", ""))[:80]
                    refs = len(s.get("references", []))
                    lines.append(f"  {s.get('address')}  {val!r} ({refs} refs)")
                if len(page) > 25:
                    lines.append(f"  ... +{len(page) - 25} more in structuredContent")
                return _tool_ok("\n".join(lines), structured)

            if mode == "bytes":
                pattern = args.get("pattern")
                if not isinstance(pattern, str) or not pattern:
                    raise MCPProtocolError(INVALID_PARAMS, "mode='bytes' requires 'pattern'")
                raw = await bridge.search_bytes_async(
                    project,
                    program,
                    pattern=pattern,
                    max_results=offset + limit,
                    start_address=args.get("start_address"),
                    end_address=args.get("end_address"),
                )
                if raw.get("status") != "success":
                    return _tool_error(str(raw.get("error", "Byte search failed")))
                matches = raw.get("matches", [])
                total = int(raw.get("match_count", len(matches)))
                page = matches[offset : offset + limit]
                structured = {
                    "status": "success",
                    "program_id": program_id,
                    "mode": "bytes",
                    "total_count": total,
                    "returned_count": len(page),
                    "offset": offset,
                    "limit": limit,
                    "has_more": offset + len(page) < total,
                    "results": page,
                }
                summary = f"Byte pattern `{pattern}` in `{program_id}`: {len(page)}/{total} matches."
                return _tool_ok(summary, structured)

            # mode == "data"
            address = args.get("address")
            if not isinstance(address, str) or not address:
                raise MCPProtocolError(INVALID_PARAMS, "mode='data' requires 'address'")
            raw = await bridge.get_data_at_address_async(
                project,
                program,
                address=address,
                length_or_type=str(args.get("length_or_type", "32")),
                format_type=str(args.get("format", "hex")),
            )
            if raw.get("status") != "success":
                return _tool_error(str(raw.get("error", "Data read failed")))
            structured = {
                "status": "success",
                "program_id": program_id,
                "mode": "data",
                "data": raw,
            }
            summary = f"Data @ {address} in `{program_id}`: {_compact_json(raw)[:300]}"
            return _tool_ok(summary, structured)

        if want_async:
            return self.tasks.create_task(
                ctx=ctx,
                tool_name="search_binary",
                runner=lambda h: _run(task_handle=h),
                server_info=server_info,
                status_message=f"Queued {mode} search on {program_id}",
            )

        return self._attach_meta(await _run(), server_info)

    async def _call_annotate_program(
        self, args: Dict[str, Any], server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        program_id = args.get("program_id")
        operations = args.get("operations")
        if not isinstance(program_id, str) or not isinstance(operations, list) or not operations:
            raise MCPProtocolError(
                INVALID_PARAMS, "Required: 'program_id' and non-empty 'operations' array"
            )
        project, program = parse_program_id(program_id)
        bridge = self._get_bridge()

        results: List[Dict[str, Any]] = []
        applied = 0
        failed = 0
        for op in operations:
            action = op.get("action")
            target = op.get("target")
            if action == "rename_symbol":
                res = await bridge.rename_symbol_async(
                    project, program, target, op.get("new_name", "")
                )
            elif action == "add_comment":
                res = await bridge.add_comment_async(
                    project,
                    program,
                    target,
                    op.get("comment", ""),
                    comment_type=op.get("comment_type", "eol"),
                )
            elif action == "set_function_signature":
                res = await bridge.set_function_signature_async(
                    project, program, target, op.get("signature", "")
                )
            else:
                res = {"status": "error", "error": f"Unknown action: {action}"}

            entry = {"action": action, "target": target, **res}
            results.append(entry)
            if res.get("status") == "success":
                applied += 1
            else:
                failed += 1

        if applied > 0:
            await self.events.emit(
                "ghidra.program.annotated",
                {"program_id": program_id, "operations": results},
            )
            await self.subscriptions.notify_resources_updated(
                f"ghidra://{project}/{program}/overview"
            )

        structured = {
            "status": "success" if failed == 0 else ("partial" if applied > 0 else "error"),
            "program_id": program_id,
            "applied": applied,
            "failed": failed,
            "results": results,
        }
        summary = f"Annotated `{program_id}`: {applied} applied, {failed} failed."
        if applied == 0 and failed > 0:
            return self._attach_meta(_tool_error(summary, structured), server_info)
        return self._attach_meta(_tool_ok(summary, structured), server_info)

    async def _call_patch_bytes(
        self, ctx: RequestContext, args: Dict[str, Any], server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        program_id = args.get("program_id")
        address = args.get("address")
        hex_bytes = args.get("bytes")
        if not all(isinstance(v, str) and v for v in (program_id, address, hex_bytes)):
            raise MCPProtocolError(
                INVALID_PARAMS, "Required: 'program_id', 'address', and 'bytes'"
            )
        project, program = parse_program_id(program_id)

        confirm = bool(args.get("confirm", False))
        input_responses = ctx.params.get("inputResponses")
        request_state = ctx.params.get("requestState")
        digest = compute_request_digest("tools/call", "patch_bytes", args)

        # MRTR (SEP-2322): request user confirmation via form elicitation if supported
        if not confirm and ctx.supports_elicitation_form():
            if not input_responses:
                token = sign_request_state(
                    self.config.state_secret,
                    payload={"program_id": program_id, "address": address, "bytes": hex_bytes},
                    principal=ctx.principal,
                    request_digest=digest,
                )
                return {
                    "resultType": "input_required",
                    "inputRequests": {
                        "confirm_patch": {
                            "method": "elicitation/create",
                            "params": {
                                "mode": "form",
                                "message": (
                                    f"Confirm destructive byte patch in {program_id} "
                                    f"at {address} with hex bytes '{hex_bytes}'?"
                                ),
                                "requestedSchema": {
                                    "type": "object",
                                    "properties": {
                                        "approved": {
                                            "type": "boolean",
                                            "title": "Approve patch",
                                            "default": False,
                                        }
                                    },
                                    "required": ["approved"],
                                },
                            },
                        }
                    },
                    "requestState": token,
                    "_meta": {"io.modelcontextprotocol/serverInfo": server_info},
                }

            # Verify HMAC-signed requestState on MRTR retry
            if not request_state:
                raise MCPProtocolError(
                    INVALID_PARAMS, "Missing 'requestState' on MRTR confirmation retry"
                )
            verify_request_state(
                self.config.state_secret,
                request_state,
                principal=ctx.principal,
                request_digest=digest,
            )
            resp = input_responses.get("confirm_patch") if isinstance(input_responses, dict) else None
            if not isinstance(resp, dict) or resp.get("action") != "accept" or not (resp.get("content") or {}).get("approved"):
                return self._attach_meta(
                    _tool_ok(
                        f"Patch at {address} in `{program_id}` cancelled by user.",
                        {"status": "cancelled", "program_id": program_id, "address": address},
                    ),
                    server_info,
                )

        bridge = self._get_bridge()
        raw = await bridge.patch_bytes_async(project, program, address, hex_bytes)
        if raw.get("status") != "success":
            return self._attach_meta(_tool_error(str(raw.get("error", "Patch failed"))), server_info)

        await self.events.emit(
            "ghidra.program.patched",
            {"program_id": program_id, "address": address, "bytes": hex_bytes},
        )
        await self.subscriptions.notify_resources_updated(
            f"ghidra://{project}/{program}/overview"
        )
        structured = {
            "status": "success",
            "program_id": program_id,
            "address": address,
            "bytes": hex_bytes,
            "original_bytes": raw.get("original_bytes", ""),
            "patched_bytes": raw.get("patched_bytes", hex_bytes),
        }
        summary = f"Patched `{program_id}` @ {address} -> {hex_bytes}."
        return self._attach_meta(_tool_ok(summary, structured), server_info)

    async def _call_emulate_function(
        self,
        ctx: RequestContext,
        args: Dict[str, Any],
        server_info: Dict[str, Any],
        emit_progress: Optional[ProgressEmitter],
    ) -> Dict[str, Any]:
        program_id = args.get("program_id")
        target = args.get("target")
        if not isinstance(program_id, str) or not isinstance(target, str):
            raise MCPProtocolError(INVALID_PARAMS, "Missing required 'program_id' and 'target'")
        project, program = parse_program_id(program_id)
        registers = args.get("registers")
        memory = args.get("memory")
        max_steps = max(1, min(100_000, int(args.get("max_steps", 1000))))
        want_async = bool(args.get("async_task", False))

        if want_async and not ctx.has_extension(EXT_TASKS):
            raise MCPProtocolError(
                MISSING_REQUIRED_CLIENT_CAPABILITY,
                f"async_task=true requires client capability '{EXT_TASKS}'",
                data={"requiredCapabilities": {"extensions": {EXT_TASKS: {}}}},
                http_status=400,
            )

        async def _run(task_handle: Optional[TaskHandle] = None) -> Dict[str, Any]:
            bridge = self._get_bridge()
            if task_handle:
                await task_handle.set_status_message(f"Emulating {target} (max {max_steps} steps)")
            if emit_progress:
                await emit_progress(0.25, 1.0, f"Emulating {target}")
            raw = await bridge.emulate_function_async(
                project,
                program,
                target,
                registers=registers,
                memory=memory,
                max_steps=max_steps,
            )
            if raw.get("status") != "success":
                return _tool_error(str(raw.get("error", "Emulation failed")))

            steps = int(raw.get("steps_executed", 0))
            structured = {
                "status": "success",
                "program_id": program_id,
                "target": target,
                "steps_executed": steps,
                "final_registers": raw.get("final_registers", {}),
                "return_value": str(raw.get("return_value", "")),
            }
            await self.events.emit(
                "ghidra.emulation.completed",
                {
                    "program_id": program_id,
                    "target": target,
                    "status": "success",
                    "steps_executed": steps,
                },
            )
            summary = (
                f"Emulated `{target}` in `{program_id}` ({steps} steps, "
                f"ret={structured['return_value'] or '?'})."
            )
            return _tool_ok(summary, structured)

        if want_async:
            return self.tasks.create_task(
                ctx=ctx,
                tool_name="emulate_function",
                runner=lambda h: _run(task_handle=h),
                server_info=server_info,
                status_message=f"Queued emulation of {target}",
            )

        return self._attach_meta(await _run(), server_info)

    async def _call_ui_refresh(
        self, args: Dict[str, Any], server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        view = args.get("view", "all")
        if view == "call_graph":
            return await self._call_trace_references(
                {
                    "program_id": args["program_id"],
                    "target": args["target"],
                    "mode": "both",
                    "depth": 2,
                },
                server_info,
            )
        return await self._call_inspect_code(
            {
                "program_id": args["program_id"],
                "target": args["target"],
                "view": view,
                "include_cfg_instructions": True,
                "output_mode": "inline",
            },
            server_info,
        )

    async def _call_ui_quick_annotate(
        self, args: Dict[str, Any], server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        action = args.get("action")
        op: Dict[str, Any] = {"action": action, "target": args.get("target")}
        if action == "rename_symbol":
            op["new_name"] = args.get("value", "")
        elif action == "add_comment":
            op["comment"] = args.get("value", "")
            op["comment_type"] = args.get("comment_type", "eol")
        return await self._call_annotate_program(
            {"program_id": args["program_id"], "operations": [op]},
            server_info,
        )
