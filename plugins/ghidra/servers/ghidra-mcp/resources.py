"""
MCP 2026-07-28 Resources, RFC 6570 Resource Templates, Prompts, and Completions.

Serves:
- ghidra://projects (static resource listing cached analyzed binaries)
- ui://ghidra/*.html (MCP App views, mimeType: text/html;profile=mcp-app)
- skill://<name>/SKILL.md & supporting files (SEP-2640 Skills)
- RFC 6570 Resource Templates:
    ghidra://{project}/{program}/overview
    ghidra://{project}/{program}/memory-map
    ghidra://{project}/{program}/symbols/{type}
    ghidra://{project}/{program}/functions/{target}/decompiled
    ghidra://{project}/{program}/functions/{target}/disassembly
    ghidra://{project}/{program}/functions/{target}/cfg
- Curated RE Prompts (analyze-binary, decompile-and-explain, hunt-vulnerabilities, triage-malware)
- completion/complete for prompt arguments & resource template variables
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import unquote

from apps import list_ui_resources, read_ui_resource
from config import ServerConfig
from ghidra_bridge import GhidraBridge
from protocol import (
    INVALID_PARAMS,
    MCPProtocolError,
    RequestContext,
    complete_result,
    paginate_items,
)
from skills import SkillRegistry


RESOURCE_TEMPLATES: List[Dict[str, Any]] = [
    {
        "uriTemplate": "ghidra://{project}/{program}/overview",
        "name": "program-overview",
        "title": "Program Overview",
        "description": "Cached architecture, compiler, entry point, function count, and section summary.",
        "mimeType": "application/json",
    },
    {
        "uriTemplate": "ghidra://{project}/{program}/memory-map",
        "name": "program-memory-map",
        "title": "Program Memory Map",
        "description": "Memory blocks with start/end addresses, sizes, and R/W/X permissions.",
        "mimeType": "application/json",
    },
    {
        "uriTemplate": "ghidra://{project}/{program}/symbols/{type}",
        "name": "program-symbols",
        "title": "Program Symbols",
        "description": "Imported and/or exported symbols (type: all | imports | exports).",
        "mimeType": "application/json",
    },
    {
        "uriTemplate": "ghidra://{project}/{program}/functions/{target}/decompiled",
        "name": "function-decompiled",
        "title": "Decompiled Function (C)",
        "description": "Decompiled C pseudocode for a function name or hex address.",
        "mimeType": "text/x-c",
    },
    {
        "uriTemplate": "ghidra://{project}/{program}/functions/{target}/disassembly",
        "name": "function-disassembly",
        "title": "Function Disassembly",
        "description": "Assembly instructions for a function name or hex address.",
        "mimeType": "text/plain",
    },
    {
        "uriTemplate": "ghidra://{project}/{program}/functions/{target}/cfg",
        "name": "function-cfg",
        "title": "Function Control Flow Graph",
        "description": "Basic blocks and directed control-flow edges in JSON.",
        "mimeType": "application/json",
    },
]

PROMPTS: List[Dict[str, Any]] = [
    {
        "name": "analyze-binary",
        "title": "Analyze Binary",
        "description": "Structured initial binary reconnaissance: metadata, sections, key symbols, and entry points.",
        "arguments": [
            {
                "name": "binary_path",
                "title": "Binary Path",
                "description": "Path to the executable or library to analyze.",
                "required": True,
            },
            {
                "name": "analysis_mode",
                "title": "Analysis Mode",
                "description": "'default' or 'minimal'",
                "required": False,
            },
        ],
    },
    {
        "name": "decompile-and-explain",
        "title": "Decompile & Explain Function",
        "description": "Decompile a function, trace callers/callees, and summarize logic, inputs, and risks.",
        "arguments": [
            {
                "name": "program_id",
                "title": "Program Handle",
                "description": "Stateless '<project>/<program>' handle.",
                "required": True,
            },
            {
                "name": "target",
                "title": "Function or Address",
                "description": "Function name or hex address (e.g. 'main' or '0x401000').",
                "required": True,
            },
        ],
    },
    {
        "name": "hunt-vulnerabilities",
        "title": "Hunt Binary Vulnerabilities",
        "description": "Sink-to-source vulnerability audit using compact Ghidra tools and the vulnerability-hunting skill.",
        "arguments": [
            {
                "name": "program_id",
                "title": "Program Handle",
                "description": "Stateless '<project>/<program>' handle.",
                "required": True,
            },
            {
                "name": "focus",
                "title": "Focus Area",
                "description": "Optional focus: memory-corruption, format-string, auth, crypto, or all.",
                "required": False,
            },
        ],
    },
    {
        "name": "triage-malware",
        "title": "Triage Suspicious Binary",
        "description": "Static malware triage: packing checks, IOCs, capabilities, and isolated P-code deobfuscation.",
        "arguments": [
            {
                "name": "binary_path",
                "title": "Binary Path",
                "description": "Path to the sample to triage.",
                "required": True,
            }
        ],
    },
]

PROMPTS_BY_NAME: Dict[str, Dict[str, Any]] = {p["name"]: p for p in PROMPTS}

_GHIDRA_OVERVIEW_RE = re.compile(r"^ghidra://([^/]+)/([^/]+)/overview$")
_GHIDRA_MEMMAP_RE = re.compile(r"^ghidra://([^/]+)/([^/]+)/memory-map$")
_GHIDRA_SYMBOLS_RE = re.compile(r"^ghidra://([^/]+)/([^/]+)/symbols/(all|imports|exports)$")
_GHIDRA_FUNC_RE = re.compile(
    r"^ghidra://([^/]+)/([^/]+)/functions/([^/]+)/(decompiled|disassembly|cfg)$"
)


class ResourceAndPromptService:
    """Handles resources/*, prompts/*, and completion/complete."""

    def __init__(
        self,
        config: ServerConfig,
        bridge_provider: Callable[[], GhidraBridge],
        skills: SkillRegistry,
    ):
        self.config = config
        self._get_bridge = bridge_provider
        self.skills = skills

    def _cache_scope(self) -> str:
        return "private" if self.config.auth_mode == "bearer" else "public"

    # ------------------------------------------------------------------
    # Resources
    # ------------------------------------------------------------------

    def handle_resources_list(
        self, ctx: RequestContext, server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        resources: List[Dict[str, Any]] = [
            {
                "uri": "ghidra://projects",
                "name": "ghidra-projects",
                "title": "Cached Ghidra Projects",
                "description": "List of binaries already imported and cached in the Ghidra workspace.",
                "mimeType": "application/json",
            }
        ]
        # Include cached project overview resources dynamically
        try:
            bridge = self._get_bridge()
            for proj in bridge.list_cached_projects():
                pid = proj.get("program_id")
                if pid and "/" in pid:
                    p_name, prog_name = pid.split("/", 1)
                    resources.append(
                        {
                            "uri": f"ghidra://{p_name}/{prog_name}/overview",
                            "name": f"{prog_name}-overview",
                            "title": f"{prog_name} Overview",
                            "description": f"Cached overview for {pid} ({proj.get('language') or 'unknown'})",
                            "mimeType": "application/json",
                        }
                    )
        except Exception:
            pass

        resources.extend(list_ui_resources())
        resources.extend(self.skills.list_skill_resources_metadata())

        page, next_cursor = paginate_items(resources, ctx.params.get("cursor"), page_size=50)
        payload: Dict[str, Any] = {"resources": page}
        if next_cursor is not None:
            payload["nextCursor"] = next_cursor
        return complete_result(
            payload,
            server_info=server_info,
            ttl_ms=self.config.default_ttl_ms,
            cache_scope=self._cache_scope(),
        )

    def handle_resource_templates_list(
        self, ctx: RequestContext, server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        page, next_cursor = paginate_items(
            RESOURCE_TEMPLATES, ctx.params.get("cursor"), page_size=50
        )
        payload: Dict[str, Any] = {"resourceTemplates": page}
        if next_cursor is not None:
            payload["nextCursor"] = next_cursor
        return complete_result(
            payload,
            server_info=server_info,
            ttl_ms=300_000,
            cache_scope="public",
        )

    async def handle_resources_read(
        self, ctx: RequestContext, server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        uri = ctx.params.get("uri")
        if not isinstance(uri, str) or not uri:
            raise MCPProtocolError(INVALID_PARAMS, "Missing required string 'uri'")

        # 1. MCP Apps ui:// resources
        if uri.startswith("ui://"):
            ui_item = read_ui_resource(uri)
            if ui_item is None:
                raise MCPProtocolError(INVALID_PARAMS, f"Unknown UI resource: '{uri}'")
            return complete_result(
                {"contents": [ui_item]},
                server_info=server_info,
                ttl_ms=3_600_000,
                cache_scope="public",
            )

        # 2. Skills skill:// resources
        if uri.startswith("skill://"):
            skill_item = self.skills.read_skill_resource(uri)
            if skill_item is None:
                raise MCPProtocolError(INVALID_PARAMS, f"Unknown skill resource: '{uri}'")
            return complete_result(
                {"contents": [skill_item]},
                server_info=server_info,
                ttl_ms=300_000,
                cache_scope="public",
            )

        # 3. Ghidra workspace resources
        if uri == "ghidra://projects":
            bridge = self._get_bridge()
            projects = bridge.list_cached_projects()
            return complete_result(
                {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": json.dumps({"projects": projects}, separators=(",", ":")),
                        }
                    ]
                },
                server_info=server_info,
                ttl_ms=15_000,
                cache_scope=self._cache_scope(),
            )

        m = _GHIDRA_OVERVIEW_RE.match(uri)
        if m:
            project, program = unquote(m.group(1)), unquote(m.group(2))
            bridge = self._get_bridge()
            cached = [
                p
                for p in bridge.list_cached_projects()
                if p.get("project_name") == project and p.get("program_name") == program
            ]
            if cached:
                data = cached[0]
            else:
                data = await bridge.execute_script_async(project, program, "analyze_binary.py")
                if data.get("status") != "success":
                    raise MCPProtocolError(INVALID_PARAMS, f"Program not found: '{uri}'")
            return complete_result(
                {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": json.dumps(data, separators=(",", ":")),
                        }
                    ]
                },
                server_info=server_info,
                ttl_ms=60_000,
                cache_scope=self._cache_scope(),
            )

        m = _GHIDRA_MEMMAP_RE.match(uri)
        if m:
            project, program = unquote(m.group(1)), unquote(m.group(2))
            bridge = self._get_bridge()
            data = await bridge.get_memory_map_async(project, program)
            if data.get("status") != "success":
                raise MCPProtocolError(INVALID_PARAMS, f"Memory map unavailable for '{uri}'")
            return complete_result(
                {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": json.dumps(data, separators=(",", ":")),
                        }
                    ]
                },
                server_info=server_info,
                ttl_ms=60_000,
                cache_scope=self._cache_scope(),
            )

        m = _GHIDRA_SYMBOLS_RE.match(uri)
        if m:
            project, program, sym_type = (
                unquote(m.group(1)),
                unquote(m.group(2)),
                m.group(3),
            )
            bridge = self._get_bridge()
            data = await bridge.get_symbols_async(project, program, symbol_type=sym_type)
            if data.get("status") != "success":
                raise MCPProtocolError(INVALID_PARAMS, f"Symbols unavailable for '{uri}'")
            return complete_result(
                {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": json.dumps(data, separators=(",", ":")),
                        }
                    ]
                },
                server_info=server_info,
                ttl_ms=60_000,
                cache_scope=self._cache_scope(),
            )

        m = _GHIDRA_FUNC_RE.match(uri)
        if m:
            project, program, target, aspect = (
                unquote(m.group(1)),
                unquote(m.group(2)),
                unquote(m.group(3)),
                m.group(4),
            )
            bridge = self._get_bridge()
            if aspect == "decompiled":
                data = await bridge.decompile_function_async(project, program, target)
                if data.get("status") != "success":
                    raise MCPProtocolError(INVALID_PARAMS, f"Function not found: '{target}'")
                return complete_result(
                    {
                        "contents": [
                            {
                                "uri": uri,
                                "mimeType": "text/x-c",
                                "text": str(data.get("c_code", "")),
                            }
                        ]
                    },
                    server_info=server_info,
                    ttl_ms=30_000,
                    cache_scope=self._cache_scope(),
                )
            if aspect == "disassembly":
                data = await bridge.get_disassembly_async(project, program, target, max_instructions=200)
                if data.get("status") != "success":
                    raise MCPProtocolError(INVALID_PARAMS, f"Function not found: '{target}'")
                lines = [
                    f"{i.get('address')}  {i.get('bytes', ''):<16} {i.get('mnemonic', '')} {i.get('operands', i.get('text', ''))}".rstrip()
                    for i in data.get("instructions", [])
                ]
                return complete_result(
                    {
                        "contents": [
                            {
                                "uri": uri,
                                "mimeType": "text/plain",
                                "text": "\n".join(lines),
                            }
                        ]
                    },
                    server_info=server_info,
                    ttl_ms=30_000,
                    cache_scope=self._cache_scope(),
                )
            # aspect == "cfg"
            data = await bridge.get_basic_blocks_async(project, program, target)
            if data.get("status") != "success":
                raise MCPProtocolError(INVALID_PARAMS, f"Function not found: '{target}'")
            return complete_result(
                {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": json.dumps(data, separators=(",", ":")),
                        }
                    ]
                },
                server_info=server_info,
                ttl_ms=30_000,
                cache_scope=self._cache_scope(),
            )

        # Per MCP 2026-07-28: unknown resource MUST return -32602 INVALID_PARAMS
        raise MCPProtocolError(INVALID_PARAMS, f"Resource not found: '{uri}'")

    # ------------------------------------------------------------------
    # Prompts
    # ------------------------------------------------------------------

    def handle_prompts_list(
        self, ctx: RequestContext, server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        page, next_cursor = paginate_items(PROMPTS, ctx.params.get("cursor"), page_size=50)
        payload: Dict[str, Any] = {"prompts": page}
        if next_cursor is not None:
            payload["nextCursor"] = next_cursor
        return complete_result(
            payload,
            server_info=server_info,
            ttl_ms=300_000,
            cache_scope="public",
        )

    def handle_prompts_get(
        self, ctx: RequestContext, server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        name = ctx.params.get("name")
        if not isinstance(name, str) or name not in PROMPTS_BY_NAME:
            raise MCPProtocolError(INVALID_PARAMS, f"Unknown prompt: '{name}'")
        args = ctx.params.get("arguments") or {}
        if not isinstance(args, dict):
            raise MCPProtocolError(INVALID_PARAMS, "'arguments' must be an object")

        if name == "analyze-binary":
            binary_path = args.get("binary_path", "<binary_path>")
            mode = args.get("analysis_mode", "default")
            text = (
                f"Analyze `{binary_path}` using `analyze_binary(binary_path='{binary_path}', analysis_mode='{mode}')`. "
                "Then use `inspect_program(view='memory_map')`, `inspect_program(view='symbols', symbol_type='imports', limit=40)`, "
                "and `inspect_program(view='functions', detail='compact', limit=30)` to report architecture, entry point, "
                "notable sections (flag any RWX segments), key imports, and likely entry/handler functions."
            )
        elif name == "decompile-and-explain":
            pid = args.get("program_id", "<project>/<program>")
            target = args.get("target", "main")
            text = (
                f"Decompile `{target}` in `{pid}` using `inspect_code(program_id='{pid}', target='{target}', view='decompile')` "
                f"and trace its immediate call context with `trace_references(program_id='{pid}', target='{target}', mode='both', depth=1)`. "
                "Explain its purpose, parameters, return value, side effects, and any security concerns."
            )
        elif name == "hunt-vulnerabilities":
            pid = args.get("program_id", "<project>/<program>")
            focus = args.get("focus", "all")
            text = (
                f"Perform a vulnerability audit on `{pid}` (focus: {focus}). "
                "Load the `skill://vulnerability-hunting/SKILL.md` methodology first, then inspect imports for dangerous sinks, "
                "trace incoming xrefs via `trace_references`, decompile only reachable callers via `inspect_code` "
                "(write large disassembly/code dumps to disk with `output_mode='file'` and grep them instead of loading full dumps), "
                "store session notes under `findings_dir` as a compact `index.md` plus per-topic `topics/<topic>.md` files, "
                "and report confirmed issues with exact addresses, evidence, and severity."
            )
        else:
            binary_path = args.get("binary_path", "<binary_path>")
            text = (
                f"Triage `{binary_path}` following `skill://malware-triage/SKILL.md`. "
                "Start with `analyze_binary(analysis_mode='minimal')`, inspect memory permissions and imports, "
                "search paginated strings for IOCs/C2 indicators, dump large disassembly/stub listings to `dumps_dir` "
                "(`output_mode='file'`) and grep them, keep notes split under `findings_dir/index.md` + `topics/<topic>.md`, "
                "and safely emulate any isolated deobfuscation routine with `emulate_function`."
            )

        return complete_result(
            {
                "description": PROMPTS_BY_NAME[name]["description"],
                "messages": [
                    {
                        "role": "user",
                        "content": {"type": "text", "text": text},
                    }
                ],
            },
            server_info=server_info,
        )

    # ------------------------------------------------------------------
    # Completions
    # ------------------------------------------------------------------

    def handle_complete(
        self, ctx: RequestContext, server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        ref = ctx.params.get("ref")
        argument = ctx.params.get("argument")
        if not isinstance(ref, dict) or not isinstance(argument, dict):
            raise MCPProtocolError(INVALID_PARAMS, "Missing required 'ref' or 'argument'")
        arg_name = str(argument.get("name", ""))
        prefix = str(argument.get("value", "")).lower()

        candidates: List[str] = []
        if arg_name == "analysis_mode":
            candidates = ["default", "minimal"]
        elif arg_name == "focus":
            candidates = ["all", "memory-corruption", "format-string", "auth", "crypto"]
        elif arg_name == "type":
            candidates = ["all", "imports", "exports"]
        elif arg_name in ("program_id", "project", "program"):
            try:
                projects = self._get_bridge().list_cached_projects()
                for p in projects:
                    if arg_name == "program_id" and p.get("program_id"):
                        candidates.append(str(p["program_id"]))
                    elif arg_name == "project" and p.get("project_name"):
                        candidates.append(str(p["project_name"]))
                    elif arg_name == "program" and p.get("program_name"):
                        candidates.append(str(p["program_name"]))
            except Exception:
                pass
        elif arg_name == "target":
            candidates = ["main", "entry", "_start"]

        deduped = sorted(set(c for c in candidates if prefix in c.lower()))
        limited = deduped[:100]
        return complete_result(
            {
                "completion": {
                    "values": limited,
                    "total": len(deduped),
                    "hasMore": len(deduped) > 100,
                }
            },
            server_info=server_info,
        )
