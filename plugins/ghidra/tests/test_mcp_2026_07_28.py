"""
Stage 4 End-to-End Integration Tests: Ghidra MCP 2026-07-28 Streamable HTTP Server.

Exercises the full Starlette ASGI application over real HTTP requests/responses:
- Streamable HTTP transport: POST /mcp, 405 on GET/DELETE, 403 on bad Origin,
  400 on -32020/-32021/-32022, 404 on -32601, 202 on notification, SSE progress/logs
- server/discover: supportedVersions, capabilities + extensions, ttlMs/cacheScope, serverInfo
- Tools: 8 model-visible + 2 app-only tools, x-mcp-header validation, outputSchema/structuredContent,
  resource_link, batch annotate_program, MRTR input_required elicitation on patch_bytes,
  async Tasks lifecycle via HTTP (analyze_binary -> tasks/get + subscriptions/listen)
- Resources & Resource Templates: ghidra://projects, ghidra://*/overview, /memory-map,
  /symbols/*, /functions/*/decompiled|disassembly|cfg, -32602 on missing resource
- MCP Apps (io.modelcontextprotocol/ui): ui:// resources with text/html;profile=mcp-app,
  strict CSP, visibility=["app"] tool hiding, no csp/permissions on tool _meta.ui
- Skills (io.modelcontextprotocol/skills): skills/list, skills/get, resources/directory/read, skill:// read
- Events (io.modelcontextprotocol/events): events/list, events/poll, events/stream SSE,
  events/subscribe + Standard Webhooks delivery + events/unsubscribe
- Authorization (OAuth 2.1): RFC 9728 /.well-known/oauth-protected-resource[/mcp],
  401 WWW-Authenticate, 403 insufficient_scope step-up, RFC 8707 aud validation, dev RFC 8414
- Server Card (SEP-2127): GET /mcp/server-card (media type, ETag, 304, CORS) &
  GET /.well-known/ai-catalog.json
"""

from __future__ import annotations

import asyncio
import base64
import json
import secrets
import sys
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

SERVER_DIR = Path(__file__).resolve().parent.parent / "servers" / "ghidra-mcp"
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from apps import (
    MCP_APP_MIME_TYPE,
    UI_BINARY_OVERVIEW_URI,
    UI_CALL_GRAPH_URI,
    UI_CODE_VIEWER_URI,
)
from auth import mint_hs256_jwt
from config import (
    EXT_ENTERPRISE_AUTH,
    EXT_EVENTS,
    EXT_OAUTH_CLIENT_CREDENTIALS,
    EXT_SKILLS,
    EXT_TASKS,
    EXT_UI,
    PROTOCOL_VERSION,
    SCOPE_ADMIN,
    SCOPE_ANALYZE,
    SCOPE_READ,
    SCOPE_WRITE,
    ServerConfig,
)
from events import sign_standard_webhook
from ghidra_bridge import make_program_id
from protocol import (
    HEADER_MISMATCH,
    INVALID_PARAMS,
    META_CLIENT_CAPABILITIES,
    META_CLIENT_INFO,
    META_LOG_LEVEL,
    META_PROTOCOL_VERSION,
    META_SERVER_INFO,
    META_SUBSCRIPTION_ID,
    METHOD_NOT_FOUND,
    MISSING_REQUIRED_CLIENT_CAPABILITY,
    UNSUPPORTED_PROTOCOL_VERSION,
    encode_mcp_header_value,
)
from server import create_app
from server_card import AI_CATALOG_MEDIA_TYPE, SERVER_CARD_MEDIA_TYPE


class FakeGhidraBridge:
    """In-memory deterministic GhidraBridge for fast ASGI integration tests."""

    def __init__(self) -> None:
        self.projects: Dict[str, Dict[str, Any]] = {}
        self.renamed: Dict[str, str] = {}
        self.comments: Dict[str, str] = {}
        self.patches: Dict[str, str] = {}

    def list_cached_projects(self) -> List[Dict[str, Any]]:
        return list(self.projects.values())

    async def analyze_binary_async(
        self,
        binary_path: str,
        project_name: Optional[str] = None,
        timeout: int = 600,
        force: bool = False,
        analysis_mode: str = "default",
        on_progress=None,
    ) -> Dict[str, Any]:
        if on_progress:
            await on_progress(0.2, 1.0, "Hashing binary")
        proj = project_name or "proj_demo"
        prog = Path(binary_path).name or "sample.elf"
        pid = make_program_id(proj, prog)
        if on_progress:
            await on_progress(0.8, 1.0, "Running analyzers")
        data = {
            "status": "success",
            "program_id": pid,
            "project_name": proj,
            "program_name": prog,
            "language": "x86:LE:64:default",
            "compiler": "gcc",
            "executable_format": "ELF",
            "image_base": "0x00400000",
            "function_count": 3,
            "cached": pid in self.projects and not force,
            "memory_blocks": [
                {
                    "name": ".text",
                    "start": "0x00401000",
                    "end": "0x00402000",
                    "size": 4096,
                    "read": True,
                    "write": False,
                    "execute": True,
                    "initialized": True,
                },
                {
                    "name": ".data",
                    "start": "0x00404000",
                    "end": "0x00405000",
                    "size": 4096,
                    "read": True,
                    "write": True,
                    "execute": False,
                    "initialized": True,
                },
            ],
        }
        self.projects[pid] = data
        if on_progress:
            await on_progress(1.0, 1.0, "Done")
        return data

    async def list_functions_async(
        self, project_name, program_name, filter_pattern=None, limit=50, offset=0
    ):
        funcs = [
            {
                "name": self.renamed.get("main", "main"),
                "address": "0x00401000",
                "size": 128,
                "signature": "int main(int argc, char **argv)",
                "parameters": [{"name": "argc", "type": "int", "ordinal": 0}],
            },
            {
                "name": "check_auth",
                "address": "0x00401100",
                "size": 64,
                "signature": "int check_auth(char *pw)",
                "parameters": [{"name": "pw", "type": "char *", "ordinal": 0}],
            },
        ]
        if filter_pattern:
            funcs = [f for f in funcs if filter_pattern in f["name"]]
        return {
            "status": "success",
            "total_count": len(funcs),
            "returned_count": len(funcs[offset : offset + limit]),
            "offset": offset,
            "limit": limit,
            "has_more": offset + limit < len(funcs),
            "functions": funcs[offset : offset + limit],
        }

    async def get_symbols_async(self, project_name, program_name, symbol_type="all"):
        return {
            "status": "success",
            "imports": [{"name": "strcpy", "library": "libc.so.6", "address": "0x00403010"}],
            "exports": [{"name": "main", "address": "0x00401000"}],
        }

    async def list_classes_async(self, project_name, program_name, filter_pattern=None):
        return {
            "status": "success",
            "classes": [{"name": "AuthManager", "vtable": "0x00404100", "methods": ["verify"]}],
        }

    async def get_memory_map_async(self, project_name, program_name):
        pid = make_program_id(project_name, program_name)
        blocks = self.projects.get(pid, {}).get("memory_blocks", [])
        return {"status": "success", "blocks": blocks}

    async def decompile_function_async(self, project_name, program_name, function):
        return {
            "status": "success",
            "function_name": function,
            "address": "0x00401000",
            "signature": f"int {function}(void)",
            "c_code": f"int {function}(void) {{\n  return check_auth(\"secret\");\n}}\n",
            "local_variables": [{"name": "local_8", "type": "int", "size": 4}],
        }

    async def get_disassembly_async(
        self, project_name, program_name, identifier, end_address=None, max_instructions=80
    ):
        return {
            "status": "success",
            "instructions": [
                {"address": "0x00401000", "bytes": "55", "mnemonic": "PUSH", "operands": "RBP"},
                {"address": "0x00401001", "bytes": "4889e5", "mnemonic": "MOV", "operands": "RBP,RSP"},
            ],
        }

    async def get_basic_blocks_async(self, project_name, program_name, function):
        return {
            "status": "success",
            "function_name": function,
            "address": "0x00401000",
            "block_count": 2,
            "edge_count": 1,
            "basic_blocks": [
                {
                    "start": "0x00401000",
                    "end": "0x00401020",
                    "name": "entry",
                    "size": 32,
                    "instruction_count": 2,
                    "instructions": [{"address": "0x00401000", "mnemonic": "PUSH", "text": "PUSH RBP"}],
                },
                {
                    "start": "0x00401021",
                    "end": "0x00401040",
                    "name": "exit",
                    "size": 31,
                    "instruction_count": 1,
                    "instructions": [{"address": "0x00401021", "mnemonic": "RET", "text": "RET"}],
                },
            ],
            "edges": [{"from": "0x00401000", "to": "0x00401021", "type": "FALL_THROUGH"}],
        }

    async def get_xrefs_async(self, project_name, program_name, address, direction="both"):
        return {
            "status": "success",
            "references_to": [{"from": "0x00401010", "function": "main", "type": "UNCONDITIONAL_CALL"}],
            "references_from": [{"to": "0x00403010", "function": "strcpy", "type": "UNCONDITIONAL_CALL"}],
        }

    async def get_call_graph_async(self, project_name, program_name, function, depth=2):
        return {
            "status": "success",
            "function": {"name": function, "address": "0x00401100"},
            "recursive": depth > 1,
            "call_graph": {
                "callers": [{"name": "main", "address": "0x00401000", "depth": 1}],
                "callees": [{"name": "strcpy", "address": "0x00403010", "depth": 1}],
            },
        }

    async def search_strings_async(self, project_name, program_name, min_length=4, pattern=None):
        items = [
            {"address": "0x00402010", "value": "password_ok", "length": 11, "references": []},
            {"address": "0x00402020", "value": "access_denied", "length": 13, "references": []},
            {"address": "0x00402030", "value": "http://c2.example", "length": 17, "references": []},
        ]
        if pattern:
            items = [i for i in items if pattern in i["value"]]
        return {"status": "success", "string_count": len(items), "strings": items}

    async def search_bytes_async(
        self, project_name, program_name, pattern, max_results=50, start_address=None, end_address=None
    ):
        return {
            "status": "success",
            "match_count": 1,
            "matches": [{"address": "0x00401001", "bytes": "4889e5"}],
        }

    async def get_data_at_address_async(
        self, project_name, program_name, address, length_or_type="32", format_type="hex"
    ):
        return {"status": "success", "address": address, "value": "deadbeef", "format": format_type}

    async def rename_symbol_async(self, project_name, program_name, identifier, new_name):
        self.renamed[identifier] = new_name
        return {"status": "success", "old_name": identifier, "new_name": new_name}

    async def add_comment_async(self, project_name, program_name, address, comment, comment_type="eol"):
        self.comments[address] = comment
        return {"status": "success", "address": address, "comment": comment, "comment_type": comment_type}

    async def set_function_signature_async(self, project_name, program_name, function, signature):
        return {"status": "success", "function": function, "signature": signature}

    async def patch_bytes_async(self, project_name, program_name, address, hex_bytes):
        self.patches[address] = hex_bytes
        return {
            "status": "success",
            "address": address,
            "original_bytes": "7405",
            "patched_bytes": hex_bytes,
        }

    async def emulate_function_async(
        self, project_name, program_name, function, registers=None, memory=None, max_steps=1000
    ):
        return {
            "status": "success",
            "steps_executed": 42,
            "final_registers": {"RAX": "0x1"},
            "return_value": "0x1",
        }


def _mcp_headers(
    method: str,
    *,
    name: Optional[str] = None,
    param_headers: Optional[Dict[str, Any]] = None,
    proto: str = PROTOCOL_VERSION,
    accept: str = "application/json, text/event-stream",
    token: Optional[str] = None,
    origin: Optional[str] = None,
) -> Dict[str, str]:
    hdrs: Dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": accept,
        "MCP-Protocol-Version": proto,
        "Mcp-Method": method,
    }
    if name is not None:
        hdrs["Mcp-Name"] = encode_mcp_header_value(name)
    if param_headers:
        for k, v in param_headers.items():
            if v is not None:
                hdrs[f"Mcp-Param-{k}"] = encode_mcp_header_value(v)
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    if origin:
        hdrs["Origin"] = origin
    return hdrs


def _rpc_body(
    method: str,
    params: Optional[Dict[str, Any]] = None,
    *,
    req_id: Any = 1,
    caps: Optional[Dict[str, Any]] = None,
    proto: str = PROTOCOL_VERSION,
    extra_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    p = dict(params or {})
    meta: Dict[str, Any] = {
        META_PROTOCOL_VERSION: proto,
        META_CLIENT_CAPABILITIES: caps if caps is not None else {},
        META_CLIENT_INFO: {"name": "test-client", "version": "1.0.0"},
    }
    if extra_meta:
        meta.update(extra_meta)
    p["_meta"] = meta
    body: Dict[str, Any] = {"jsonrpc": "2.0", "method": method, "params": p}
    if req_id is not None:
        body["id"] = req_id
    return body


def _parse_sse_events(text: str) -> List[Dict[str, Any]]:
    frames: List[Dict[str, Any]] = []
    for line in text.splitlines():
        if line.startswith("data: "):
            frames.append(json.loads(line[6:]))
    return frames


class TestMCP20260728Integration(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.bridge = FakeGhidraBridge()
        self.cfg = ServerConfig(
            host="127.0.0.1",
            port=8765,
            auth_mode="none",
            enable_dev_oauth_metadata=True,
        )
        self.app = create_app(
            self.cfg,
            bridge=self.bridge,  # type: ignore[arg-type]
            stream_max_duration_s=0.08,
        )
        self.transport = httpx.ASGITransport(app=self.app)
        self.client = httpx.AsyncClient(
            transport=self.transport, base_url="http://127.0.0.1:8765"
        )

    async def asyncTearDown(self):
        await self.client.aclose()

    # ------------------------------------------------------------------
    # 1. Streamable HTTP Transport & Discovery
    # ------------------------------------------------------------------

    async def test_streamable_http_methods_origin_and_discover(self):
        # GET / DELETE -> 405 Method Not Allowed (modern 2026-07-28)
        self.assertEqual((await self.client.get("/mcp")).status_code, 405)
        self.assertEqual((await self.client.delete("/mcp")).status_code, 405)

        # Bad Origin -> 403 Forbidden (DNS rebinding protection)
        bad_origin = await self.client.post(
            "/mcp",
            headers=_mcp_headers("server/discover", origin="https://evil.attacker"),
            json=_rpc_body("server/discover"),
        )
        self.assertEqual(bad_origin.status_code, 403)

        # Unknown method -> 404 with JSON-RPC -32601
        unknown = await self.client.post(
            "/mcp",
            headers=_mcp_headers("initialize"),
            json=_rpc_body("initialize"),
        )
        self.assertEqual(unknown.status_code, 404)
        self.assertEqual(unknown.json()["error"]["code"], METHOD_NOT_FOUND)

        # Unsupported version -> 400 with -32022
        old_ver = await self.client.post(
            "/mcp",
            headers=_mcp_headers("server/discover", proto="2025-11-25"),
            json=_rpc_body("server/discover", proto="2025-11-25"),
        )
        self.assertEqual(old_ver.status_code, 400)
        self.assertEqual(old_ver.json()["error"]["code"], UNSUPPORTED_PROTOCOL_VERSION)

        # Header mismatch -> 400 with -32020
        mismatch = await self.client.post(
            "/mcp",
            headers=_mcp_headers("tools/list"),
            json=_rpc_body("server/discover"),
        )
        self.assertEqual(mismatch.status_code, 400)
        self.assertEqual(mismatch.json()["error"]["code"], HEADER_MISMATCH)

        # Notification (no id) -> 202 Accepted
        notif = await self.client.post(
            "/mcp",
            headers=_mcp_headers("notifications/custom"),
            json=_rpc_body("notifications/custom", req_id=None),
        )
        self.assertEqual(notif.status_code, 202)

        # Valid server/discover
        disc = await self.client.post(
            "/mcp",
            headers=_mcp_headers("server/discover"),
            json=_rpc_body("server/discover"),
        )
        self.assertEqual(disc.status_code, 200)
        res = disc.json()["result"]
        self.assertEqual(res["resultType"], "complete")
        self.assertIn(PROTOCOL_VERSION, res["supportedVersions"])
        self.assertIn("ttlMs", res)
        self.assertEqual(res["cacheScope"], "public")
        self.assertIn(META_SERVER_INFO, res["_meta"])
        exts = res["capabilities"]["extensions"]
        for ext_id in (EXT_UI, EXT_TASKS, EXT_SKILLS, EXT_EVENTS):
            self.assertIn(ext_id, exts)
        self.assertTrue(exts[EXT_SKILLS]["directoryRead"])
        self.assertTrue(exts[EXT_EVENTS]["listChanged"])

    # ------------------------------------------------------------------
    # 2. Token-Efficient Tools, MCP Apps Visibility, MRTR, & Request SSE
    # ------------------------------------------------------------------

    async def test_tools_workflow_apps_sse_and_mrtr_patch(self):
        # tools/list: 8 model-visible + 2 app-only = 10 total
        r_list = await self.client.post(
            "/mcp",
            headers=_mcp_headers("tools/list"),
            json=_rpc_body("tools/list"),
        )
        self.assertEqual(r_list.status_code, 200)
        tools = r_list.json()["result"]["tools"]
        self.assertEqual(len(tools), 10)
        app_only = [
            t["name"]
            for t in tools
            if (t.get("_meta") or {}).get("ui", {}).get("visibility") == ["app"]
        ]
        self.assertEqual(set(app_only), {"ui_refresh_function", "ui_quick_annotate"})
        # Per MCP Apps spec: tools MUST NOT carry csp or permissions in _meta.ui
        for t in tools:
            ui_meta = (t.get("_meta") or {}).get("ui") or {}
            self.assertNotIn("csp", ui_meta)
            self.assertNotIn("permissions", ui_meta)

        # analyze_binary with request-scoped SSE (progressToken + logLevel)
        r_ana = await self.client.post(
            "/mcp",
            headers=_mcp_headers(
                "tools/call",
                name="analyze_binary",
                param_headers={"Analysis-Mode": "default"},
            ),
            json=_rpc_body(
                "tools/call",
                {
                    "name": "analyze_binary",
                    "arguments": {"binary_path": "/bin/sample.elf", "analysis_mode": "default"},
                },
                req_id=10,
                extra_meta={"progressToken": "prog-1", META_LOG_LEVEL: "info"},
            ),
        )
        self.assertEqual(r_ana.status_code, 200)
        self.assertIn("text/event-stream", r_ana.headers["content-type"])
        self.assertEqual(r_ana.headers.get("x-accel-buffering"), "no")
        frames = _parse_sse_events(r_ana.text)
        methods = [f.get("method") for f in frames]
        self.assertIn("notifications/progress", methods)
        self.assertIn("notifications/message", methods)
        final_resp = frames[-1]["result"]
        self.assertEqual(final_resp["resultType"], "complete")
        pid = final_resp["structuredContent"]["program_id"]
        self.assertEqual(pid, "proj_demo/sample.elf")
        self.assertTrue(any(c["type"] == "resource_link" for c in final_resp["content"]))

        # inspect_code (view="all") with x-mcp-header validation
        r_code = await self.client.post(
            "/mcp",
            headers=_mcp_headers(
                "tools/call",
                name="inspect_code",
                param_headers={"Program-Id": pid, "Target": "main", "View": "all"},
            ),
            json=_rpc_body(
                "tools/call",
                {
                    "name": "inspect_code",
                    "arguments": {"program_id": pid, "target": "main", "view": "all"},
                },
                req_id=11,
            ),
        )
        self.assertEqual(r_code.status_code, 200)
        sc = r_code.json()["result"]["structuredContent"]
        self.assertIn("decompile", sc)
        self.assertIn("disassembly", sc)
        self.assertIn("cfg", sc)
        # Compact CFG default omits instructions array from basic_blocks
        self.assertNotIn("instructions", sc["cfg"]["basic_blocks"][0])

        # Batch annotate_program (3 actions in 1 round trip!)
        r_ann = await self.client.post(
            "/mcp",
            headers=_mcp_headers(
                "tools/call",
                name="annotate_program",
                param_headers={"Program-Id": pid},
            ),
            json=_rpc_body(
                "tools/call",
                {
                    "name": "annotate_program",
                    "arguments": {
                        "program_id": pid,
                        "operations": [
                            {"action": "rename_symbol", "target": "main", "new_name": "entry_main"},
                            {"action": "add_comment", "target": "0x00401000", "comment": "Entry"},
                            {"action": "set_function_signature", "target": "check_auth", "signature": "bool check_auth(const char *s)"},
                        ],
                    },
                },
                req_id=12,
            ),
        )
        self.assertEqual(r_ann.status_code, 200)
        self.assertEqual(r_ann.json()["result"]["structuredContent"]["applied"], 3)

        # patch_bytes MRTR form elicitation round trip (SEP-2322)
        patch_args = {"program_id": pid, "address": "0x00401010", "bytes": "9090"}
        r_patch1 = await self.client.post(
            "/mcp",
            headers=_mcp_headers(
                "tools/call",
                name="patch_bytes",
                param_headers={"Program-Id": pid},
            ),
            json=_rpc_body(
                "tools/call",
                {"name": "patch_bytes", "arguments": patch_args},
                req_id=13,
                caps={"elicitation": {"form": {}}},
            ),
        )
        self.assertEqual(r_patch1.status_code, 200)
        res1 = r_patch1.json()["result"]
        self.assertEqual(res1["resultType"], "input_required")
        self.assertIn("confirm_patch", res1["inputRequests"])
        req_state = res1["requestState"]

        # Retry with new JSON-RPC id + inputResponses + verbatim requestState
        r_patch2 = await self.client.post(
            "/mcp",
            headers=_mcp_headers(
                "tools/call",
                name="patch_bytes",
                param_headers={"Program-Id": pid},
            ),
            json=_rpc_body(
                "tools/call",
                {
                    "name": "patch_bytes",
                    "arguments": patch_args,
                    "inputResponses": {
                        "confirm_patch": {"action": "accept", "content": {"approved": True}}
                    },
                    "requestState": req_state,
                },
                req_id=14,
                caps={"elicitation": {"form": {}}},
            ),
        )
        self.assertEqual(r_patch2.status_code, 200)
        res2 = r_patch2.json()["result"]
        self.assertEqual(res2["resultType"], "complete")
        self.assertEqual(res2["structuredContent"]["patched_bytes"], "9090")

    # ------------------------------------------------------------------
    # 3. Async Tasks + Subscriptions + Events over HTTP
    # ------------------------------------------------------------------

    async def test_async_task_and_events_over_http(self):
        # Trigger async analyze_binary task
        r_task = await self.client.post(
            "/mcp",
            headers=_mcp_headers(
                "tools/call",
                name="analyze_binary",
                param_headers={"Analysis-Mode": "minimal"},
            ),
            json=_rpc_body(
                "tools/call",
                {
                    "name": "analyze_binary",
                    "arguments": {
                        "binary_path": "/bin/async.elf",
                        "analysis_mode": "minimal",
                        "async_task": True,
                    },
                },
                req_id=20,
                caps={"extensions": {EXT_TASKS: {}}},
            ),
        )
        self.assertEqual(r_task.status_code, 200)
        created = r_task.json()["result"]
        self.assertEqual(created["resultType"], "task")
        tid = created["taskId"]

        # Poll tasks/get until completed
        final_task = None
        for _ in range(30):
            r_get = await self.client.post(
                "/mcp",
                headers=_mcp_headers("tasks/get", name=tid),
                json=_rpc_body(
                    "tasks/get",
                    {"taskId": tid},
                    req_id=21,
                    caps={"extensions": {EXT_TASKS: {}}},
                ),
            )
            self.assertEqual(r_get.status_code, 200)
            final_task = r_get.json()["result"]
            if final_task["status"] == "completed":
                break
            await asyncio.sleep(0.01)
        self.assertEqual(final_task["status"], "completed")
        self.assertEqual(
            final_task["result"]["structuredContent"]["program_id"],
            "proj_demo/async.elf",
        )

        # subscriptions/listen with taskIds returns ack + task snapshot
        r_sub = await self.client.post(
            "/mcp",
            headers=_mcp_headers("subscriptions/listen"),
            json=_rpc_body(
                "subscriptions/listen",
                {"notifications": {"taskIds": [tid]}},
                req_id="sub-task-1",
                caps={"extensions": {EXT_TASKS: {}}},
            ),
        )
        self.assertEqual(r_sub.status_code, 200)
        sub_frames = _parse_sse_events(r_sub.text)
        self.assertEqual(sub_frames[0]["method"], "notifications/subscriptions/acknowledged")
        self.assertEqual(sub_frames[0]["params"]["_meta"][META_SUBSCRIPTION_ID], "sub-task-1")
        self.assertTrue(any(f.get("method") == "notifications/tasks" for f in sub_frames))

        # events/poll retrieves ghidra.analysis.completed event emitted by the task!
        r_poll = await self.client.post(
            "/mcp",
            headers=_mcp_headers(
                "events/poll",
                name="ghidra.analysis.completed",
                param_headers={"Program-Id": "proj_demo/async.elf"},
            ),
            json=_rpc_body(
                "events/poll",
                {
                    "name": "ghidra.analysis.completed",
                    "arguments": {"program_id": "proj_demo/async.elf"},
                    "cursor": None,
                },
                req_id=22,
                caps={"extensions": {EXT_EVENTS: {}}},
            ),
        )
        self.assertEqual(r_poll.status_code, 200)
        events = r_poll.json()["result"]["events"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["data"]["program_id"], "proj_demo/async.elf")

    # ------------------------------------------------------------------
    # 4. Resources, MCP Apps UI HTML, Skills, Prompts & Completions
    # ------------------------------------------------------------------

    async def test_resources_ui_apps_skills_prompts_completions(self):
        # Seed a project
        await self.bridge.analyze_binary_async("/bin/demo.elf")

        # resources/list includes ghidra://, ui://, and skill://
        r_res = await self.client.post(
            "/mcp",
            headers=_mcp_headers("resources/list"),
            json=_rpc_body("resources/list", req_id=30),
        )
        uris = {r["uri"] for r in r_res.json()["result"]["resources"]}
        self.assertIn("ghidra://projects", uris)
        self.assertIn(UI_BINARY_OVERVIEW_URI, uris)
        self.assertIn(UI_CODE_VIEWER_URI, uris)
        self.assertIn(UI_CALL_GRAPH_URI, uris)
        self.assertIn("skill://ghidra-scripting/SKILL.md", uris)

        # Read MCP App UI HTML resource
        r_ui = await self.client.post(
            "/mcp",
            headers=_mcp_headers("resources/read", name=UI_CODE_VIEWER_URI),
            json=_rpc_body("resources/read", {"uri": UI_CODE_VIEWER_URI}, req_id=31),
        )
        self.assertEqual(r_ui.status_code, 200)
        ui_content = r_ui.json()["result"]["contents"][0]
        self.assertEqual(ui_content["mimeType"], MCP_APP_MIME_TYPE)
        self.assertIn("ui/initialize", ui_content["text"])
        self.assertIn("csp", ui_content["_meta"]["ui"])

        # Read dynamic resource template: decompiled C
        dec_uri = "ghidra://proj_demo/demo.elf/functions/main/decompiled"
        r_dec = await self.client.post(
            "/mcp",
            headers=_mcp_headers("resources/read", name=dec_uri),
            json=_rpc_body("resources/read", {"uri": dec_uri}, req_id=32),
        )
        self.assertEqual(r_dec.status_code, 200)
        self.assertEqual(r_dec.json()["result"]["contents"][0]["mimeType"], "text/x-c")

        # Missing resource -> -32602 (changed from -32002 in 2026-07-28!)
        missing_uri = "ghidra://nope/missing/overview"
        r_miss = await self.client.post(
            "/mcp",
            headers=_mcp_headers("resources/read", name="ui://ghidra/does-not-exist.html"),
            json=_rpc_body("resources/read", {"uri": "ui://ghidra/does-not-exist.html"}, req_id=33),
        )
        self.assertEqual(r_miss.json()["error"]["code"], INVALID_PARAMS)

        # skills/list & resources/directory/read
        r_sk = await self.client.post(
            "/mcp",
            headers=_mcp_headers("skills/list"),
            json=_rpc_body("skills/list", req_id=34),
        )
        self.assertEqual(len(r_sk.json()["result"]["skills"]), 4)

        r_dir = await self.client.post(
            "/mcp",
            headers=_mcp_headers("resources/directory/read"),
            json=_rpc_body("resources/directory/read", {"uri": "skill://ghidra-scripting"}, req_id=35),
        )
        self.assertEqual(r_dir.status_code, 200)
        self.assertTrue(any(e["mimeType"] == "inode/directory" for e in r_dir.json()["result"]["resources"]))

        # prompts/list, prompts/get, completion/complete
        r_pr = await self.client.post(
            "/mcp",
            headers=_mcp_headers("prompts/get", name="hunt-vulnerabilities"),
            json=_rpc_body(
                "prompts/get",
                {"name": "hunt-vulnerabilities", "arguments": {"program_id": "proj_demo/demo.elf"}},
                req_id=36,
            ),
        )
        self.assertEqual(r_pr.status_code, 200)
        self.assertIn("vulnerability-hunting", r_pr.json()["result"]["messages"][0]["content"]["text"])

        r_cmp = await self.client.post(
            "/mcp",
            headers=_mcp_headers("completion/complete"),
            json=_rpc_body(
                "completion/complete",
                {
                    "ref": {"type": "ref/prompt", "name": "hunt-vulnerabilities"},
                    "argument": {"name": "program_id", "value": "proj_"},
                },
                req_id=37,
            ),
        )
        self.assertEqual(r_cmp.status_code, 200)
        self.assertIn("proj_demo/demo.elf", r_cmp.json()["result"]["completion"]["values"])

    # ------------------------------------------------------------------
    # 5. Server Card (SEP-2127) + AI Catalog + OAuth 2.1 Protected Mode
    # ------------------------------------------------------------------

    async def test_server_card_etag_304_and_ai_catalog(self):
        r1 = await self.client.get("/mcp/server-card")
        self.assertEqual(r1.status_code, 200)
        self.assertIn(SERVER_CARD_MEDIA_TYPE, r1.headers["content-type"])
        self.assertEqual(r1.headers["access-control-allow-origin"], "*")
        self.assertEqual(r1.headers["access-control-expose-headers"], "ETag")
        etag = r1.headers["etag"]

        r2 = await self.client.get("/mcp/server-card", headers={"If-None-Match": etag})
        self.assertEqual(r2.status_code, 304)

        cat = await self.client.get("/.well-known/ai-catalog.json")
        self.assertEqual(cat.status_code, 200)
        self.assertIn(AI_CATALOG_MEDIA_TYPE, cat.headers["content-type"])
        self.assertEqual(
            cat.json()["entries"][0]["url"],
            "http://127.0.0.1:8765/mcp/server-card",
        )

    async def test_oauth_protected_http_flow(self):
        secret = "integration-test-jwt-secret"
        auth_cfg = ServerConfig(
            auth_mode="bearer",
            jwt_secret=secret,
            authorization_servers=["https://auth.example.com"],
            enable_dev_oauth_metadata=True,
        )
        auth_app = create_app(auth_cfg, bridge=self.bridge)  # type: ignore[arg-type]
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=auth_app),
            base_url="http://127.0.0.1:8765",
        ) as c:
            # RFC 9728 Protected Resource Metadata (both path-inserted & root)
            prm1 = await c.get("/.well-known/oauth-protected-resource/mcp")
            prm2 = await c.get("/.well-known/oauth-protected-resource")
            self.assertEqual(prm1.status_code, 200)
            self.assertEqual(prm2.status_code, 200)
            self.assertEqual(prm1.json()["authorization_servers"], ["https://auth.example.com"])

            # Dev AS metadata advertises OAuth Client Credentials & ID-JAG
            asm = await c.get("/.well-known/oauth-authorization-server")
            self.assertEqual(asm.status_code, 200)
            self.assertIn("urn:ietf:params:oauth:grant-profile:id-jag", asm.json()["authorization_grant_profiles_supported"])

            # Unauthenticated POST -> 401 with WWW-Authenticate
            r_unauth = await c.post(
                "/mcp",
                headers=_mcp_headers("tools/list"),
                json=_rpc_body("tools/list"),
            )
            self.assertEqual(r_unauth.status_code, 401)
            self.assertIn("resource_metadata=", r_unauth.headers["www-authenticate"])

            # Read-only JWT -> tools/list OK (200), patch_bytes -> 403 insufficient_scope
            read_jwt = mint_hs256_jwt(
                secret,
                sub="analyst",
                aud="http://127.0.0.1:8765/mcp",
                scopes=[SCOPE_READ],
                iss="https://auth.example.com",
            )
            r_ok = await c.post(
                "/mcp",
                headers=_mcp_headers("server/discover", token=read_jwt),
                json=_rpc_body("server/discover"),
            )
            self.assertEqual(r_ok.status_code, 200)
            exts = r_ok.json()["result"]["capabilities"]["extensions"]
            self.assertIn(EXT_OAUTH_CLIENT_CREDENTIALS, exts)
            self.assertIn(EXT_ENTERPRISE_AUTH, exts)

            r_forbid = await c.post(
                "/mcp",
                headers=_mcp_headers(
                    "tools/call",
                    name="patch_bytes",
                    param_headers={"Program-Id": "p/b"},
                    token=read_jwt,
                ),
                json=_rpc_body(
                    "tools/call",
                    {
                        "name": "patch_bytes",
                        "arguments": {"program_id": "p/b", "address": "0x401000", "bytes": "90"},
                    },
                ),
            )
            self.assertEqual(r_forbid.status_code, 403)
            self.assertIn('error="insufficient_scope"', r_forbid.headers["www-authenticate"])
            self.assertIn('scope="ghidra:write"', r_forbid.headers["www-authenticate"])


if __name__ == "__main__":
    unittest.main()
