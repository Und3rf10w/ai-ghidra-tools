"""Tests for plugin data / temp directory storage, disk-spilled dumps, and split findings."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import patch

import httpx

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
SERVER_DIR = PLUGIN_ROOT / "servers" / "ghidra-mcp"
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from config import (
    PROTOCOL_VERSION,
    ServerConfig,
    resolve_data_dir,
    safe_path_segment,
)
from ghidra_bridge import make_program_id
from protocol import (
    META_CLIENT_CAPABILITIES,
    META_CLIENT_INFO,
    META_PROTOCOL_VERSION,
    encode_mcp_header_value,
)
from server import create_app


class _LargeOutputBridge:
    """Fake bridge returning configurable small/large code outputs for spill tests."""

    def __init__(self, *, asm_count: int = 120, c_lines: int = 90, block_count: int = 80):
        self.asm_count = asm_count
        self.c_lines = c_lines
        self.block_count = block_count

    def list_cached_projects(self) -> List[Dict[str, Any]]:
        return []

    async def analyze_binary_async(
        self,
        binary_path: str,
        project_name: Optional[str] = None,
        timeout: int = 600,
        force: bool = False,
        analysis_mode: str = "default",
        on_progress=None,
    ) -> Dict[str, Any]:
        proj = project_name or "proj_big"
        prog = Path(binary_path).name or "big.dll"
        return {
            "status": "success",
            "program_id": make_program_id(proj, prog),
            "project_name": proj,
            "program_name": prog,
            "language": "x86:LE:64:default",
            "compiler": "windows",
            "executable_format": "PE",
            "image_base": "0x180000000",
            "function_count": 420,
            "cached": False,
            "memory_blocks": [],
        }

    async def decompile_function_async(
        self, project_name: str, program_name: str, function: str
    ) -> Dict[str, Any]:
        if function == "tiny":
            return {
                "status": "success",
                "function_name": "tiny",
                "address": "0x180001000",
                "signature": "int tiny(void)",
                "c_code": "int tiny(void) {\n  return 1;\n}\n",
                "local_variables": [],
            }
        body = "\n".join(f"  acc += step_{i}(buf, {i});" for i in range(self.c_lines))
        return {
            "status": "success",
            "function_name": function,
            "address": "0x180002000",
            "signature": f"int {function}(char *buf)",
            "c_code": f"int {function}(char *buf) {{\n  int acc = 0;\n{body}\n  return acc;\n}}\n",
            "local_variables": [{"name": "acc", "type": "int", "size": 4}],
        }

    async def get_disassembly_async(
        self,
        project_name: str,
        program_name: str,
        identifier: str,
        end_address: Optional[str] = None,
        max_instructions: int = 80,
    ) -> Dict[str, Any]:
        count = 3 if identifier == "tiny" else min(self.asm_count, max_instructions)
        insts = []
        for i in range(count):
            addr = f"0x{0x180002000 + i * 4:x}"
            ins: Dict[str, Any] = {
                "address": addr,
                "bytes": "48 89 e5",
                "mnemonic": "CALL" if i == count - 1 else "MOV",
                "operands": "0x180009000" if i == count - 1 else f"RAX, qword ptr [RBP - 0x{i*8:x}]",
            }
            if i == count - 1:
                ins["comment"] = "suspicious_sink_call"
                ins["flows_to"] = ["0x180009000"]
            insts.append(ins)
        return {
            "status": "success",
            "function_name": identifier,
            "signature": f"int {identifier}(char *buf)",
            "instruction_count": len(insts),
            "truncated": self.asm_count > max_instructions and identifier != "tiny",
            "instructions": insts,
        }

    async def get_basic_blocks_async(
        self, project_name: str, program_name: str, function: str
    ) -> Dict[str, Any]:
        n = 2 if function == "tiny" else self.block_count
        blocks = [
            {
                "start": f"0x{0x180002000 + i * 16:x}",
                "end": f"0x{0x18000200f + i * 16:x}",
                "name": f"bb_{i}",
                "size": 16,
                "instruction_count": 4,
            }
            for i in range(n)
        ]
        edges = [
            {"from": blocks[i]["start"], "to": blocks[i + 1]["start"], "type": "FALL_THROUGH"}
            for i in range(n - 1)
        ]
        return {
            "status": "success",
            "function_name": function,
            "address": "0x180002000",
            "block_count": len(blocks),
            "edge_count": len(edges),
            "basic_blocks": blocks,
            "edges": edges,
        }


def _headers(method: str, name: Optional[str] = None, params: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
    hdrs = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "MCP-Protocol-Version": PROTOCOL_VERSION,
        "Mcp-Method": method,
    }
    if name is not None:
        hdrs["Mcp-Name"] = encode_mcp_header_value(name)
    for k, v in (params or {}).items():
        if v is not None:
            hdrs[f"Mcp-Param-{k}"] = encode_mcp_header_value(v)
    return hdrs


def _rpc(method: str, params: Dict[str, Any], req_id: int = 1) -> Dict[str, Any]:
    p = dict(params)
    p["_meta"] = {
        META_PROTOCOL_VERSION: PROTOCOL_VERSION,
        META_CLIENT_CAPABILITIES: {},
        META_CLIENT_INFO: {"name": "test-client", "version": "1.0.0"},
    }
    return {"jsonrpc": "2.0", "id": req_id, "method": method, "params": p}


class TestDumpAndFindingsStorage(unittest.TestCase):
    def test_plugin_manifest_declares_data_and_dump_options(self):
        manifest = json.loads(
            (PLUGIN_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8")
        )
        uc = manifest["userConfig"]
        self.assertIn("data_dir", uc)
        self.assertIn("dump_line_threshold", uc)
        self.assertIn("dump_char_threshold", uc)
        self.assertEqual(uc["data_dir"]["default"], "")
        self.assertEqual(uc["dump_line_threshold"]["default"], 60)
        self.assertEqual(uc["dump_char_threshold"]["default"], 4096)

    def test_data_dir_resolution_precedence(self):
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("GHIDRA_")
            and not k.startswith("CLAUDE_PLUGIN_")
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin_data = root / "claude-plugin-data"
            cfg_dir = root / "from-config"
            env_dir = root / "from-env"
            (root / ".claude-plugin").mkdir()
            (root / ".claude-plugin" / "plugin.json").write_text(
                json.dumps({"name": "ghidra", "userConfig": {"data_dir": {"default": ""}}}),
                encoding="utf-8",
            )

            # 1. No CLAUDE_PLUGIN_DATA or overrides -> system temp/ghidra-mcp
            with patch.dict(os.environ, clean_env, clear=True):
                cfg = ServerConfig.from_env(plugin_root=root, include_user_settings=False)
                expected_temp = (Path(tempfile.gettempdir()) / "ghidra-mcp").resolve()
                self.assertEqual(cfg.resolved_data_dir, expected_temp)
                self.assertEqual(resolve_data_dir(None), expected_temp)

            # 2. CLAUDE_PLUGIN_DATA set -> used as default plugin data dir
            env_with_plugin = dict(clean_env, CLAUDE_PLUGIN_DATA=str(plugin_data))
            with patch.dict(os.environ, env_with_plugin, clear=True):
                cfg = ServerConfig.from_env(plugin_root=root, include_user_settings=False)
                self.assertEqual(cfg.resolved_data_dir, plugin_data.resolve())

            # 3. config.local.json data_dir overrides CLAUDE_PLUGIN_DATA
            (root / "config.local.json").write_text(
                json.dumps(
                    {
                        "data_dir": str(cfg_dir),
                        "dump_line_threshold": 35,
                        "dump_char_threshold": 2048,
                    }
                ),
                encoding="utf-8",
            )
            with patch.dict(os.environ, env_with_plugin, clear=True):
                cfg = ServerConfig.from_env(plugin_root=root, include_user_settings=False)
                self.assertEqual(cfg.resolved_data_dir, cfg_dir.resolve())
                self.assertEqual(cfg.dump_line_threshold, 35)
                self.assertEqual(cfg.dump_char_threshold, 2048)

            # 4. GHIDRA_MCP_DATA_DIR overrides config.local.json
            env_override = dict(env_with_plugin, GHIDRA_MCP_DATA_DIR=str(env_dir))
            with patch.dict(os.environ, env_override, clear=True):
                cfg = ServerConfig.from_env(plugin_root=root, include_user_settings=False)
                self.assertEqual(cfg.resolved_data_dir, env_dir.resolve())

    def test_safe_path_segment_prevents_traversal_and_collisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = ServerConfig(data_dir=tmp)
            dumps = cfg.program_dumps_dir("../../evil", "..\\secret.dll")
            findings = cfg.program_findings_dir("../../evil", "..\\secret.dll")
            dumps.relative_to(cfg.dumps_root.resolve())
            findings.relative_to(cfg.findings_root.resolve())
            self.assertNotEqual(
                safe_path_segment("Foo::bar"),
                safe_path_segment("Foo_bar"),
            )

    def test_analyze_binary_scaffolds_split_findings_and_inspect_code_spills_dumps(self):
        async def _run():
            with tempfile.TemporaryDirectory() as tmp:
                cfg = ServerConfig(
                    data_dir=tmp,
                    dump_line_threshold=20,
                    dump_char_threshold=1024,
                )
                bridge = _LargeOutputBridge(asm_count=120, c_lines=60, block_count=40)
                app = create_app(cfg, bridge=bridge)  # type: ignore[arg-type]
                transport = httpx.ASGITransport(app=app)

                async with httpx.AsyncClient(
                    transport=transport, base_url="http://127.0.0.1:8765"
                ) as client:
                    # 1. /health reports dataDir, dumpsDir, findingsDir, thresholds
                    h = await client.get("/health")
                    self.assertEqual(h.status_code, 200)
                    gh = h.json()["ghidra"]
                    self.assertEqual(Path(gh["dataDir"]).resolve(), Path(tmp).resolve())
                    self.assertEqual(Path(gh["dumpsDir"]).resolve(), (Path(tmp) / "dumps").resolve())
                    self.assertEqual(Path(gh["findingsDir"]).resolve(), (Path(tmp) / "findings").resolve())
                    self.assertEqual(gh["dumpLineThreshold"], 20)
                    self.assertEqual(gh["dumpCharThreshold"], 1024)

                    # 2. analyze_binary creates dumps_dir, findings_dir/topics, and index.md
                    r_ana = await client.post(
                        "/mcp",
                        headers=_headers("tools/call", "analyze_binary", {"Analysis-Mode": "default"}),
                        json=_rpc(
                            "tools/call",
                            {
                                "name": "analyze_binary",
                                "arguments": {"binary_path": "C:/samples/big.dll", "analysis_mode": "default"},
                            },
                            req_id=1,
                        ),
                    )
                    self.assertEqual(r_ana.status_code, 200)
                    ana_sc = r_ana.json()["result"]["structuredContent"]
                    pid = ana_sc["program_id"]
                    dumps_dir = Path(ana_sc["dumps_dir"])
                    findings_dir = Path(ana_sc["findings_dir"])
                    findings_index = Path(ana_sc["findings_index"])
                    self.assertTrue(dumps_dir.is_dir())
                    self.assertTrue((findings_dir / "topics").is_dir())
                    self.assertTrue(findings_index.is_file())
                    index_text = findings_index.read_text(encoding="utf-8")
                    self.assertIn("topics/<topic>.md", index_text)

                    # Custom edits to index.md must NOT be clobbered on re-analysis
                    findings_index.write_text(index_text + "\n- custom-finding\n", encoding="utf-8")
                    await client.post(
                        "/mcp",
                        headers=_headers("tools/call", "analyze_binary", {"Analysis-Mode": "default"}),
                        json=_rpc(
                            "tools/call",
                            {
                                "name": "analyze_binary",
                                "arguments": {"binary_path": "C:/samples/big.dll", "analysis_mode": "default"},
                            },
                            req_id=2,
                        ),
                    )
                    self.assertIn("custom-finding", findings_index.read_text(encoding="utf-8"))

                    # 3. Small function stays inline in output_mode='auto'
                    r_tiny = await client.post(
                        "/mcp",
                        headers=_headers(
                            "tools/call",
                            "inspect_code",
                            {"Program-Id": pid, "Target": "tiny", "View": "disassembly"},
                        ),
                        json=_rpc(
                            "tools/call",
                            {
                                "name": "inspect_code",
                                "arguments": {"program_id": pid, "target": "tiny", "view": "disassembly"},
                            },
                            req_id=3,
                        ),
                    )
                    self.assertEqual(r_tiny.status_code, 200)
                    tiny_sc = r_tiny.json()["result"]["structuredContent"]
                    self.assertNotIn("dump_paths", tiny_sc)
                    self.assertEqual(len(tiny_sc["disassembly"]["instructions"]), 3)

                    # 4. Large disassembly auto-spills to <dumps_dir>/<target>.asm
                    r_big_asm = await client.post(
                        "/mcp",
                        headers=_headers(
                            "tools/call",
                            "inspect_code",
                            {"Program-Id": pid, "Target": "parse_packet", "View": "disassembly"},
                        ),
                        json=_rpc(
                            "tools/call",
                            {
                                "name": "inspect_code",
                                "arguments": {
                                    "program_id": pid,
                                    "target": "parse_packet",
                                    "view": "disassembly",
                                    "max_instructions": 200,
                                },
                            },
                            req_id=4,
                        ),
                    )
                    self.assertEqual(r_big_asm.status_code, 200)
                    asm_res = r_big_asm.json()["result"]
                    asm_sc = asm_res["structuredContent"]
                    self.assertTrue(asm_sc["disassembly"]["spilled_to_disk"])
                    self.assertNotIn("instructions", asm_sc["disassembly"])
                    self.assertEqual(asm_sc["disassembly"]["instruction_count"], 120)
                    asm_path = Path(asm_sc["dump_paths"]["disassembly"])
                    self.assertTrue(asm_path.is_file())
                    self.assertEqual(asm_path.parent.resolve(), dumps_dir.resolve())
                    asm_disk = asm_path.read_text(encoding="utf-8")
                    self.assertIn("suspicious_sink_call", asm_disk)
                    self.assertIn("-> 0x180009000", asm_disk)
                    self.assertIn("Use Grep", asm_res["content"][0]["text"])

                    # 5. Range disassembly writes distinct filename with end_address
                    r_range = await client.post(
                        "/mcp",
                        headers=_headers(
                            "tools/call",
                            "inspect_code",
                            {"Program-Id": pid, "Target": "0x180002000", "View": "disassembly"},
                        ),
                        json=_rpc(
                            "tools/call",
                            {
                                "name": "inspect_code",
                                "arguments": {
                                    "program_id": pid,
                                    "target": "0x180002000",
                                    "end_address": "0x180002500",
                                    "view": "disassembly",
                                    "output_mode": "file",
                                },
                            },
                            req_id=5,
                        ),
                    )
                    self.assertEqual(r_range.status_code, 200)
                    range_path = Path(
                        r_range.json()["result"]["structuredContent"]["dump_paths"]["disassembly"]
                    )
                    self.assertEqual(range_path.name, "0x180002000_to_0x180002500.asm")
                    self.assertTrue(range_path.is_file())

                    # 6. view='all' spills .c, .asm, and .cfg.json cleanly
                    r_all = await client.post(
                        "/mcp",
                        headers=_headers(
                            "tools/call",
                            "inspect_code",
                            {"Program-Id": pid, "Target": "Net::parse_packet", "View": "all"},
                        ),
                        json=_rpc(
                            "tools/call",
                            {
                                "name": "inspect_code",
                                "arguments": {
                                    "program_id": pid,
                                    "target": "Net::parse_packet",
                                    "view": "all",
                                },
                            },
                            req_id=6,
                        ),
                    )
                    self.assertEqual(r_all.status_code, 200)
                    all_sc = r_all.json()["result"]["structuredContent"]
                    self.assertEqual(set(all_sc["dump_paths"].keys()), {"decompile", "disassembly", "cfg"})
                    self.assertTrue(Path(all_sc["dump_paths"]["decompile"]).is_file())
                    self.assertTrue(Path(all_sc["dump_paths"]["disassembly"]).is_file())
                    self.assertTrue(Path(all_sc["dump_paths"]["cfg"]).is_file())
                    self.assertNotIn("c_code", all_sc["decompile"])
                    self.assertNotIn("instructions", all_sc["disassembly"])
                    self.assertNotIn("basic_blocks", all_sc["cfg"])

                    # 7. output_mode='file' forces even tiny function to disk
                    r_tiny_file = await client.post(
                        "/mcp",
                        headers=_headers(
                            "tools/call",
                            "inspect_code",
                            {"Program-Id": pid, "Target": "tiny", "View": "decompile"},
                        ),
                        json=_rpc(
                            "tools/call",
                            {
                                "name": "inspect_code",
                                "arguments": {
                                    "program_id": pid,
                                    "target": "tiny",
                                    "view": "decompile",
                                    "output_mode": "file",
                                },
                            },
                            req_id=7,
                        ),
                    )
                    self.assertEqual(r_tiny_file.status_code, 200)
                    self.assertTrue(
                        r_tiny_file.json()["result"]["structuredContent"]["decompile"]["spilled_to_disk"]
                    )

                    # 8. App-only ui_refresh_function still receives full inline data for browser UI
                    r_ui = await client.post(
                        "/mcp",
                        headers=_headers("tools/call", "ui_refresh_function", {"Program-Id": pid}),
                        json=_rpc(
                            "tools/call",
                            {
                                "name": "ui_refresh_function",
                                "arguments": {
                                    "program_id": pid,
                                    "target": "parse_packet",
                                    "view": "all",
                                },
                            },
                            req_id=8,
                        ),
                    )
                    self.assertEqual(r_ui.status_code, 200)
                    ui_sc = r_ui.json()["result"]["structuredContent"]
                    self.assertNotIn("dump_paths", ui_sc)
                    self.assertIn("c_code", ui_sc["decompile"])
                    self.assertIn("instructions", ui_sc["disassembly"])
                    self.assertIn("basic_blocks", ui_sc["cfg"])

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
