"""Unit tests for plugin JVM heap & open-program lifecycle configuration."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
SERVER_DIR = PLUGIN_ROOT / "servers" / "ghidra-mcp"
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from config import (
    ServerConfig,
    normalize_jvm_max_heap,
    parse_bool_option,
    parse_positive_int,
)
from ghidra_bridge import GhidraBridge, GhidraError
from server import create_app


class _FakeProc:
    def __init__(self, pid: int = 999999):
        self.pid = pid
        self.returncode = None
        self.killed = False

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9

    async def wait(self) -> int:
        return self.returncode if self.returncode is not None else 0


class TestPluginResourceConfig(unittest.TestCase):
    def test_plugin_manifest_declares_user_config(self):
        manifest = json.loads(
            (PLUGIN_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8")
        )
        uc = manifest.get("userConfig", {})
        self.assertIn("jvm_max_heap", uc)
        self.assertIn("close_programs_on_switch", uc)
        self.assertIn("max_open_programs", uc)
        self.assertEqual(uc["jvm_max_heap"]["default"], "4G")
        self.assertIs(uc["close_programs_on_switch"]["default"], True)
        self.assertEqual(uc["max_open_programs"]["default"], 1)

    def test_normalize_jvm_max_heap_and_validators(self):
        self.assertEqual(normalize_jvm_max_heap("8g"), "8g")
        self.assertEqual(normalize_jvm_max_heap("6G"), "6G")
        self.assertEqual(normalize_jvm_max_heap("-Xmx8g"), "8g")
        self.assertEqual(normalize_jvm_max_heap("-xmx4096m"), "4096m")
        self.assertEqual(normalize_jvm_max_heap(""), "4G")
        self.assertEqual(normalize_jvm_max_heap(None), "4G")

        for bad in ("8gb", "-Xmx", "abc", "0G", "-Xmx0m", "8.5G"):
            with self.assertRaises(ValueError):
                normalize_jvm_max_heap(bad)

        self.assertTrue(parse_bool_option("true", False))
        self.assertFalse(parse_bool_option("false", True))
        with self.assertRaises(ValueError):
            parse_bool_option("maybe", True)

        self.assertEqual(parse_positive_int("3", 1), 3)
        self.assertEqual(parse_positive_int(2.0, 1), 2)
        with self.assertRaises(ValueError):
            parse_positive_int(0, 1)
        with self.assertRaises(ValueError):
            parse_positive_int(-2, 1)

    def test_config_file_and_env_precedence(self):
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("GHIDRA_") and not k.startswith("CLAUDE_PLUGIN_OPTION_")
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".claude-plugin").mkdir()
            (root / ".claude-plugin" / "plugin.json").write_text(
                json.dumps(
                    {
                        "name": "ghidra",
                        "userConfig": {
                            "jvm_max_heap": {"type": "string", "default": "4G"},
                            "close_programs_on_switch": {"type": "boolean", "default": True},
                            "max_open_programs": {"type": "number", "default": 1},
                        },
                    }
                ),
                encoding="utf-8",
            )

            with patch.dict(os.environ, clean_env, clear=True):
                cfg_default = ServerConfig.from_env(
                    plugin_root=root, include_user_settings=False
                )
                self.assertEqual(cfg_default.jvm_max_heap, "4G")
                self.assertTrue(cfg_default.close_programs_on_switch)
                self.assertEqual(cfg_default.max_open_programs, 1)

                # Local plugin config overrides manifest defaults
                (root / "config.local.json").write_text(
                    json.dumps(
                        {
                            "jvm_max_heap": "-Xmx8g",
                            "close_programs_on_switch": False,
                            "max_open_programs": 3,
                        }
                    ),
                    encoding="utf-8",
                )
                cfg_local = ServerConfig.from_env(
                    plugin_root=root, include_user_settings=False
                )
                self.assertEqual(cfg_local.jvm_max_heap, "8g")
                self.assertEqual(cfg_local.jvm_heap_arg, "-Xmx8g")
                self.assertFalse(cfg_local.close_programs_on_switch)
                self.assertEqual(cfg_local.max_open_programs, 3)

                # Explicit config_file overrides config.local.json
                explicit = root / "override.json"
                explicit.write_text(
                    json.dumps({"jvm_max_heap": "6G", "max_open_programs": 2}),
                    encoding="utf-8",
                )
                cfg_explicit = ServerConfig.from_env(
                    plugin_root=root,
                    config_file=explicit,
                    include_user_settings=False,
                )
                self.assertEqual(cfg_explicit.jvm_max_heap, "6G")
                self.assertEqual(cfg_explicit.max_open_programs, 2)

            # Env overrides config files
            env_override = dict(clean_env)
            env_override["GHIDRA_MCP_JVM_MAX_HEAP"] = "-Xmx12g"
            env_override["GHIDRA_MCP_CLOSE_PROGRAMS_ON_SWITCH"] = "true"
            env_override["GHIDRA_MCP_MAX_OPEN_PROGRAMS"] = "4"
            with patch.dict(os.environ, env_override, clear=True):
                cfg_env = ServerConfig.from_env(
                    plugin_root=root, include_user_settings=False
                )
                self.assertEqual(cfg_env.jvm_max_heap, "12g")
                self.assertTrue(cfg_env.close_programs_on_switch)
                self.assertEqual(cfg_env.max_open_programs, 4)

    def test_local_plugin_config_sets_8g_heap(self):
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("GHIDRA_") and not k.startswith("CLAUDE_PLUGIN_OPTION_")
        }
        with patch.dict(os.environ, clean_env, clear=True):
            cfg = ServerConfig.from_env(
                plugin_root=PLUGIN_ROOT, include_user_settings=False
            )
        self.assertEqual(cfg.jvm_max_heap, "8g")
        self.assertEqual(cfg.jvm_heap_arg, "-Xmx8g")
        self.assertTrue(cfg.close_programs_on_switch)
        self.assertEqual(cfg.max_open_programs, 1)

    def test_bridge_env_and_close_on_switch_max_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = GhidraBridge(
                ghidra_install=tmp,
                workspace=tmp,
                require_install=False,
                max_memory="-Xmx8g",
                close_programs_on_switch=True,
                max_open_programs=1,
            )
            env = bridge._build_env()
            self.assertEqual(env["GHIDRA_HEADLESS_MAXMEM"], "8g")
            self.assertEqual(env["GHIDRA_MAXMEM"], "8g")
            self.assertEqual(bridge.jvm_heap_arg, "-Xmx8g")

            # Open projA/a.dll with a stale lock file and tracked process
            evicted = bridge.activate_program("projA/a.dll")
            self.assertEqual(evicted, [])
            self.assertEqual(bridge.get_open_programs(), ["projA/a.dll"])

            lock_file = bridge.projects_dir / "projA.lock"
            lock_file.write_text("lock", encoding="utf-8")
            fake_proc = _FakeProc()
            bridge._track_proc("projA/a.dll", fake_proc)

            with patch.object(
                GhidraBridge, "_terminate_process_tree", side_effect=lambda p: p.kill()
            ) as mock_term:
                evicted = bridge.activate_program("projB/b.dll")

            self.assertEqual(evicted, ["projA/a.dll"])
            self.assertEqual(bridge.get_open_programs(), ["projB/b.dll"])
            mock_term.assert_called_once_with(fake_proc)
            self.assertTrue(fake_proc.killed)
            self.assertFalse(lock_file.exists())

    def test_bridge_lru_eviction_when_max_open_programs_gt_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = GhidraBridge(
                ghidra_install=tmp,
                workspace=tmp,
                require_install=False,
                close_programs_on_switch=True,
                max_open_programs=2,
            )
            self.assertEqual(bridge.activate_program("p1/a.dll"), [])
            self.assertEqual(bridge.activate_program("p2/b.dll"), [])
            self.assertEqual(bridge.get_open_programs(), ["p1/a.dll", "p2/b.dll"])

            # Touch p1/a.dll so p2/b.dll becomes LRU
            self.assertEqual(bridge.activate_program("p1/a.dll"), [])
            self.assertEqual(bridge.get_open_programs(), ["p2/b.dll", "p1/a.dll"])

            # Switching to p3/c.dll evicts LRU p2/b.dll
            self.assertEqual(bridge.activate_program("p3/c.dll"), ["p2/b.dll"])
            self.assertEqual(bridge.get_open_programs(), ["p1/a.dll", "p3/c.dll"])

    def test_bridge_blocks_switch_when_close_on_switch_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = GhidraBridge(
                ghidra_install=tmp,
                workspace=tmp,
                require_install=False,
                close_programs_on_switch=False,
                max_open_programs=2,
            )
            bridge.activate_program("p1/a.dll")
            bridge.activate_program("p2/b.dll")

            with self.assertRaises(GhidraError):
                bridge.activate_program("p3/c.dll")

            # Explicit close frees a slot
            closed = bridge.close_program("p1/a.dll")
            self.assertTrue(closed["closed"])
            self.assertEqual(closed["open_programs"], ["p2/b.dll"])

            bridge.activate_program("p3/c.dll")
            self.assertEqual(bridge.get_open_programs(), ["p2/b.dll", "p3/c.dll"])

    def test_async_lifecycle_and_health_endpoint(self):
        async def _run():
            with tempfile.TemporaryDirectory() as tmp:
                cfg = ServerConfig(
                    ghidra_install=tmp,
                    ghidra_workspace=tmp,
                    jvm_max_heap="8g",
                    close_programs_on_switch=True,
                    max_open_programs=2,
                )
                app = create_app(cfg)
                srv = app.state.mcp_server
                bridge = srv.get_bridge()
                self.assertEqual(bridge.max_memory, "8g")
                self.assertEqual(bridge.max_open_programs, 2)
                self.assertTrue(bridge.close_programs_on_switch)

                await bridge.activate_program_async("proj1/one.dll")
                await bridge.activate_program_async("proj2/two.dll")

                transport = httpx.ASGITransport(app=app)
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://127.0.0.1:8765"
                ) as client:
                    resp = await client.get("/health")
                    self.assertEqual(resp.status_code, 200)
                    body = resp.json()
                    self.assertEqual(body["ghidra"]["jvmMaxHeap"], "8g")
                    self.assertEqual(body["ghidra"]["jvmHeapArg"], "-Xmx8g")
                    self.assertIs(body["ghidra"]["closeProgramsOnSwitch"], True)
                    self.assertEqual(body["ghidra"]["maxOpenPrograms"], 2)
                    self.assertEqual(
                        body["ghidra"]["openPrograms"],
                        ["proj1/one.dll", "proj2/two.dll"],
                    )

                await bridge.close_all_programs_async()
                self.assertEqual(bridge.get_open_programs(), [])

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
