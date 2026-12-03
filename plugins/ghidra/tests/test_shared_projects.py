"""Unit and integration tests for Ghidra Server (ghidra://) Shared Project multiplayer support."""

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
    parse_ghidra_server_url,
    sanitize_ghidra_user,
)
from ghidra_bridge import GhidraBridge
from server import create_app
from stdio_bridge import MCPStdioHttpProxy


class _FakeAsyncProc:
    def __init__(self, stdout: bytes, stderr: bytes = b"", returncode: int = 0, delay: float = 0.0):
        self.pid = 424242
        self._stdout = stdout
        self._stderr = stderr
        self.returncode = None
        self._final_rc = returncode
        self._delay = delay

    async def communicate(self):
        if self._delay:
            await asyncio.sleep(self._delay)
        self.returncode = self._final_rc
        return self._stdout, self._stderr

    async def wait(self):
        self.returncode = self._final_rc
        return self._final_rc

    def kill(self):
        self.returncode = -9


class TestGhidraSharedProjects(unittest.TestCase):
    def test_parse_ghidra_server_url_valid_and_project_mapping(self):
        self.assertIsNone(parse_ghidra_server_url(None))
        self.assertIsNone(parse_ghidra_server_url("   "))

        t1 = parse_ghidra_server_url("ghidra://re-server.internal:13100/team_repo")
        assert t1 is not None
        self.assertEqual(t1.host, "re-server.internal")
        self.assertEqual(t1.port, 13100)
        self.assertEqual(t1.repository, "team_repo")
        self.assertIsNone(t1.folder_path)
        self.assertEqual(t1.url, "ghidra://re-server.internal:13100/team_repo")
        # Root repo name maps to repo root; custom project_name maps to subfolder
        self.assertEqual(
            t1.url_for_project("team_repo"),
            "ghidra://re-server.internal:13100/team_repo",
        )
        self.assertEqual(
            t1.url_for_project("claude_deadbeef"),
            "ghidra://re-server.internal:13100/team_repo/claude_deadbeef",
        )

        t2 = parse_ghidra_server_url("ghidra://10.0.0.5/firmware/routers/")
        assert t2 is not None
        self.assertIsNone(t2.port)
        self.assertEqual(t2.repository, "firmware")
        self.assertEqual(t2.folder_path, "routers")
        self.assertEqual(t2.url, "ghidra://10.0.0.5/firmware/routers")
        self.assertEqual(t2.url_for_project("routers"), "ghidra://10.0.0.5/firmware/routers")
        self.assertEqual(t2.url_for_project("v2"), "ghidra://10.0.0.5/firmware/routers/v2")

        t3 = parse_ghidra_server_url("ghidra://[::1]:13100/local_repo")
        assert t3 is not None
        self.assertEqual(t3.url, "ghidra://[::1]:13100/local_repo")

    def test_parse_ghidra_server_url_rejects_invalid(self):
        bad_urls = [
            "http://example.com/repo",
            "ghidra://host-only",
            "ghidra://host:13100/",
            "ghidra://user:pass@host:13100/repo",
            "ghidra://host:13100/repo?foo=bar",
            "ghidra://host:13100/repo#frag",
            "ghidra://host:13100/repo/../escape",
            "ghidra://host:99999/repo",
            "ghidra://host:13100/repo\ninjected",
        ]
        for bad in bad_urls:
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                parse_ghidra_server_url(bad)

        self.assertEqual(sanitize_ghidra_user("alice.re@team"), "alice.re@team")
        self.assertIsNone(sanitize_ghidra_user("  "))
        for bad_user in ("alice; rm -rf /", "alice bob", "../root"):
            with self.assertRaises(ValueError):
                sanitize_ghidra_user(bad_user)

    def test_plugin_manifest_and_config_loading(self):
        manifest = json.loads(
            (PLUGIN_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8")
        )
        uc = manifest["userConfig"]
        self.assertIn("ghidra_server_url", uc)
        self.assertIn("ghidra_server_user", uc)
        self.assertIn("ghidra_server_keystore", uc)
        self.assertEqual(uc["ghidra_server_url"]["default"], "")

        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("GHIDRA_") and not k.startswith("CLAUDE_PLUGIN_OPTION_")
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".claude-plugin").mkdir()
            (root / ".claude-plugin" / "plugin.json").write_text(
                json.dumps({"name": "ghidra", "userConfig": {}}), encoding="utf-8"
            )
            (root / "config.local.json").write_text(
                json.dumps(
                    {
                        "ghidra_server_url": "ghidra://srv.local:13100/shared_fw",
                        "ghidra_server_user": "analyst1",
                        "ghidra_server_keystore": "/keys/analyst1.pem",
                    }
                ),
                encoding="utf-8",
            )
            with patch.dict(os.environ, clean_env, clear=True):
                cfg = ServerConfig.from_env(
                    plugin_root=root, include_user_settings=False
                )
                self.assertTrue(cfg.is_shared_project_mode)
                self.assertEqual(cfg.ghidra_server_url, "ghidra://srv.local:13100/shared_fw")
                self.assertEqual(cfg.ghidra_server_user, "analyst1")
                self.assertEqual(cfg.ghidra_server_keystore, "/keys/analyst1.pem")

    def test_bridge_headless_command_shared_read_only_vs_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = GhidraBridge(
                ghidra_install=tmp,
                workspace=tmp,
                require_install=False,
                ghidra_server_url="ghidra://re.example:13100/team_repo",
                ghidra_server_user="alice",
                ghidra_server_keystore=str(Path(tmp) / "alice_rsa.pem"),
                commit_prefix="ai-re",
            )
            self.assertTrue(bridge.is_shared_mode)

            # Read-only script: targets ghidra:// URL, passes -readOnly, -connect, -keystore, NO -commit
            ro_script_args = bridge._build_script_args(
                "httpd", "decompile_function.py", ["main"], read_only=True
            )
            ro_cmd = bridge._build_headless_cmd(
                bridge.projects_dir,
                "team_repo",
                ro_script_args,
                read_only=True,
            )
            self.assertEqual(ro_cmd[1], "ghidra://re.example:13100/team_repo")
            self.assertIn("-readOnly", ro_cmd)
            self.assertIn("-connect", ro_cmd)
            self.assertEqual(ro_cmd[ro_cmd.index("-connect") + 1], "alice")
            self.assertIn("-keystore", ro_cmd)
            self.assertNotIn("-commit", ro_cmd)

            # Mutating script: omits -readOnly, appends -commit with actor attribution
            rw_script_args = bridge._build_script_args(
                "httpd", "rename_symbol.py", ["FUN_00401000", "verify_token"], read_only=False
            )
            rw_cmd = bridge._build_headless_cmd(
                bridge.projects_dir,
                "router_fw",
                rw_script_args,
                read_only=False,
                commit_message=bridge._format_commit_message("rename_symbol.py on httpd"),
            )
            self.assertEqual(rw_cmd[1], "ghidra://re.example:13100/team_repo/router_fw")
            self.assertNotIn("-readOnly", rw_cmd)
            self.assertIn("-commit", rw_cmd)
            self.assertEqual(
                rw_cmd[rw_cmd.index("-commit") + 1],
                "ai-re (alice): rename_symbol.py on httpd",
            )

            # Lock cleanup is a no-op in shared mode
            fake_lock = bridge.projects_dir / "router_fw.lock"
            fake_lock.write_text("do-not-delete", encoding="utf-8")
            bridge._cleanup_project_locks("router_fw")
            self.assertTrue(fake_lock.exists())

    def test_shared_mode_allows_concurrent_readonly_and_serializes_writes(self):
        async def _run():
            with tempfile.TemporaryDirectory() as tmp:
                # Create stub analyzeHeadless so _ensure_installed passes
                support_dir = Path(tmp) / "support"
                support_dir.mkdir()
                (support_dir / "analyzeHeadless").write_text("#!/bin/sh\n", encoding="utf-8")
                (support_dir / "analyzeHeadless.bat").write_text("@echo off\r\n", encoding="utf-8")

                bridge = GhidraBridge(
                    ghidra_install=tmp,
                    workspace=tmp,
                    require_install=True,
                    max_open_programs=2,
                    ghidra_server_url="ghidra://re.example:13100/team_repo",
                )

                active = 0
                max_concurrent_ro = 0
                max_concurrent_rw = 0
                captured_cmds = []

                async def _fake_exec(*cmd, **kwargs):
                    nonlocal active, max_concurrent_ro, max_concurrent_rw
                    captured_cmds.append(list(cmd))
                    is_ro = "-readOnly" in cmd
                    active += 1
                    if is_ro:
                        max_concurrent_ro = max(max_concurrent_ro, active)
                    else:
                        max_concurrent_rw = max(max_concurrent_rw, active)

                    payload = (
                        b"===JSON_START===\n"
                        + json.dumps({"status": "success"}).encode("utf-8")
                        + b"\n===JSON_END===\n"
                    )
                    proc = _FakeAsyncProc(payload, delay=0.08)

                    orig_comm = proc.communicate
                    async def _wrapped_comm():
                        nonlocal active
                        try:
                            return await orig_comm()
                        finally:
                            active -= 1
                    proc.communicate = _wrapped_comm
                    return proc

                with patch("asyncio.create_subprocess_exec", side_effect=_fake_exec):
                    # 2 concurrent -readOnly runs on the same project run in parallel
                    r1, r2 = await asyncio.gather(
                        bridge.execute_script_async(
                            "team_repo", "httpd", "list_functions.py", read_only=True
                        ),
                        bridge.execute_script_async(
                            "team_repo", "httpd", "get_memory_map.py", read_only=True
                        ),
                    )
                    self.assertEqual(r1["status"], "success")
                    self.assertEqual(r2["status"], "success")
                    self.assertEqual(max_concurrent_ro, 2)

                    # 2 concurrent write runs on the same project are serialized
                    w1, w2 = await asyncio.gather(
                        bridge.execute_script_async(
                            "team_repo", "httpd", "rename_symbol.py", ["a", "b"], read_only=False
                        ),
                        bridge.execute_script_async(
                            "team_repo", "httpd", "add_comment.py", ["0x1000", "hi"], read_only=False
                        ),
                    )
                    self.assertEqual(w1["status"], "success")
                    self.assertEqual(w2["status"], "success")
                    self.assertEqual(max_concurrent_rw, 1)

        asyncio.run(_run())

    def test_oauth_multiplayer_user_mapping_and_health_reporting(self):
        async def _run():
            with tempfile.TemporaryDirectory() as tmp:
                cfg = ServerConfig(
                    ghidra_install=tmp,
                    ghidra_workspace=tmp,
                    ghidra_server_url="ghidra://re.example:13100/team_repo",
                    ghidra_server_keystore=str(Path(tmp) / "secret.pem"),
                    ghidra_server_map_oauth_user=True,
                    auth_mode="bearer",
                    static_tokens={
                        "tok-alice": {"sub": "alice", "scopes": ["ghidra:read", "ghidra:write"]},
                        "tok-bob": {"sub": "bob", "scopes": ["ghidra:read"]},
                    },
                )
                app = create_app(cfg)
                transport = httpx.ASGITransport(app=app)

                async with httpx.AsyncClient(
                    transport=transport, base_url="http://127.0.0.1:8765"
                ) as client:
                    # /health reports shared mode without leaking keystore path
                    hresp = await client.get("/health")
                    self.assertEqual(hresp.status_code, 200)
                    gh = hresp.json()["ghidra"]
                    self.assertEqual(gh["mode"], "shared")
                    self.assertEqual(gh["ghidraServerUrl"], "ghidra://re.example:13100/team_repo")
                    self.assertIs(gh["ghidraServerKeystoreConfigured"], True)
                    self.assertIs(gh["ghidraServerMapOAuthUser"], True)
                    self.assertNotIn("secret.pem", json.dumps(gh))

                    # Alice and Bob each call inspect_program(view="projects") -> separate pooled bridges
                    for tok in ("tok-alice", "tok-bob"):
                        resp = await client.post(
                            "/mcp",
                            headers={
                                "Authorization": f"Bearer {tok}",
                                "Content-Type": "application/json",
                                "Accept": "application/json",
                                "MCP-Protocol-Version": "2026-07-28",
                                "Mcp-Method": "tools/call",
                                "Mcp-Name": "inspect_program",
                                "Mcp-Param-View": "projects",
                            },
                            json={
                                "jsonrpc": "2.0",
                                "id": 1,
                                "method": "tools/call",
                                "params": {
                                    "name": "inspect_program",
                                    "arguments": {"view": "projects"},
                                    "_meta": {
                                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                                        "io.modelcontextprotocol/clientCapabilities": {},
                                    },
                                },
                            },
                        )
                        self.assertEqual(resp.status_code, 200)

                srv = app.state.mcp_server
                users = sorted(
                    br.ghidra_server_user for br in srv._bridge_pool.values()
                )
                self.assertEqual(users, ["alice", "bob"])

        asyncio.run(_run())

    def test_stdio_bridge_forwards_shared_server_headers_when_opted_in(self):
        async def _run():
            with tempfile.TemporaryDirectory() as tmp:
                cfg = ServerConfig(
                    ghidra_install=tmp,
                    ghidra_workspace=tmp,
                    allow_client_paths=True,
                )
                app = create_app(cfg)
                transport = httpx.ASGITransport(app=app)
                out = []

                async def _emit(msg):
                    out.append(msg)

                async with MCPStdioHttpProxy(
                    "http://127.0.0.1:8765/mcp",
                    ghidra_server_url="ghidra://team-ghidra:13100/shared_repo",
                    ghidra_server_user="charlie",
                    transport=transport,
                ) as proxy:
                    await proxy.handle_message(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2026-07-28",
                                "capabilities": {},
                                "clientInfo": {"name": "vscode", "version": "1"},
                            },
                        },
                        _emit,
                    )
                    await proxy.handle_message(
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {
                                "name": "inspect_program",
                                "arguments": {"view": "projects"},
                            },
                        },
                        _emit,
                    )

                srv = app.state.mcp_server
                self.assertEqual(len(srv._bridge_pool), 1)
                br = next(iter(srv._bridge_pool.values()))
                self.assertTrue(br.is_shared_mode)
                self.assertEqual(br.ghidra_server_url, "ghidra://team-ghidra:13100/shared_repo")
                self.assertEqual(br.ghidra_server_user, "charlie")

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
