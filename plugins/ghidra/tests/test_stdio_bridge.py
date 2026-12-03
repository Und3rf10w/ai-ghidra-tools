"""
Tests for the stdio-to-Streamable-HTTP bridge (stdio_bridge.py).

Covers:
- MCP stdio <-> MCP 2026-07-28 Streamable HTTP protocol translation
  (initialize -> server/discover, tools/list, tools/call with automatic
  Mcp-Method / Mcp-Name / Mcp-Param-* header injection, resources, prompts,
  ping, logging/setLevel, SSE streaming, malformed JSON handling)
- Real subprocess lifecycle: spawning server.py on a local port, proxying
  JSON-RPC over HTTP, concurrent session port fallback, and killing server.py
  cleanly when stdin closes (EOF).
"""

from __future__ import annotations

import asyncio
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

import httpx

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
SERVER_DIR = PLUGIN_ROOT / "servers" / "ghidra-mcp"
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from config import PROTOCOL_VERSION, SERVER_NAME, ServerConfig
from ghidra_bridge import GhidraBridge
from server import create_app
from stdio_bridge import (
    MCPStdioHttpProxy,
    ManagedHTTPServer,
    pick_free_port,
    run_stdio_loop,
)


def _make_in_process_app(tmp_path: Path):
    cfg = ServerConfig(
        plugin_root=PLUGIN_ROOT,
        data_dir=tmp_path / "data",
        ghidra_workspace=str(tmp_path / "workspace"),
    )
    bridge = GhidraBridge(
        workspace=str(tmp_path / "workspace"),
        require_install=False,
    )
    return create_app(cfg, bridge=bridge)


class _BlockingPipe:
    """In-memory binary buffer readable via readline() for run_stdio_loop tests."""

    def __init__(self, lines: List[str]) -> None:
        self._buf = io.BytesIO("".join(line + "\n" for line in lines).encode("utf-8"))

    def readline(self) -> bytes:
        return self._buf.readline()


def _parse_ndjson(raw: bytes) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for line in raw.decode("utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


# ---------------------------------------------------------------------------
# Protocol Translation Tests (in-process ASGI transport)
# ---------------------------------------------------------------------------


def test_plugin_mcp_json_points_to_stdio_bridge():
    mcp_json = json.loads((PLUGIN_ROOT / ".mcp.json").read_text(encoding="utf-8"))
    server_cfg = mcp_json["mcpServers"]["ghidra-mcp"]
    assert server_cfg["type"] == "stdio"
    assert server_cfg["command"] == "python"
    assert server_cfg["args"] == [
        "${CLAUDE_PLUGIN_ROOT}/servers/ghidra-mcp/stdio_bridge.py"
    ]


def test_stdio_proxy_initialize_and_tool_call_with_x_mcp_headers(tmp_path: Path):
    app = _make_in_process_app(tmp_path)
    transport = httpx.ASGITransport(app=app)

    async def _run() -> List[Dict[str, Any]]:
        emitted: List[Dict[str, Any]] = []

        async def emit(msg: Dict[str, Any]) -> None:
            emitted.append(msg)

        async with MCPStdioHttpProxy(
            "http://127.0.0.1:8765/mcp",
            health_url="http://127.0.0.1:8765/health",
            transport=transport,
        ) as proxy:
            # 1. Standard MCP stdio initialize (older protocolVersion echoed cleanly)
            await proxy.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"roots": {"listChanged": True}},
                        "clientInfo": {"name": "claude-code-test", "version": "1.0.0"},
                    },
                },
                emit,
            )

            # 2. notifications/initialized -> must emit nothing
            await proxy.handle_message(
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                emit,
            )

            # 3. ping -> checks /health and returns {}
            await proxy.handle_message(
                {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                emit,
            )

            # 4. tools/list (plain stdio, no 2026-07-28 _meta)
            await proxy.handle_message(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
                emit,
            )

            # 5. tools/call with x-mcp-header parameter (`view` -> `Mcp-Param-View`)
            await proxy.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "inspect_program",
                        "arguments": {"view": "projects"},
                    },
                },
                emit,
            )

            # 6. resources/read (requires Mcp-Name: ghidra://projects)
            await proxy.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "resources/read",
                    "params": {"uri": "ghidra://projects"},
                },
                emit,
            )

            # 7. logging/setLevel
            await proxy.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "logging/setLevel",
                    "params": {"level": "info"},
                },
                emit,
            )

        return emitted

    messages = asyncio.run(_run())
    by_id = {m["id"]: m for m in messages if "id" in m}

    # Verify initialize translated server/discover properly
    init_res = by_id[1]["result"]
    assert init_res["protocolVersion"] == "2025-06-18"
    assert init_res["serverInfo"]["name"] == SERVER_NAME
    assert "tools" in init_res["capabilities"]
    assert "instructions" in init_res

    # Verify ping
    assert by_id[2]["result"] == {}

    # Verify tools/list
    tool_names = {t["name"] for t in by_id[3]["result"]["tools"]}
    assert "analyze_binary" in tool_names
    assert "inspect_program" in tool_names
    assert "inspect_code" in tool_names

    # Verify tools/call succeeded with automatic Mcp-Name + Mcp-Param-View headers
    call_res = by_id[4]["result"]
    assert not call_res.get("isError"), f"Unexpected tool error: {call_res}"
    assert call_res["structuredContent"]["view"] == "projects"

    # Verify resources/read succeeded with automatic Mcp-Name header
    read_res = by_id[5]["result"]
    assert read_res["contents"][0]["uri"] == "ghidra://projects"

    # Verify logging/setLevel
    assert by_id[6]["result"] == {}


def test_stdio_loop_handles_sse_progress_and_malformed_json(tmp_path: Path):
    app = _make_in_process_app(tmp_path)
    transport = httpx.ASGITransport(app=app)

    stdin_lines = [
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                },
            }
        ),
        "{not-valid-json",
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "inspect_program",
                    "arguments": {"view": "projects"},
                    "_meta": {"progressToken": "tok-1"},
                },
            }
        ),
    ]
    stdout_buf = io.BytesIO()

    async def _run() -> None:
        async with MCPStdioHttpProxy(
            "http://127.0.0.1:8765/mcp",
            health_url="http://127.0.0.1:8765/health",
            transport=transport,
        ) as proxy:
            await run_stdio_loop(
                proxy,
                stdin_buffer=_BlockingPipe(stdin_lines),  # type: ignore[arg-type]
                stdout_buffer=stdout_buf,
                eof_drain_timeout=5.0,
            )

    asyncio.run(_run())
    msgs = _parse_ndjson(stdout_buf.getvalue())

    # Malformed line produced a JSON-RPC parse error (-32700) without killing the loop
    parse_errs = [m for m in msgs if m.get("error", {}).get("code") == -32700]
    assert len(parse_errs) == 1

    # SSE-streamed tools/call returned its final response (id=11)
    by_id = {m["id"]: m for m in msgs if m.get("id") is not None}
    assert by_id[10]["result"]["serverInfo"]["name"] == SERVER_NAME
    assert by_id[11]["result"]["structuredContent"]["view"] == "projects"


# ---------------------------------------------------------------------------
# Real Subprocess Lifecycle Tests (bridge spawns & kills server.py)
# ---------------------------------------------------------------------------


def _port_is_listening(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.25)
        return sock.connect_ex((host, port)) == 0


def test_real_bridge_subprocess_starts_proxies_and_kills_server_on_eof(tmp_path: Path):
    port = pick_free_port("127.0.0.1", preferred=None)
    bridge_script = SERVER_DIR / "stdio_bridge.py"

    env = dict(os.environ)
    env["GHIDRA_WORKSPACE"] = str(tmp_path / "ws")
    env["GHIDRA_MCP_DATA_DIR"] = str(tmp_path / "data")
    env["PYTHONUNBUFFERED"] = "1"

    proc = subprocess.Popen(
        [
            sys.executable,
            str(bridge_script),
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "warning",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )

    try:
        assert proc.stdin is not None
        assert proc.stdout is not None

        def send_and_recv(payload: Dict[str, Any]) -> Dict[str, Any]:
            proc.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))  # type: ignore[union-attr]
            proc.stdin.flush()  # type: ignore[union-attr]
            line = proc.stdout.readline()  # type: ignore[union-attr]
            assert line, f"Bridge closed stdout unexpectedly (stderr={proc.stderr.read().decode('utf-8', 'replace') if proc.stderr else ''})"
            return json.loads(line.decode("utf-8"))

        # 1. Initialize over stdio -> verifies server.py booted & responded via HTTP
        init_resp = send_and_recv(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "e2e-test", "version": "1.0"},
                },
            }
        )
        assert init_resp["id"] == 1
        assert init_resp["result"]["serverInfo"]["name"] == SERVER_NAME

        # 2. Confirm the underlying HTTP stack is genuinely live on that port
        health = httpx.get(f"http://127.0.0.1:{port}/health", timeout=5.0)
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        card = httpx.get(f"http://127.0.0.1:{port}/mcp/server-card", timeout=5.0)
        assert card.status_code == 200

        # 3. Call inspect_program(view="projects") over stdio -> proxied over HTTP
        call_resp = send_and_recv(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "inspect_program",
                    "arguments": {"view": "projects"},
                },
            }
        )
        assert call_resp["id"] == 2
        assert call_resp["result"]["structuredContent"]["view"] == "projects"

        # 4. Close stdin (EOF) -> bridge must exit cleanly and stop server.py
        proc.stdin.close()
        rc = proc.wait(timeout=10.0)
        assert rc == 0, f"Bridge exited with non-zero code {rc}"

        # Verify child server.py is actually dead and port is released
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and _port_is_listening("127.0.0.1", port):
            time.sleep(0.1)
        assert not _port_is_listening("127.0.0.1", port), (
            f"Child server.py still listening on port {port} after bridge stdin EOF"
        )
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)


def test_managed_http_server_falls_back_when_preferred_port_is_busy(tmp_path: Path):
    # Occupy a port to simulate an existing session or another server
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    busy_port = int(blocker.getsockname()[1])

    managed = ManagedHTTPServer(
        host="127.0.0.1",
        port=None,
        preferred_port=busy_port,
        log_level="warning",
        extra_env={
            "GHIDRA_WORKSPACE": str(tmp_path / "ws"),
            "GHIDRA_MCP_DATA_DIR": str(tmp_path / "data"),
        },
    )
    try:
        mcp_url = asyncio.run(managed.start())
        assert managed.port is not None
        assert managed.port != busy_port
        assert mcp_url == f"http://127.0.0.1:{managed.port}/mcp"

        resp = httpx.get(managed.health_url, timeout=5.0)
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"
    finally:
        managed.stop()
        blocker.close()
