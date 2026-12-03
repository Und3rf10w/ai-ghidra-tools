#!/usr/bin/env python3
"""
Stdio-to-Streamable-HTTP bridge for the Ghidra MCP Server (MCP 2026-07-28).

Claude Code spawns this wrapper as a managed stdio MCP server:
  1. Picks a free local loopback port (preferring GHIDRA_MCP_PORT / 8765,
     falling back to an ephemeral port so multiple sessions never collide)
     and launches ``server.py`` as a managed child process.
  2. Polls ``GET /health`` until the HTTP server is ready.
  3. Translates newline-delimited MCP stdio JSON-RPC messages (including
     ``initialize``, ``notifications/initialized``, ``notifications/cancelled``,
     ``ping``, ``logging/setLevel``, and standard tool/resource/prompt calls)
     into spec-compliant MCP 2026-07-28 Streamable HTTP requests with
     ``params._meta``, ``MCP-Protocol-Version``, ``Mcp-Method``, ``Mcp-Name``,
     and ``Mcp-Param-*`` headers, streaming JSON and SSE responses back to stdout.
  4. Cleanly shuts down the child HTTP server when stdin closes or on signal,
     ensuring Ghidra programs and background tasks are released.
"""

from __future__ import annotations

import argparse
import asyncio
import atexit
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Awaitable, BinaryIO, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

# Ensure sibling modules resolve when executed directly as `python stdio_bridge.py`
_SERVER_DIR = str(Path(__file__).resolve().parent)
if _SERVER_DIR not in sys.path:
    sys.path.insert(0, _SERVER_DIR)

import httpx

from config import PROTOCOL_VERSION, SERVER_NAME
from protocol import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    MCP_NAME_PARAM_BY_METHOD,
    META_CLIENT_CAPABILITIES,
    META_CLIENT_INFO,
    META_LOG_LEVEL,
    META_PROTOCOL_VERSION,
    META_SERVER_INFO,
    PARSE_ERROR,
    VALID_LOG_LEVELS,
    encode_mcp_header_value,
    extract_x_mcp_headers,
    jsonrpc_success,
    server_info_dict,
)


EmitCallback = Callable[[Dict[str, Any]], Awaitable[None]]


def _log(message: str) -> None:
    try:
        sys.stderr.write(f"[ghidra-mcp-bridge] {message}\n")
        sys.stderr.flush()
    except Exception:
        pass


def _is_port_available(host: str, port: int) -> bool:
    """Return True if (host, port) can be bound without SO_REUSEADDR."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((host, port))
            return True
        except OSError:
            return False


def pick_free_port(host: str = "127.0.0.1", preferred: Optional[int] = None) -> int:
    """Pick `preferred` if currently free on `host`, else an OS-assigned free port."""
    if preferred is not None and preferred > 0 and _is_port_available(host, preferred):
        return preferred
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def derive_health_url(mcp_url: str) -> str:
    """Derive `<scheme>://<netloc>/health` from an MCP endpoint URL."""
    parts = urlsplit(mcp_url)
    return urlunsplit((parts.scheme, parts.netloc, "/health", "", ""))


class ManagedHTTPServer:
    """Lifecycle manager that spawns and cleanly terminates ``server.py``."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: Optional[int] = None,
        preferred_port: Optional[int] = 8765,
        mcp_path: str = "/mcp",
        server_script: Optional[Path] = None,
        log_level: str = "warning",
        startup_timeout: float = 20.0,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> None:
        self.host = host
        self.pinned_port = port if (port is not None and port > 0) else None
        self.preferred_port = preferred_port
        self.mcp_path = mcp_path if mcp_path.startswith("/") else f"/{mcp_path}"
        self.server_script = (
            Path(server_script).resolve()
            if server_script is not None
            else Path(__file__).resolve().parent / "server.py"
        )
        self.log_level = log_level
        self.startup_timeout = startup_timeout
        self.extra_env = dict(extra_env or {})

        self.port: Optional[int] = None
        self._process: Optional[subprocess.Popen[Any]] = None

    @property
    def base_url(self) -> str:
        if self.port is None:
            raise RuntimeError("ManagedHTTPServer has not been started yet")
        return f"http://{self.host}:{self.port}"

    @property
    def mcp_url(self) -> str:
        return f"{self.base_url}{self.mcp_path}"

    @property
    def health_url(self) -> str:
        return f"{self.base_url}/health"

    @property
    def process(self) -> Optional[subprocess.Popen[Any]]:
        return self._process

    async def start(self) -> str:
        """Spawn ``server.py`` and wait until ``GET /health`` responds HTTP 200."""
        if self._process is not None and self._process.poll() is None:
            return self.mcp_url

        if not self.server_script.is_file():
            raise FileNotFoundError(f"Ghidra MCP server script not found: {self.server_script}")

        attempts = [self.pinned_port] if self.pinned_port is not None else [
            pick_free_port(self.host, preferred=self.preferred_port),
            pick_free_port(self.host, preferred=None),
        ]

        last_error: Optional[Exception] = None
        for idx, candidate_port in enumerate(attempts):
            assert candidate_port is not None
            try:
                self._spawn(candidate_port)
                await self._wait_until_ready()
                return self.mcp_url
            except Exception as exc:
                last_error = exc
                self.stop()
                if idx + 1 < len(attempts):
                    _log(
                        f"Retrying server startup on an ephemeral port after port "
                        f"{candidate_port} failed: {exc}"
                    )
                    continue
                raise

        assert last_error is not None
        raise last_error

    def _spawn(self, port: int) -> None:
        self.port = port
        cmd = [
            sys.executable,
            str(self.server_script),
            "--host",
            self.host,
            "--port",
            str(port),
            "--log-level",
            self.log_level,
        ]
        env = dict(os.environ)
        env.update(self.extra_env)
        env["PYTHONUNBUFFERED"] = "1"
        env["GHIDRA_MCP_HOST"] = self.host
        env["GHIDRA_MCP_PORT"] = str(port)
        env.setdefault("GHIDRA_MCP_PATH", self.mcp_path)

        kwargs: Dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            # Never allow child server output to corrupt stdout JSON-RPC framing.
            "stdout": sys.stderr,
            "stderr": sys.stderr,
            "env": env,
        }
        if sys.platform == "win32":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

        self._process = subprocess.Popen(cmd, **kwargs)

    async def _wait_until_ready(self) -> None:
        assert self._process is not None
        deadline = time.monotonic() + self.startup_timeout
        health_url = self.health_url

        async with httpx.AsyncClient(timeout=httpx.Timeout(2.0)) as client:
            while time.monotonic() < deadline:
                rc = self._process.poll()
                if rc is not None:
                    raise RuntimeError(
                        f"server.py exited prematurely with code {rc} before becoming healthy"
                    )
                try:
                    resp = await client.get(health_url)
                    if resp.status_code == 200:
                        data = resp.json()
                        if isinstance(data, dict) and data.get("status") == "ok":
                            return
                except Exception:
                    pass
                await asyncio.sleep(0.05)

        raise TimeoutError(
            f"Timed out after {self.startup_timeout:.1f}s waiting for {health_url}"
        )

    def stop(self, timeout: float = 3.0) -> None:
        """Gracefully terminate the child ``server.py`` process (idempotent)."""
        proc = self._process
        self._process = None
        if proc is None:
            return
        if proc.poll() is not None:
            return

        try:
            if sys.platform == "win32":
                # CTRL_BREAK_EVENT triggers uvicorn's signal handler so Starlette
                # lifespan shuts down tasks and releases Ghidra programs cleanly.
                try:
                    proc.send_signal(signal.CTRL_BREAK_EVENT)
                    proc.wait(timeout=timeout)
                    return
                except (OSError, ValueError, subprocess.TimeoutExpired):
                    pass
                proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                    return
                except subprocess.TimeoutExpired:
                    pass
            else:
                proc.terminate()
                try:
                    proc.wait(timeout=timeout)
                    return
                except subprocess.TimeoutExpired:
                    pass
            proc.kill()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
        except Exception:
            pass


class MCPStdioHttpProxy:
    """
    Translates MCP stdio JSON-RPC 2.0 messages to/from an MCP 2026-07-28
    Streamable HTTP server (``POST /mcp``).
    """

    def __init__(
        self,
        mcp_url: str,
        *,
        health_url: Optional[str] = None,
        request_timeout: float = 600.0,
        auth_token: Optional[str] = None,
        ghidra_install: Optional[str] = None,
        ghidra_workspace: Optional[str] = None,
        ghidra_server_url: Optional[str] = None,
        ghidra_server_user: Optional[str] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self.mcp_url = mcp_url
        self.health_url = health_url or derive_health_url(mcp_url)
        self.request_timeout = request_timeout
        self.auth_token = auth_token
        self.ghidra_install = (
            ghidra_install.strip()
            if isinstance(ghidra_install, str) and ghidra_install.strip()
            else None
        )
        self.ghidra_workspace = (
            ghidra_workspace.strip()
            if isinstance(ghidra_workspace, str) and ghidra_workspace.strip()
            else None
        )
        self.ghidra_server_url = (
            ghidra_server_url.strip()
            if isinstance(ghidra_server_url, str) and ghidra_server_url.strip()
            else None
        )
        self.ghidra_server_user = (
            ghidra_server_user.strip()
            if isinstance(ghidra_server_user, str) and ghidra_server_user.strip()
            else None
        )
        self._transport = transport

        self.client_capabilities: Dict[str, Any] = {}
        self.client_info: Optional[Dict[str, Any]] = None
        self.client_protocol_version: str = PROTOCOL_VERSION
        self.log_level: Optional[str] = None

        self._tool_header_maps: Dict[str, Dict[str, Tuple[str, str]]] = {}
        self._tools_cached = False
        self._event_header_maps: Dict[str, Dict[str, Tuple[str, str]]] = {}
        self._events_cached = False

        self._client: Optional[httpx.AsyncClient] = None
        self._in_flight: Dict[Any, asyncio.Task[Any]] = {}

    async def __aenter__(self) -> "MCPStdioHttpProxy":
        await self.open()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def open(self) -> None:
        if self._client is None:
            self._client = httpx.AsyncClient(
                transport=self._transport,
                timeout=httpx.Timeout(
                    connect=10.0,
                    read=self.request_timeout,
                    write=30.0,
                    pool=10.0,
                ),
            )

    async def close(self) -> None:
        tasks = list(self._in_flight.values())
        self._in_flight.clear()
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _require_client(self) -> httpx.AsyncClient:
        if self._client is None:
            raise RuntimeError("MCPStdioHttpProxy must be opened before sending requests")
        return self._client

    def _build_meta(self, existing_meta: Any) -> Dict[str, Any]:
        meta: Dict[str, Any] = dict(existing_meta) if isinstance(existing_meta, dict) else {}
        # Server strictly requires 2026-07-28 in params._meta & HTTP header.
        meta[META_PROTOCOL_VERSION] = PROTOCOL_VERSION
        meta.setdefault(META_CLIENT_CAPABILITIES, self.client_capabilities)
        if self.client_info is not None:
            meta.setdefault(META_CLIENT_INFO, self.client_info)
        if self.log_level is not None:
            meta.setdefault(META_LOG_LEVEL, self.log_level)
        return meta

    def _build_headers(
        self,
        method: str,
        params: Dict[str, Any],
        *,
        extra_param_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, str]:
        headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": PROTOCOL_VERSION,
            "Mcp-Method": method,
        }
        if self.auth_token:
            headers["Authorization"] = f"Bearer {self.auth_token}"
        if self.ghidra_install:
            headers["X-Ghidra-Install"] = encode_mcp_header_value(self.ghidra_install)
        if self.ghidra_workspace:
            headers["X-Ghidra-Workspace"] = encode_mcp_header_value(
                self.ghidra_workspace
            )
        if self.ghidra_server_url:
            headers["X-Ghidra-Server-Url"] = encode_mcp_header_value(
                self.ghidra_server_url
            )
        if self.ghidra_server_user:
            headers["X-Ghidra-Server-User"] = encode_mcp_header_value(
                self.ghidra_server_user
            )

        name_key = MCP_NAME_PARAM_BY_METHOD.get(method)
        if name_key is not None:
            name_val = params.get(name_key)
            if isinstance(name_val, str) and name_val:
                headers["Mcp-Name"] = encode_mcp_header_value(name_val)

        if extra_param_headers:
            headers.update(extra_param_headers)
        return headers

    def _update_tool_header_cache(self, tools: Any) -> None:
        if not isinstance(tools, list):
            return
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            name = tool.get("name")
            schema = tool.get("inputSchema")
            if isinstance(name, str) and isinstance(schema, dict):
                self._tool_header_maps[name] = extract_x_mcp_headers(schema)
        self._tools_cached = True

    def _update_event_header_cache(self, event_types: Any) -> None:
        if not isinstance(event_types, list):
            return
        for ev in event_types:
            if not isinstance(ev, dict):
                continue
            name = ev.get("name")
            schema = ev.get("inputSchema")
            if isinstance(name, str) and isinstance(schema, dict):
                self._event_header_maps[name] = extract_x_mcp_headers(schema)
        self._events_cached = True

    async def _internal_rpc(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        request_id: Any = "__bridge__",
    ) -> Dict[str, Any]:
        """Execute an internal non-streaming JSON-RPC call against the HTTP server."""
        client = self._require_client()
        out_params = dict(params or {})
        out_params["_meta"] = self._build_meta(out_params.get("_meta"))
        body = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": out_params,
        }
        headers = self._build_headers(method, out_params)
        resp = await client.post(
            self.mcp_url,
            content=json.dumps(body, separators=(",", ":")).encode("utf-8"),
            headers=headers,
        )
        data = resp.json()
        if not isinstance(data, dict):
            raise RuntimeError(f"Unexpected non-object response from {method}")
        return data

    async def _ensure_tool_headers(self, tool_name: Optional[str]) -> Dict[str, Tuple[str, str]]:
        if not isinstance(tool_name, str) or not tool_name:
            return {}
        if tool_name in self._tool_header_maps:
            return self._tool_header_maps[tool_name]
        if not self._tools_cached:
            await self._refresh_tool_cache()
        return self._tool_header_maps.get(tool_name, {})

    async def _refresh_tool_cache(self) -> None:
        cursor: Optional[str] = None
        for _ in range(20):
            params: Dict[str, Any] = {}
            if cursor is not None:
                params["cursor"] = cursor
            try:
                resp = await self._internal_rpc("tools/list", params, request_id="__bridge_tools__")
            except Exception:
                return
            result = resp.get("result")
            if not isinstance(result, dict):
                return
            self._update_tool_header_cache(result.get("tools"))
            cursor = result.get("nextCursor")
            if not cursor:
                break

    async def _ensure_event_headers(self, event_name: Optional[str]) -> Dict[str, Tuple[str, str]]:
        if not isinstance(event_name, str) or not event_name:
            return {}
        if event_name in self._event_header_maps:
            return self._event_header_maps[event_name]
        if not self._events_cached:
            try:
                resp = await self._internal_rpc("events/list", {}, request_id="__bridge_events__")
                result = resp.get("result")
                if isinstance(result, dict):
                    self._update_event_header_cache(result.get("eventTypes"))
            except Exception:
                return {}
        return self._event_header_maps.get(event_name, {})

    @staticmethod
    def _encode_param_headers(
        header_map: Dict[str, Tuple[str, str]],
        arguments: Any,
    ) -> Dict[str, str]:
        if not header_map or not isinstance(arguments, dict):
            return {}
        out: Dict[str, str] = {}
        for prop_name, (header_suffix, _prop_type) in header_map.items():
            val = arguments.get(prop_name)
            if val is not None:
                out[f"Mcp-Param-{header_suffix}"] = encode_mcp_header_value(val)
        return out

    def cancel_request(self, request_id: Any) -> bool:
        """Cancel an in-flight request task by JSON-RPC id."""
        task = self._in_flight.get(request_id)
        if task is not None and not task.done():
            task.cancel()
            return True
        return False

    def register_in_flight(self, request_id: Any, task: asyncio.Task[Any]) -> None:
        if request_id is None:
            return
        self._in_flight[request_id] = task

        def _cleanup(_t: asyncio.Task[Any]) -> None:
            if self._in_flight.get(request_id) is _t:
                self._in_flight.pop(request_id, None)

        task.add_done_callback(_cleanup)

    async def handle_message(self, message: Any, emit: EmitCallback) -> None:
        """Handle a single parsed JSON-RPC message (object or batch list)."""
        if isinstance(message, list):
            for item in message:
                await self.handle_message(item, emit)
            return

        if not isinstance(message, dict):
            await emit(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32600,
                        "message": "Invalid Request: expected a JSON-RPC object",
                    },
                }
            )
            return

        method = message.get("method")
        req_id = message.get("id")
        is_notification = "id" not in message or req_id is None
        params = message.get("params")
        if params is None:
            params = {}

        if not isinstance(method, str) or not method:
            if not is_notification:
                await emit(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32600, "message": "Invalid Request: missing method"},
                    }
                )
            return

        if not isinstance(params, dict):
            if not is_notification:
                await emit(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": INVALID_PARAMS, "message": "'params' must be an object"},
                    }
                )
            return

        # 1. Standard MCP stdio lifecycle & utility methods
        if method == "initialize":
            await self._handle_initialize(req_id, params, emit)
            return

        if method == "notifications/initialized":
            return

        if method == "notifications/cancelled":
            self.cancel_request(params.get("requestId"))
            return

        if method == "ping":
            await self._handle_ping(req_id, emit)
            return

        if method == "logging/setLevel":
            await self._handle_set_log_level(req_id, params, emit)
            return

        # 2. Proxy everything else to the MCP 2026-07-28 HTTP server
        await self._proxy_http_rpc(message, method, req_id, params, is_notification, emit)

    async def _handle_initialize(
        self, req_id: Any, params: Dict[str, Any], emit: EmitCallback
    ) -> None:
        caps = params.get("capabilities")
        if isinstance(caps, dict):
            self.client_capabilities = dict(caps)
        cinfo = params.get("clientInfo")
        if isinstance(cinfo, dict):
            self.client_info = dict(cinfo)
        requested_version = params.get("protocolVersion")
        if isinstance(requested_version, str) and requested_version.strip():
            self.client_protocol_version = requested_version.strip()

        try:
            discover_resp = await self._internal_rpc(
                "server/discover", {}, request_id=req_id if req_id is not None else "__init__"
            )
        except Exception as exc:
            await emit(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": INTERNAL_ERROR,
                        "message": f"Failed to reach Ghidra MCP HTTP server during initialize: {exc}",
                    },
                }
            )
            return

        if "error" in discover_resp:
            err_resp = dict(discover_resp)
            err_resp["id"] = req_id
            await emit(err_resp)
            return

        result = discover_resp.get("result") or {}
        meta = result.get("_meta") if isinstance(result.get("_meta"), dict) else {}
        srv_info = meta.get(META_SERVER_INFO) or server_info_dict()

        # Warm the x-mcp-header schema cache so subsequent tools/call requests
        # automatically carry all required Mcp-Param-* headers.
        await self._refresh_tool_cache()

        init_result: Dict[str, Any] = {
            "protocolVersion": self.client_protocol_version,
            "capabilities": result.get("capabilities") or {},
            "serverInfo": srv_info,
        }
        instructions = result.get("instructions")
        if isinstance(instructions, str) and instructions:
            init_result["instructions"] = instructions

        await emit(jsonrpc_success(req_id, init_result))

    async def _handle_ping(self, req_id: Any, emit: EmitCallback) -> None:
        client = self._require_client()
        try:
            resp = await client.get(self.health_url)
            if resp.status_code == 200:
                await emit(jsonrpc_success(req_id, {}))
                return
            await emit(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": INTERNAL_ERROR,
                        "message": f"Ghidra MCP server health check returned HTTP {resp.status_code}",
                    },
                }
            )
        except Exception as exc:
            await emit(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": INTERNAL_ERROR,
                        "message": f"Ghidra MCP server health check failed: {exc}",
                    },
                }
            )

    async def _handle_set_log_level(
        self, req_id: Any, params: Dict[str, Any], emit: EmitCallback
    ) -> None:
        level = params.get("level")
        if not isinstance(level, str) or level not in VALID_LOG_LEVELS:
            await emit(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": INVALID_PARAMS,
                        "message": f"Invalid log level '{level}'",
                    },
                }
            )
            return
        self.log_level = level
        await emit(jsonrpc_success(req_id, {}))

    async def _proxy_http_rpc(
        self,
        original: Dict[str, Any],
        method: str,
        req_id: Any,
        params: Dict[str, Any],
        is_notification: bool,
        emit: EmitCallback,
    ) -> None:
        client = self._require_client()
        out_params = dict(params)
        out_params["_meta"] = self._build_meta(out_params.get("_meta"))

        extra_param_headers: Dict[str, str] = {}
        if method == "tools/call":
            header_map = await self._ensure_tool_headers(out_params.get("name"))
            extra_param_headers = self._encode_param_headers(
                header_map, out_params.get("arguments")
            )
        elif method in (
            "events/poll",
            "events/stream",
            "events/subscribe",
            "events/unsubscribe",
        ):
            header_map = await self._ensure_event_headers(out_params.get("name"))
            extra_param_headers = self._encode_param_headers(
                header_map, out_params.get("arguments")
            )

        outgoing: Dict[str, Any] = {
            "jsonrpc": "2.0",
            "method": method,
            "params": out_params,
        }
        if not is_notification:
            outgoing["id"] = req_id

        headers = self._build_headers(
            method, out_params, extra_param_headers=extra_param_headers
        )
        raw_body = json.dumps(outgoing, separators=(",", ":")).encode("utf-8")

        try:
            async with client.stream(
                "POST", self.mcp_url, content=raw_body, headers=headers
            ) as resp:
                if resp.status_code == 202:
                    return

                content_type = (resp.headers.get("content-type") or "").lower()
                if "text/event-stream" in content_type:
                    await self._forward_sse_stream(resp, emit)
                    return

                payload_bytes = await resp.aread()
                if not payload_bytes:
                    if not is_notification:
                        await emit(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": {
                                    "code": INTERNAL_ERROR,
                                    "message": f"Empty HTTP {resp.status_code} response from {SERVER_NAME}",
                                },
                            }
                        )
                    return

                try:
                    payload = json.loads(payload_bytes.decode("utf-8"))
                except Exception as exc:
                    if not is_notification:
                        await emit(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": {
                                    "code": INTERNAL_ERROR,
                                    "message": f"Invalid JSON from HTTP server (HTTP {resp.status_code}): {exc}",
                                },
                            }
                        )
                    return

                if isinstance(payload, dict):
                    if method == "tools/list" and isinstance(payload.get("result"), dict):
                        self._update_tool_header_cache(payload["result"].get("tools"))
                    elif method == "events/list" and isinstance(payload.get("result"), dict):
                        self._update_event_header_cache(payload["result"].get("eventTypes"))

                    if "jsonrpc" not in payload:
                        if not is_notification:
                            await emit(
                                {
                                    "jsonrpc": "2.0",
                                    "id": req_id,
                                    "error": {
                                        "code": INTERNAL_ERROR,
                                        "message": str(
                                            payload.get("error")
                                            or f"HTTP {resp.status_code} from {SERVER_NAME}"
                                        ),
                                    },
                                }
                            )
                        return

                    if not is_notification and payload.get("id") is None:
                        payload["id"] = req_id
                    if not is_notification:
                        await emit(payload)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if not is_notification:
                await emit(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": INTERNAL_ERROR,
                            "message": f"HTTP bridge request failed for '{method}': {exc}",
                        },
                    }
                )

    @staticmethod
    async def _forward_sse_stream(resp: httpx.Response, emit: EmitCallback) -> None:
        """Parse an SSE stream and forward each JSON-RPC data event to stdout."""
        data_lines: List[str] = []

        async def _flush() -> None:
            if not data_lines:
                return
            raw = "\n".join(data_lines)
            data_lines.clear()
            try:
                obj = json.loads(raw)
            except Exception:
                return
            if isinstance(obj, dict):
                await emit(obj)

        async for line in resp.aiter_lines():
            if line == "":
                await _flush()
                continue
            if line.startswith(":"):
                # SSE keepalive comment
                continue
            if line.startswith("data:"):
                val = line[5:]
                if val.startswith(" "):
                    val = val[1:]
                data_lines.append(val)

        await _flush()


async def run_stdio_loop(
    proxy: MCPStdioHttpProxy,
    *,
    stdin_buffer: Optional[BinaryIO] = None,
    stdout_buffer: Optional[BinaryIO] = None,
    stop_event: Optional[asyncio.Event] = None,
    eof_drain_timeout: float = 2.0,
) -> None:
    """
    Read newline-delimited JSON-RPC messages from stdin, dispatch concurrently
    via ``proxy``, and write newline-delimited JSON-RPC responses to stdout.
    Exits cleanly when stdin reaches EOF or ``stop_event`` is set.
    """
    in_stream = stdin_buffer if stdin_buffer is not None else sys.stdin.buffer
    out_stream = stdout_buffer if stdout_buffer is not None else sys.stdout.buffer
    loop = asyncio.get_running_loop()

    write_lock = asyncio.Lock()
    line_queue: asyncio.Queue[Optional[bytes]] = asyncio.Queue()

    async def emit(payload: Dict[str, Any]) -> None:
        encoded = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        async with write_lock:
            out_stream.write(encoded)
            out_stream.flush()

    def _stdin_reader() -> None:
        try:
            while True:
                raw_line = in_stream.readline()
                if not raw_line:
                    break
                loop.call_soon_threadsafe(line_queue.put_nowait, raw_line)
        except Exception as exc:
            _log(f"stdin reader stopped: {exc}")
        finally:
            try:
                loop.call_soon_threadsafe(line_queue.put_nowait, None)
            except RuntimeError:
                pass

    reader_thread = threading.Thread(
        target=_stdin_reader, name="ghidra-mcp-stdin-reader", daemon=True
    )
    reader_thread.start()

    background_tasks: set[asyncio.Task[Any]] = set()

    def _spawn_dispatch(msg: Any) -> None:
        req_id = msg.get("id") if isinstance(msg, dict) else None

        async def _runner() -> None:
            try:
                await proxy.handle_message(msg, emit)
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                _log(f"Unhandled error dispatching message: {exc}")
                if req_id is not None:
                    await emit(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": INTERNAL_ERROR, "message": str(exc)},
                        }
                    )

        task = asyncio.create_task(_runner())
        background_tasks.add(task)
        task.add_done_callback(background_tasks.discard)
        if req_id is not None:
            proxy.register_in_flight(req_id, task)

    eof_reached = False
    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                break

            get_task = asyncio.create_task(line_queue.get())
            if stop_event is not None:
                stop_wait = asyncio.create_task(stop_event.wait())
                done, pending = await asyncio.wait(
                    {get_task, stop_wait}, return_when=asyncio.FIRST_COMPLETED
                )
                for p in pending:
                    p.cancel()
                if stop_wait in done and stop_event.is_set():
                    break
                raw_line = get_task.result()
            else:
                raw_line = await get_task

            if raw_line is None:
                # Stdin closed (EOF) -> exit loop and shut down managed server.
                eof_reached = True
                break

            text = raw_line.decode("utf-8", errors="replace").strip()
            if not text:
                continue

            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                await emit(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": PARSE_ERROR, "message": f"Parse error: {exc}"},
                    }
                )
                continue

            # Handle notifications/cancelled synchronously so cancellation takes effect immediately.
            if (
                isinstance(parsed, dict)
                and parsed.get("method") == "notifications/cancelled"
                and isinstance(parsed.get("params"), dict)
            ):
                proxy.cancel_request(parsed["params"].get("requestId"))
                continue

            # Process initialize inline so client capabilities and tool header
            # maps are guaranteed ready before any subsequent request runs.
            if isinstance(parsed, dict) and parsed.get("method") == "initialize":
                await proxy.handle_message(parsed, emit)
                continue

            _spawn_dispatch(parsed)

        if eof_reached and background_tasks and eof_drain_timeout > 0:
            await asyncio.wait(list(background_tasks), timeout=eof_drain_timeout)
    finally:
        for task in list(background_tasks):
            if not task.done():
                task.cancel()
        if background_tasks:
            await asyncio.gather(*background_tasks, return_exceptions=True)


async def _run_cli(args: argparse.Namespace) -> int:
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    def _request_stop(_signum: int, _frame: Any) -> None:
        try:
            loop.call_soon_threadsafe(stop_event.set)
        except RuntimeError:
            pass

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _request_stop)
            except (ValueError, OSError):
                pass

    managed: Optional[ManagedHTTPServer] = None
    target_url = args.url or os.environ.get("GHIDRA_MCP_BRIDGE_URL")

    forward_env_paths = bool(args.forward_env_paths) or (
        os.environ.get("GHIDRA_MCP_FORWARD_CLIENT_PATHS", "false").lower()
        in ("1", "true", "yes")
    )
    proxy_ghidra_install: Optional[str] = None
    proxy_ghidra_workspace: Optional[str] = None
    proxy_ghidra_server_url: Optional[str] = None
    proxy_ghidra_server_user: Optional[str] = None

    if target_url:
        mcp_url = target_url
        health_url = derive_health_url(mcp_url)
        proxy_ghidra_install = args.ghidra_install or (
            os.environ.get("GHIDRA_INSTALL") if forward_env_paths else None
        )
        proxy_ghidra_workspace = args.ghidra_workspace or (
            os.environ.get("GHIDRA_WORKSPACE") if forward_env_paths else None
        )
        proxy_ghidra_server_url = args.ghidra_server_url or (
            os.environ.get("GHIDRA_SERVER_URL") if forward_env_paths else None
        )
        proxy_ghidra_server_user = args.ghidra_server_user or (
            os.environ.get("GHIDRA_SERVER_USER") if forward_env_paths else None
        )
    else:
        env_port_raw = os.environ.get("GHIDRA_MCP_PORT")
        preferred_port: Optional[int] = 8765
        if env_port_raw:
            try:
                preferred_port = int(env_port_raw)
            except ValueError:
                preferred_port = 8765

        extra_env: Dict[str, str] = {}
        if args.ghidra_install:
            extra_env["GHIDRA_INSTALL"] = args.ghidra_install
        if args.ghidra_workspace:
            extra_env["GHIDRA_WORKSPACE"] = args.ghidra_workspace
        if args.ghidra_server_url:
            extra_env["GHIDRA_SERVER_URL"] = args.ghidra_server_url
        if args.ghidra_server_user:
            extra_env["GHIDRA_SERVER_USER"] = args.ghidra_server_user
        if args.ghidra_server_keystore:
            extra_env["GHIDRA_SERVER_KEYSTORE"] = args.ghidra_server_keystore

        managed = ManagedHTTPServer(
            host=args.host,
            port=args.port,
            preferred_port=preferred_port,
            mcp_path=args.mcp_path,
            server_script=Path(args.server_script) if args.server_script else None,
            log_level=args.log_level,
            startup_timeout=args.startup_timeout,
            extra_env=extra_env or None,
        )
        atexit.register(managed.stop)
        try:
            mcp_url = await managed.start()
        except Exception as exc:
            _log(f"Failed to start managed Ghidra MCP HTTP server: {exc}")
            managed.stop()
            return 1
        health_url = managed.health_url
        _log(f"Started managed Ghidra MCP HTTP server at {mcp_url}")

    try:
        async with MCPStdioHttpProxy(
            mcp_url,
            health_url=health_url,
            request_timeout=args.request_timeout,
            auth_token=args.auth_token or os.environ.get("GHIDRA_MCP_BEARER_TOKEN"),
            ghidra_install=proxy_ghidra_install,
            ghidra_workspace=proxy_ghidra_workspace,
            ghidra_server_url=proxy_ghidra_server_url,
            ghidra_server_user=proxy_ghidra_server_user,
        ) as proxy:
            await run_stdio_loop(proxy, stop_event=stop_event)
    finally:
        if managed is not None:
            _log("Stopping managed Ghidra MCP HTTP server")
            managed.stop()

    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Stdio-to-Streamable-HTTP bridge that starts server.py on a local "
            "port, proxies MCP JSON-RPC over HTTP, and stops server.py on EOF."
        )
    )
    parser.add_argument(
        "--url",
        default=None,
        help="Attach to an existing MCP HTTP endpoint instead of spawning server.py",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("GHIDRA_MCP_HOST", "127.0.0.1"),
        help="Bind host for managed server.py (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Pin a specific port for managed server.py (default: prefer 8765, else ephemeral)",
    )
    parser.add_argument(
        "--mcp-path",
        default=os.environ.get("GHIDRA_MCP_PATH", "/mcp"),
        help="HTTP path for MCP endpoint (default: /mcp)",
    )
    parser.add_argument(
        "--server-script",
        default=None,
        help="Optional path to server.py (default: sibling server.py)",
    )
    parser.add_argument(
        "--log-level",
        choices=["critical", "error", "warning", "info", "debug", "trace"],
        default=os.environ.get("GHIDRA_MCP_LOG_LEVEL", "warning"),
        help="Uvicorn log level for managed server.py (default: warning)",
    )
    parser.add_argument(
        "--startup-timeout",
        type=float,
        default=20.0,
        help="Seconds to wait for managed server.py /health readiness (default: 20)",
    )
    parser.add_argument(
        "--request-timeout",
        type=float,
        default=600.0,
        help="Per-request HTTP read timeout in seconds (default: 600)",
    )
    parser.add_argument(
        "--auth-token",
        default=None,
        help="Optional Bearer token when attaching to an authenticated HTTP server",
    )
    parser.add_argument(
        "--ghidra-install",
        default=None,
        help=(
            "Override Ghidra installation directory (in --url mode sends X-Ghidra-Install "
            "header; requires server.py --allow-client-paths)"
        ),
    )
    parser.add_argument(
        "--ghidra-workspace",
        default=None,
        help=(
            "Override Ghidra workspace directory (in --url mode sends X-Ghidra-Workspace "
            "header; requires server.py --allow-client-paths)"
        ),
    )
    parser.add_argument(
        "--ghidra-server-url",
        default=None,
        help=(
            "Ghidra Server shared repository URL ('ghidra://host[:port]/repo[/folder]'); "
            "in --url mode sends X-Ghidra-Server-Url (requires server.py --allow-client-paths)"
        ),
    )
    parser.add_argument(
        "--ghidra-server-user",
        default=None,
        help=(
            "Ghidra Server userID for -connect <userID>; in --url mode sends "
            "X-Ghidra-Server-User (requires server.py --allow-client-paths)"
        ),
    )
    parser.add_argument(
        "--ghidra-server-keystore",
        default=None,
        help=(
            "Path to passwordless PKI keystore or PEM SSH private key for managed server.py "
            "(sets GHIDRA_SERVER_KEYSTORE in child env)"
        ),
    )
    parser.add_argument(
        "--forward-env-paths",
        action="store_true",
        help=(
            "In --url mode, forward GHIDRA_INSTALL, GHIDRA_WORKSPACE, GHIDRA_SERVER_URL, "
            "and GHIDRA_SERVER_USER env vars as X-Ghidra-* headers (requires server.py --allow-client-paths)"
        ),
    )
    args = parser.parse_args()
    raise SystemExit(asyncio.run(_run_cli(args)))


if __name__ == "__main__":
    main()
