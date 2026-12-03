#!/usr/bin/env python3
"""
Ghidra MCP Server — Model Context Protocol 2026-07-28 (Streamable HTTP).

Full implementation of:
- Stateless Streamable HTTP transport (POST-only /mcp, Origin validation,
  MCP-Protocol-Version, Mcp-Method, Mcp-Name, Mcp-Param-{Name}, request-scoped
  SSE with cancellation on disconnect)
- Core 2026-07-28 primitives: server/discover, CacheableResult (ttlMs + cacheScope),
  polymorphic resultType & MRTR (input_required + HMAC requestState),
  subscriptions/listen, tools, resources, resource templates, prompts, completions
- Official MCP Extensions:
  - MCP Apps (io.modelcontextprotocol/ui, 2026-01-26)
  - MCP Tasks (io.modelcontextprotocol/tasks, SEP-2663)
  - MCP Skills (io.modelcontextprotocol/skills, SEP-2640)
  - MCP Events (io.modelcontextprotocol/events, SEP-3415)
  - MCP Server Card (SEP-2127: GET /mcp/server-card + /.well-known/ai-catalog.json)
  - OAuth 2.1 Resource Server (RFC 9728, RFC 8707, step-up scopes,
    io.modelcontextprotocol/oauth-client-credentials,
    io.modelcontextprotocol/enterprise-managed-authorization)
"""

from __future__ import annotations

import argparse
import asyncio
from contextlib import asynccontextmanager
from contextvars import ContextVar
import ipaddress
import json
import sys
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Dict, Optional, Tuple

# Ensure sibling modules resolve when executed directly as `python server.py`
_SERVER_DIR = str(Path(__file__).resolve().parent)
if _SERVER_DIR not in sys.path:
    sys.path.insert(0, _SERVER_DIR)

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from auth import (
    AuthChallengeError,
    OAuthResourceServer,
    required_scopes_for_request,
    validate_origin,
)
from config import (
    EXT_ENTERPRISE_AUTH,
    EXT_EVENTS,
    EXT_OAUTH_CLIENT_CREDENTIALS,
    EXT_SKILLS,
    EXT_TASKS,
    EXT_UI,
    PROTOCOL_VERSION,
    SERVER_NAME,
    SERVER_VERSION,
    SUPPORTED_VERSIONS,
    ServerConfig,
    normalize_jvm_max_heap,
    parse_ghidra_server_url,
    parse_positive_int,
    resolve_data_dir,
    sanitize_ghidra_user,
)
from events import EventBus
from ghidra_bridge import GhidraBridge
from protocol import (
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    MCPProtocolError,
    RequestContext,
    complete_result,
    decode_mcp_header_value,
    jsonrpc_notification,
    jsonrpc_success,
    paginate_items,
    server_info_dict,
    validate_request_envelope,
)
from resources import ResourceAndPromptService
from server_card import (
    AI_CATALOG_MEDIA_TYPE,
    SERVER_CARD_CORS_HEADERS,
    SERVER_CARD_MEDIA_TYPE,
    build_ai_catalog,
    serialize_server_card,
)
from skills import SkillRegistry
from subscriptions import SubscriptionHub
from tasks import TaskManager
from tools import ToolService


SERVER_INSTRUCTIONS = (
    "Ghidra Reverse Engineering MCP Server (2026-07-28). "
    "Start with `analyze_binary` (or `inspect_program(view='projects')` / `ghidra://projects`) "
    "to obtain a stateless `program_id` ('<project>/<program>'), plus `dumps_dir` and `findings_dir` "
    "under the plugin data/temp directory. "
    "Use `inspect_program` for paginated catalogs, `inspect_code` for decompilation/disassembly/CFG "
    "(large dumps auto-spill to `dumps_dir`, or pass `output_mode='file'`, then Grep/Read slices instead of "
    "pulling full dumps into context), `trace_references` for xrefs/call graphs, `search_binary` for "
    "paginated strings/bytes/data, `annotate_program` for batched renames/comments/signatures, "
    "`emulate_function` for P-code emulation, and `patch_bytes` for destructive patches. "
    "Keep session findings under `findings_dir` split into a compact `index.md` plus focused "
    "`topics/<topic>.md` files instead of one monolithic findings file. Load `skills/list` for RE playbooks."
)


CLIENT_HEADER_GHIDRA_INSTALL = "x-ghidra-install"
CLIENT_HEADER_GHIDRA_WORKSPACE = "x-ghidra-workspace"
CLIENT_HEADER_GHIDRA_SERVER_URL = "x-ghidra-server-url"
CLIENT_HEADER_GHIDRA_SERVER_USER = "x-ghidra-server-user"

BridgeKey = Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]


def _is_loopback_peer(host: Optional[str]) -> bool:
    if not host:
        return False
    h = host.strip().lower()
    if h in ("localhost", "testclient"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


class GhidraMCPServer:
    """Stateless MCP 2026-07-28 application container."""

    def __init__(
        self,
        config: Optional[ServerConfig] = None,
        *,
        bridge: Optional[GhidraBridge] = None,
        webhook_transport: Optional[httpx.AsyncBaseTransport] = None,
        stream_max_duration_s: Optional[float] = None,
    ):
        self.config = config or ServerConfig.from_env()
        self._bridge: Optional[GhidraBridge] = bridge
        self._bridge_pool: Dict[BridgeKey, GhidraBridge] = {}
        self._bridge_override: ContextVar[Optional[BridgeKey]] = ContextVar(
            "ghidra_mcp_bridge_override", default=None
        )
        self._stream_max_duration_s = stream_max_duration_s

        self.auth = OAuthResourceServer(self.config)
        self.subscriptions = SubscriptionHub(self.config)
        self.events = EventBus(self.config, webhook_transport=webhook_transport)
        self.skills = SkillRegistry(self.config)
        self.tasks = TaskManager(self.config)
        self.tasks.set_notify_callback(self._on_task_update)

        self.tools = ToolService(
            self.config,
            self.get_bridge,
            self.tasks,
            self.events,
            self.subscriptions,
        )
        self.resources = ResourceAndPromptService(
            self.config,
            self.get_bridge,
            self.skills,
        )
        self.server_info = server_info_dict(website_url=self.config.website_url)

    def _new_bridge(
        self,
        ghidra_install: Optional[str],
        ghidra_workspace: Optional[str],
        ghidra_server_url: Optional[str] = None,
        ghidra_server_user: Optional[str] = None,
    ) -> GhidraBridge:
        return GhidraBridge(
            ghidra_install=ghidra_install,
            workspace=ghidra_workspace,
            require_install=False,
            max_memory=self.config.jvm_max_heap,
            close_programs_on_switch=self.config.close_programs_on_switch,
            max_open_programs=self.config.max_open_programs,
            ghidra_server_url=ghidra_server_url,
            ghidra_server_user=ghidra_server_user,
            ghidra_server_keystore=self.config.ghidra_server_keystore,
            commit_prefix=self.config.ghidra_server_commit_prefix,
        )

    def get_bridge(self) -> GhidraBridge:
        override = self._bridge_override.get()
        if override is not None:
            ov_install, ov_workspace, ov_server_url, ov_server_user = override
            eff_install = ov_install or self.config.ghidra_install
            eff_workspace = ov_workspace or self.config.ghidra_workspace
            eff_server_url = ov_server_url or self.config.ghidra_server_url
            eff_server_user = ov_server_user or self.config.ghidra_server_user
            key: BridgeKey = (
                eff_install,
                eff_workspace,
                eff_server_url,
                eff_server_user,
            )
            pooled = self._bridge_pool.get(key)
            if pooled is None:
                pooled = self._new_bridge(
                    eff_install,
                    eff_workspace,
                    ghidra_server_url=eff_server_url,
                    ghidra_server_user=eff_server_user,
                )
                self._bridge_pool[key] = pooled
            return pooled

        if self._bridge is None:
            self._bridge = self._new_bridge(
                self.config.ghidra_install,
                self.config.ghidra_workspace,
                ghidra_server_url=self.config.ghidra_server_url,
                ghidra_server_user=self.config.ghidra_server_user,
            )
        return self._bridge

    def _resolve_client_path_override(
        self,
        request: Request,
        headers_lower: Dict[str, str],
        principal_subject: Optional[str] = None,
    ) -> Optional[BridgeKey]:
        raw_install = headers_lower.get(CLIENT_HEADER_GHIDRA_INSTALL)
        raw_workspace = headers_lower.get(CLIENT_HEADER_GHIDRA_WORKSPACE)
        raw_server_url = headers_lower.get(CLIENT_HEADER_GHIDRA_SERVER_URL)
        raw_server_user = headers_lower.get(CLIENT_HEADER_GHIDRA_SERVER_USER)
        has_client_headers = any(
            v is not None
            for v in (raw_install, raw_workspace, raw_server_url, raw_server_user)
        )

        ov_install: Optional[str] = None
        ov_workspace: Optional[str] = None
        ov_server_url: Optional[str] = None
        ov_server_user: Optional[str] = None

        if has_client_headers:
            if not self.config.allow_client_paths:
                raise MCPProtocolError(
                    INVALID_PARAMS,
                    (
                        "Client-supplied X-Ghidra-* headers are disabled on this server. "
                        "Start server.py with --allow-client-paths "
                        "(or GHIDRA_MCP_ALLOW_CLIENT_PATHS=true) for opt-in local loopback overrides."
                    ),
                    http_status=403,
                )

            peer_host = request.client.host if request.client is not None else None
            if not _is_loopback_peer(peer_host):
                raise MCPProtocolError(
                    INVALID_PARAMS,
                    "Client-supplied Ghidra path overrides are restricted to local loopback peers.",
                    http_status=403,
                )

            if raw_install is not None:
                val = decode_mcp_header_value(raw_install).strip()
                if val:
                    ov_install = val

            if raw_workspace is not None:
                val = decode_mcp_header_value(raw_workspace).strip()
                if val:
                    ov_workspace = val

            if raw_server_url is not None:
                val = decode_mcp_header_value(raw_server_url).strip()
                if val:
                    try:
                        parsed = parse_ghidra_server_url(val)
                        ov_server_url = parsed.url if parsed is not None else None
                    except ValueError as exc:
                        raise MCPProtocolError(
                            INVALID_PARAMS, str(exc), http_status=400
                        ) from exc

            if raw_server_user is not None:
                val = decode_mcp_header_value(raw_server_user).strip()
                if val:
                    try:
                        ov_server_user = sanitize_ghidra_user(val)
                    except ValueError as exc:
                        raise MCPProtocolError(
                            INVALID_PARAMS, str(exc), http_status=400
                        ) from exc

        # Optional multiplayer OAuth principal -> Ghidra Server -connect <userID> mapping
        if (
            ov_server_user is None
            and principal_subject
            and self.config.ghidra_server_map_oauth_user
            and (ov_server_url or self.config.ghidra_server_url)
        ):
            try:
                ov_server_user = sanitize_ghidra_user(principal_subject)
            except ValueError as exc:
                raise MCPProtocolError(
                    INVALID_PARAMS,
                    f"Authenticated OAuth subject cannot be mapped to Ghidra Server userID: {exc}",
                    http_status=400,
                ) from exc

        if (
            ov_install is None
            and ov_workspace is None
            and ov_server_url is None
            and ov_server_user is None
        ):
            return None
        return (ov_install, ov_workspace, ov_server_url, ov_server_user)

    async def _on_task_update(self, detailed_task: Dict[str, Any]) -> None:
        await self.subscriptions.notify_task_status(detailed_task)
        await self.events.emit(
            "ghidra.task.changed",
            {
                "taskId": detailed_task.get("taskId", ""),
                "status": detailed_task.get("status", ""),
                "statusMessage": detailed_task.get("statusMessage", ""),
            },
        )

    def build_capabilities(self) -> Dict[str, Any]:
        extensions: Dict[str, Any] = {
            EXT_UI: {},
            EXT_TASKS: {},
            EXT_SKILLS: {"directoryRead": True},
            EXT_EVENTS: {"listChanged": True},
        }
        if self.config.auth_mode == "bearer" or self.config.enable_dev_oauth_metadata:
            extensions[EXT_OAUTH_CLIENT_CREDENTIALS] = {}
            extensions[EXT_ENTERPRISE_AUTH] = {}

        return {
            "tools": {"listChanged": True},
            "resources": {"subscribe": True, "listChanged": True},
            "prompts": {"listChanged": True},
            "completions": {},
            "logging": {},
            "extensions": extensions,
        }

    def handle_discover(self) -> Dict[str, Any]:
        return complete_result(
            {
                "supportedVersions": list(SUPPORTED_VERSIONS),
                "capabilities": self.build_capabilities(),
                "instructions": SERVER_INSTRUCTIONS,
            },
            server_info=self.server_info,
            ttl_ms=self.config.discover_ttl_ms,
            cache_scope="public",
        )

    # ------------------------------------------------------------------
    # JSON-RPC Method Dispatch
    # ------------------------------------------------------------------

    async def dispatch_rpc(
        self,
        ctx: RequestContext,
        *,
        emit_progress: Optional[Callable[[float, Optional[float], str], Any]] = None,
        emit_log: Optional[Callable[[str, str, Any], Any]] = None,
    ) -> Dict[str, Any]:
        method = ctx.method

        if method == "server/discover":
            return self.handle_discover()

        if method == "tools/list":
            tools = self.tools.list_tools()
            page, next_cursor = paginate_items(tools, ctx.params.get("cursor"), page_size=50)
            payload: Dict[str, Any] = {"tools": page}
            if next_cursor is not None:
                payload["nextCursor"] = next_cursor
            return complete_result(
                payload,
                server_info=self.server_info,
                ttl_ms=300_000,
                cache_scope="public",
            )

        if method == "tools/call":
            return await self.tools.call_tool(
                ctx,
                self.server_info,
                emit_progress=emit_progress,
                emit_log=emit_log,
            )

        if method == "resources/list":
            return self.resources.handle_resources_list(ctx, self.server_info)

        if method == "resources/templates/list":
            return self.resources.handle_resource_templates_list(ctx, self.server_info)

        if method == "resources/read":
            return await self.resources.handle_resources_read(ctx, self.server_info)

        if method == "resources/directory/read":
            return self.skills.handle_directory_read(ctx, self.server_info)

        if method == "prompts/list":
            return self.resources.handle_prompts_list(ctx, self.server_info)

        if method == "prompts/get":
            return self.resources.handle_prompts_get(ctx, self.server_info)

        if method == "completion/complete":
            return self.resources.handle_complete(ctx, self.server_info)

        # Tasks extension (io.modelcontextprotocol/tasks, SEP-2663)
        if method == "tasks/get":
            return await self.tasks.handle_get(ctx, self.server_info)
        if method == "tasks/update":
            return await self.tasks.handle_update(ctx, self.server_info)
        if method == "tasks/cancel":
            return await self.tasks.handle_cancel(ctx, self.server_info)

        # Skills extension (io.modelcontextprotocol/skills, SEP-2640)
        if method == "skills/list":
            return self.skills.handle_list(ctx, self.server_info)
        if method == "skills/get":
            return self.skills.handle_get(ctx, self.server_info)

        # Events extension (io.modelcontextprotocol/events, SEP-3415)
        if method == "events/list":
            return self.events.handle_list(ctx, self.server_info)
        if method == "events/poll":
            return self.events.handle_poll(ctx, self.server_info)
        if method == "events/subscribe":
            return await self.events.handle_subscribe(ctx, self.server_info)
        if method == "events/unsubscribe":
            return self.events.handle_unsubscribe(ctx, self.server_info)

        raise MCPProtocolError(
            METHOD_NOT_FOUND,
            f"Method not found: '{method}'",
            http_status=404,
        )

    # ------------------------------------------------------------------
    # Starlette HTTP Handlers
    # ------------------------------------------------------------------

    def create_asgi_app(self) -> Starlette:
        mcp_path = (
            self.config.mcp_path
            if self.config.mcp_path.startswith("/")
            else f"/{self.config.mcp_path}"
        )
        card_path = f"{mcp_path}/server-card"
        prm_subpath = f"/.well-known/oauth-protected-resource/{mcp_path.lstrip('/')}"

        routes = [
            Route(mcp_path, self._http_mcp_endpoint, methods=["POST", "GET", "DELETE"]),
            Route(card_path, self._http_server_card, methods=["GET", "OPTIONS"]),
            Route("/.well-known/ai-catalog.json", self._http_ai_catalog, methods=["GET"]),
            Route(prm_subpath, self._http_protected_resource_metadata, methods=["GET"]),
            Route(
                "/.well-known/oauth-protected-resource",
                self._http_protected_resource_metadata,
                methods=["GET"],
            ),
            Route("/health", self._http_health, methods=["GET"]),
        ]

        if self.config.enable_dev_oauth_metadata:
            routes.append(
                Route(
                    "/.well-known/oauth-authorization-server",
                    self._http_dev_as_metadata,
                    methods=["GET"],
                )
            )

        @asynccontextmanager
        async def _lifespan(_app: Starlette):
            try:
                yield
            finally:
                await self.tasks.shutdown()
                all_bridges = list(self._bridge_pool.values())
                if self._bridge is not None:
                    all_bridges.append(self._bridge)
                for br in all_bridges:
                    close_all = getattr(br, "close_all_programs_async", None)
                    if callable(close_all):
                        await close_all()

        return Starlette(routes=routes, lifespan=_lifespan)

    @staticmethod
    def _request_base_url(request: Request) -> str:
        return f"{request.url.scheme}://{request.url.netloc}"

    async def _http_health(self, request: Request) -> Response:
        ghidra_status: Dict[str, Any] = {
            "mode": "shared" if self.config.is_shared_project_mode else "local",
            "ghidraInstall": str(self.config.resolved_ghidra_install),
            "preferEnvGhidraInstall": self.config.prefer_env_ghidra_install,
            "ghidraServerUrl": self.config.ghidra_server_url,
            "ghidraServerUser": self.config.ghidra_server_user,
            "ghidraServerKeystoreConfigured": bool(self.config.ghidra_server_keystore),
            "ghidraServerMapOAuthUser": self.config.ghidra_server_map_oauth_user,
            "allowClientPaths": self.config.allow_client_paths,
            "bridgePoolSize": len(self._bridge_pool),
            "jvmMaxHeap": self.config.jvm_max_heap,
            "jvmHeapArg": self.config.jvm_heap_arg,
            "closeProgramsOnSwitch": self.config.close_programs_on_switch,
            "maxOpenPrograms": self.config.max_open_programs,
            "dataDir": str(self.config.resolved_data_dir),
            "dumpsDir": str(self.config.dumps_root),
            "findingsDir": str(self.config.findings_root),
            "dumpLineThreshold": self.config.dump_line_threshold,
            "dumpCharThreshold": self.config.dump_char_threshold,
            "openPrograms": [],
            "openProgramCount": 0,
        }
        if self._bridge is not None:
            status_fn = getattr(self._bridge, "get_runtime_status", None)
            if callable(status_fn):
                st = status_fn()
                ghidra_status.update(
                    {
                        "openPrograms": st.get("open_programs", []),
                        "openProgramCount": st.get("open_program_count", 0),
                        "activeProcesses": st.get("active_processes", 0),
                    }
                )
        return JSONResponse(
            {
                "status": "ok",
                "server": SERVER_NAME,
                "version": SERVER_VERSION,
                "protocolVersion": PROTOCOL_VERSION,
                "ghidra": ghidra_status,
            }
        )

    async def _http_server_card(self, request: Request) -> Response:
        if request.method == "OPTIONS":
            return Response(status_code=204, headers=SERVER_CARD_CORS_HEADERS)

        body, etag = serialize_server_card(
            self.config, request_base_url=self._request_base_url(request)
        )
        headers = {
            **SERVER_CARD_CORS_HEADERS,
            "ETag": etag,
            "Cache-Control": "public, max-age=3600",
        }
        if_none_match = request.headers.get("if-none-match")
        if if_none_match and if_none_match.strip() == etag:
            return Response(status_code=304, headers=headers)

        return Response(
            content=body,
            status_code=200,
            media_type=SERVER_CARD_MEDIA_TYPE,
            headers=headers,
        )

    async def _http_ai_catalog(self, request: Request) -> Response:
        catalog = build_ai_catalog(
            self.config, request_base_url=self._request_base_url(request)
        )
        return Response(
            content=json.dumps(catalog, separators=(",", ":")).encode("utf-8"),
            status_code=200,
            media_type=AI_CATALOG_MEDIA_TYPE,
            headers={
                "Access-Control-Allow-Origin": "*",
                "Cache-Control": "public, max-age=3600",
            },
        )

    async def _http_protected_resource_metadata(self, request: Request) -> Response:
        metadata = self.auth.protected_resource_metadata(
            request_base_url=self._request_base_url(request)
        )
        return JSONResponse(
            metadata,
            headers={
                "Access-Control-Allow-Origin": "*",
                "Cache-Control": "public, max-age=300",
            },
        )

    async def _http_dev_as_metadata(self, request: Request) -> Response:
        metadata = self.auth.dev_authorization_server_metadata(
            request_base_url=self._request_base_url(request)
        )
        return JSONResponse(
            metadata,
            headers={"Access-Control-Allow-Origin": "*"},
        )

    async def _http_mcp_endpoint(self, request: Request) -> Response:
        # 1. Origin validation (DNS rebinding protection — MUST return 403)
        origin = request.headers.get("origin")
        if not validate_origin(origin, self.config):
            err = MCPProtocolError(
                INVALID_REQUEST,
                f"Forbidden Origin header: '{origin}'",
                http_status=403,
            )
            return JSONResponse(err.to_jsonrpc_response(), status_code=403)

        # 2. Modern 2026-07-28 Streamable HTTP is POST-only (GET/DELETE -> 405)
        if request.method != "POST":
            return Response(
                status_code=405,
                headers={"Allow": "POST"},
            )

        base_url = self._request_base_url(request)

        # 3. OAuth 2.1 Bearer authentication
        try:
            principal = await self.auth.authenticate(
                request.headers.get("authorization"),
                request_base_url=base_url,
            )
        except AuthChallengeError as chal:
            return JSONResponse(
                {"error": chal.detail},
                status_code=chal.status_code,
                headers={"WWW-Authenticate": chal.www_authenticate},
            )

        # 4. Content-Type check
        ctype = (request.headers.get("content-type") or "").lower()
        if "application/json" not in ctype:
            err = MCPProtocolError(
                INVALID_REQUEST,
                "Content-Type must be 'application/json'",
                http_status=400,
            )
            return JSONResponse(err.to_jsonrpc_response(), status_code=400)

        # 5. Parse JSON body
        try:
            body = await request.json()
        except Exception as exc:
            err = MCPProtocolError(PARSE_ERROR, f"Invalid JSON body: {exc}", http_status=400)
            return JSONResponse(err.to_jsonrpc_response(), status_code=400)

        # 6. Validate MCP 2026-07-28 envelope & required headers
        headers_lower = {k.lower(): v for k, v in request.headers.items()}
        req_id = body.get("id") if isinstance(body, dict) else None
        try:
            ctx = validate_request_envelope(body, headers_lower)
        except MCPProtocolError as exc:
            return JSONResponse(
                exc.to_jsonrpc_response(req_id),
                status_code=exc.http_status,
            )

        if principal is not None:
            ctx.principal = principal.subject
            ctx.scopes = tuple(sorted(principal.scopes))

        # 7. Per-operation scope enforcement (step-up 403 insufficient_scope)
        try:
            req_scopes = required_scopes_for_request(ctx.method, ctx.params)
            self.auth.require_scopes(
                principal,
                req_scopes,
                request_base_url=base_url,
                operation=ctx.method,
            )
        except AuthChallengeError as chal:
            return JSONResponse(
                {"error": chal.detail},
                status_code=chal.status_code,
                headers={"WWW-Authenticate": chal.www_authenticate},
            )

        # 8. Notification (no JSON-RPC id) -> 202 Accepted (empty body)
        if ctx.request_id is None:
            return Response(status_code=202)

        # 8b. Opt-in local loopback overrides & optional OAuth -> Ghidra Server user mapping
        try:
            bridge_override = self._resolve_client_path_override(
                request,
                headers_lower,
                principal_subject=principal.subject if principal is not None else None,
            )
        except MCPProtocolError as exc:
            return JSONResponse(
                exc.to_jsonrpc_response(ctx.request_id),
                status_code=exc.http_status,
            )

        # 9. Long-lived SSE endpoints: subscriptions/listen & events/stream
        if ctx.method == "subscriptions/listen":
            try:
                slot, honored = self.subscriptions.validate_and_register(ctx)
            except MCPProtocolError as exc:
                return JSONResponse(
                    exc.to_jsonrpc_response(ctx.request_id),
                    status_code=exc.http_status,
                )

            snapshots = []
            for tid in honored.get("taskIds", []):
                snap = self.tasks.get_snapshot_if_exists(tid)
                if snap is not None:
                    snapshots.append(snap)

            gen = self.subscriptions.stream(
                slot,
                honored,
                self.server_info,
                request.is_disconnected,
                initial_task_snapshots=snapshots,
                max_duration_s=self._stream_max_duration_s,
            )
            return StreamingResponse(
                gen,
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "X-Accel-Buffering": "no",
                },
            )

        if ctx.method == "events/stream":
            try:
                # Validate event name & headers before opening SSE stream
                ev_type = self.events._validate_event_type(ctx.params.get("name"))
                from protocol import validate_x_mcp_param_headers

                arguments = ctx.params.get("arguments") or {}
                if not isinstance(arguments, dict):
                    raise MCPProtocolError(INVALID_REQUEST, "arguments must be an object", http_status=400)
                validate_x_mcp_param_headers(
                    ctx.headers_lower, arguments, ev_type["inputSchema"]
                )
            except MCPProtocolError as exc:
                return JSONResponse(
                    exc.to_jsonrpc_response(ctx.request_id),
                    status_code=exc.http_status,
                )

            gen = self.events.handle_stream(
                ctx,
                self.server_info,
                request.is_disconnected,
                max_duration_s=self._stream_max_duration_s,
            )
            return StreamingResponse(
                gen,
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "X-Accel-Buffering": "no",
                },
            )

        # 10. Request-scoped SSE response when progressToken or logLevel is requested
        wants_request_sse = (
            ctx.accepts_sse
            and (ctx.progress_token is not None or ctx.log_level is not None)
        )
        if wants_request_sse:
            return StreamingResponse(
                self._stream_single_request(
                    ctx, request, bridge_override=bridge_override
                ),
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "X-Accel-Buffering": "no",
                },
            )

        # 11. Standard single JSON-RPC response
        token = self._bridge_override.set(bridge_override)
        try:
            result = await self.dispatch_rpc(ctx)
            return JSONResponse(jsonrpc_success(ctx.request_id, result), status_code=200)
        except MCPProtocolError as exc:
            return JSONResponse(
                exc.to_jsonrpc_response(ctx.request_id),
                status_code=exc.http_status,
            )
        finally:
            self._bridge_override.reset(token)

    async def _stream_single_request(
        self,
        ctx: RequestContext,
        request: Request,
        *,
        bridge_override: Optional[BridgeKey] = None,
    ) -> AsyncIterator[str]:
        """
        Stream request-scoped notifications (notifications/progress,
        notifications/message) followed by the final JSON-RPC response.
        Disconnect cancels the in-flight coroutine per MCP 2026-07-28.
        """
        queue: asyncio.Queue[Optional[Dict[str, Any]]] = asyncio.Queue()

        async def emit_progress(
            progress: float, total: Optional[float], message: str
        ) -> None:
            if ctx.progress_token is None:
                return
            params: Dict[str, Any] = {
                "progressToken": ctx.progress_token,
                "progress": progress,
            }
            if total is not None:
                params["total"] = total
            if message:
                params["message"] = message
            await queue.put(jsonrpc_notification("notifications/progress", params))

        async def emit_log(level: str, logger: str, data: Any) -> None:
            if not ctx.should_log(level):
                return
            await queue.put(
                jsonrpc_notification(
                    "notifications/message",
                    {"level": level, "logger": logger, "data": data},
                )
            )

        async def _worker() -> None:
            token = self._bridge_override.set(bridge_override)
            try:
                result = await self.dispatch_rpc(
                    ctx, emit_progress=emit_progress, emit_log=emit_log
                )
                await queue.put(jsonrpc_success(ctx.request_id, result))
            except MCPProtocolError as exc:
                await queue.put(exc.to_jsonrpc_response(ctx.request_id))
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                await queue.put(
                    MCPProtocolError(-32603, str(exc)).to_jsonrpc_response(
                        ctx.request_id
                    )
                )
            finally:
                self._bridge_override.reset(token)
                await queue.put(None)

        worker_task = asyncio.create_task(_worker())
        try:
            while True:
                if await request.is_disconnected():
                    worker_task.cancel()
                    break
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=0.5)
                except asyncio.TimeoutError:
                    continue
                if item is None:
                    break
                yield f"data: {json.dumps(item, separators=(',', ':'))}\n\n"
        finally:
            if not worker_task.done():
                worker_task.cancel()
                try:
                    await worker_task
                except BaseException:
                    pass


def create_app(
    config: Optional[ServerConfig] = None,
    *,
    bridge: Optional[GhidraBridge] = None,
    webhook_transport: Optional[httpx.AsyncBaseTransport] = None,
    stream_max_duration_s: Optional[float] = None,
) -> Starlette:
    """Factory creating the Starlette ASGI app."""
    srv = GhidraMCPServer(
        config=config,
        bridge=bridge,
        webhook_transport=webhook_transport,
        stream_max_duration_s=stream_max_duration_s,
    )
    app = srv.create_asgi_app()
    app.state.mcp_server = srv
    return app


# Module-level ASGI app for `uvicorn server:app`
app = create_app()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Ghidra MCP Server (MCP 2026-07-28 Streamable HTTP)"
    )
    parser.add_argument("--host", default=None, help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default: 8765)")
    parser.add_argument(
        "--auth-mode",
        choices=["none", "bearer"],
        default=None,
        help="Auth mode: 'none' (local dev) or 'bearer' (OAuth 2.1)",
    )
    parser.add_argument(
        "--dev-oauth-metadata",
        action="store_true",
        help="Expose local RFC 8414 /.well-known/oauth-authorization-server metadata",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Path to JSON plugin config file (overrides plugin config.local.json)",
    )
    parser.add_argument(
        "--ghidra-install",
        default=None,
        help="Path to Ghidra installation directory containing support/analyzeHeadless[.bat]",
    )
    parser.add_argument(
        "--prefer-env-ghidra-install",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Prefer GHIDRA_INSTALL env var over userConfig ghidra_install (default: true)",
    )
    parser.add_argument(
        "--allow-client-paths",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Allow local loopback clients to override Ghidra install/workspace via X-Ghidra-* headers (opt-in, default: false)",
    )
    parser.add_argument(
        "--ghidra-server-url",
        default=None,
        help="Ghidra Server shared repository URL (e.g. 'ghidra://host:13100/repo[/folder]')",
    )
    parser.add_argument(
        "--ghidra-server-user",
        default=None,
        help="Ghidra Server userID passed via -connect <userID> (requires Ghidra Server -u)",
    )
    parser.add_argument(
        "--ghidra-server-keystore",
        default=None,
        help="Path to passwordless PKI keystore or PEM SSH private key (-keystore)",
    )
    parser.add_argument(
        "--ghidra-server-commit-prefix",
        default=None,
        help="Prefix for Ghidra Server -commit messages (default: 'ghidra-mcp')",
    )
    parser.add_argument(
        "--ghidra-server-map-oauth-user",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Map authenticated OAuth principal subject to Ghidra Server -connect <userID>",
    )
    parser.add_argument(
        "--jvm-max-heap",
        "--max-memory",
        dest="jvm_max_heap",
        default=None,
        help="Cap Ghidra JVM max heap (e.g. '6G', '8g', or '-Xmx8g')",
    )
    parser.add_argument(
        "--close-programs-on-switch",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Close/release LRU open programs when switching binaries",
    )
    parser.add_argument(
        "--max-open-programs",
        type=int,
        default=None,
        help="Maximum number of Ghidra programs allowed open at once (>= 1)",
    )
    parser.add_argument(
        "--data-dir",
        default=None,
        help="Directory for code dumps and split findings (defaults to CLAUDE_PLUGIN_DATA or '<temp>/ghidra-mcp')",
    )
    parser.add_argument(
        "--dump-line-threshold",
        type=int,
        default=None,
        help="Auto-spill line/instruction threshold for inspect_code dumps (default: 60)",
    )
    parser.add_argument(
        "--dump-char-threshold",
        type=int,
        default=None,
        help="Auto-spill character threshold for inspect_code dumps (default: 4096)",
    )
    parser.add_argument(
        "--log-level",
        choices=["critical", "error", "warning", "info", "debug", "trace"],
        default="info",
        help="Uvicorn log level (default: info)",
    )
    args = parser.parse_args()

    cfg = ServerConfig.from_env(
        config_file=Path(args.config).expanduser() if args.config else None,
        prefer_env_ghidra_install=args.prefer_env_ghidra_install,
    )
    if args.host:
        cfg.host = args.host
    if args.port:
        cfg.port = args.port
    if args.auth_mode:
        cfg.auth_mode = args.auth_mode
    if args.dev_oauth_metadata:
        cfg.enable_dev_oauth_metadata = True
    if args.ghidra_install is not None:
        cfg.ghidra_install = args.ghidra_install.strip() or None
    if args.allow_client_paths is not None:
        cfg.allow_client_paths = bool(args.allow_client_paths)
    if args.ghidra_server_url is not None:
        parsed_srv = parse_ghidra_server_url(args.ghidra_server_url)
        cfg.ghidra_server_url = parsed_srv.url if parsed_srv is not None else None
    if args.ghidra_server_user is not None:
        cfg.ghidra_server_user = sanitize_ghidra_user(args.ghidra_server_user)
    if args.ghidra_server_keystore is not None:
        cfg.ghidra_server_keystore = args.ghidra_server_keystore.strip() or None
    if args.ghidra_server_commit_prefix is not None:
        cfg.ghidra_server_commit_prefix = (
            args.ghidra_server_commit_prefix.strip() or "ghidra-mcp"
        )
    if args.ghidra_server_map_oauth_user is not None:
        cfg.ghidra_server_map_oauth_user = bool(args.ghidra_server_map_oauth_user)
    if args.jvm_max_heap is not None:
        cfg.jvm_max_heap = normalize_jvm_max_heap(args.jvm_max_heap)
    if args.close_programs_on_switch is not None:
        cfg.close_programs_on_switch = bool(args.close_programs_on_switch)
    if args.max_open_programs is not None:
        cfg.max_open_programs = parse_positive_int(
            args.max_open_programs, 1, name="max_open_programs"
        )
    if args.data_dir is not None:
        cfg.data_dir = resolve_data_dir(args.data_dir)
    if args.dump_line_threshold is not None:
        cfg.dump_line_threshold = parse_positive_int(
            args.dump_line_threshold, 60, name="dump_line_threshold"
        )
    if args.dump_char_threshold is not None:
        cfg.dump_char_threshold = parse_positive_int(
            args.dump_char_threshold, 4096, name="dump_char_threshold"
        )

    import uvicorn

    asgi = create_app(cfg)
    uvicorn.run(asgi, host=cfg.host, port=cfg.port, log_level=args.log_level)


if __name__ == "__main__":
    main()
