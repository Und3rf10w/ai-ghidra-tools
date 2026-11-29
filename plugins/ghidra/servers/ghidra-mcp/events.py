"""
MCP Events Extension (io.modelcontextprotocol/events, Beta / SEP-3415).

Implements:
- 5 domain EventTypes with JSON Schema 2020-12 inputSchema (with x-mcp-header)
  & payloadSchema supporting all 3 delivery modes: poll, push, webhook
- events/list (paginated)
- events/poll (cursor replay, maxAgeMs, maxEvents, truncated, hasMore, nextPollMs)
- events/stream (long-lived POST SSE stream delivering notifications/events/active,
  event, heartbeat, error, terminated with _meta["io.modelcontextprotocol/subscriptionId"])
- events/subscribe & events/unsubscribe (Standard Webhooks HMAC-SHA256 signing,
  whsec_ secret validation, verification challenge, deliveryStatus, ttlMs/refreshBefore)
- Exact Events error codes (-32023..-32027)
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import secrets
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncIterator, Deque, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

from config import EXT_EVENTS, ServerConfig
from protocol import (
    EVENTS_CALLBACK_ENDPOINT_ERROR,
    EVENTS_NOT_FOUND,
    EVENTS_RESOURCE_EXHAUSTED,
    EVENTS_UNSUPPORTED,
    INVALID_PARAMS,
    META_SUBSCRIPTION_ID,
    MCPProtocolError,
    RequestContext,
    complete_result,
    jsonrpc_notification,
    jsonrpc_success,
    paginate_items,
    validate_x_mcp_param_headers,
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso(dt: Optional[datetime] = None) -> str:
    return (dt or _utc_now()).isoformat().replace("+00:00", "Z")


EVENT_TYPES: List[Dict[str, Any]] = [
    {
        "name": "ghidra.analysis.completed",
        "description": "Emitted when Ghidra completes importing and analyzing a binary.",
        "delivery": ["poll", "push", "webhook"],
        "inputSchema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "program_id": {
                    "type": "string",
                    "description": "Optional program handle filter ('<project>/<program>').",
                    "x-mcp-header": "Program-Id",
                }
            },
            "additionalProperties": False,
        },
        "payloadSchema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["program_id", "status"],
            "properties": {
                "program_id": {"type": "string"},
                "status": {"type": "string"},
                "language": {"type": "string"},
                "function_count": {"type": "integer"},
                "cached": {"type": "boolean"},
            },
        },
    },
    {
        "name": "ghidra.program.annotated",
        "description": "Emitted when symbols, comments, or function signatures are modified.",
        "delivery": ["poll", "push", "webhook"],
        "inputSchema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "program_id": {
                    "type": "string",
                    "description": "Optional program handle filter ('<project>/<program>').",
                    "x-mcp-header": "Program-Id",
                }
            },
            "additionalProperties": False,
        },
        "payloadSchema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["program_id", "operations"],
            "properties": {
                "program_id": {"type": "string"},
                "operations": {"type": "array", "items": {"type": "object"}},
            },
        },
    },
    {
        "name": "ghidra.program.patched",
        "description": "Emitted when bytes are patched in a Ghidra project.",
        "delivery": ["poll", "push", "webhook"],
        "inputSchema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "program_id": {
                    "type": "string",
                    "description": "Optional program handle filter ('<project>/<program>').",
                    "x-mcp-header": "Program-Id",
                }
            },
            "additionalProperties": False,
        },
        "payloadSchema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["program_id", "address", "bytes"],
            "properties": {
                "program_id": {"type": "string"},
                "address": {"type": "string"},
                "bytes": {"type": "string"},
            },
        },
    },
    {
        "name": "ghidra.emulation.completed",
        "description": "Emitted when P-code function emulation completes.",
        "delivery": ["poll", "push", "webhook"],
        "inputSchema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "program_id": {
                    "type": "string",
                    "description": "Optional program handle filter ('<project>/<program>').",
                    "x-mcp-header": "Program-Id",
                }
            },
            "additionalProperties": False,
        },
        "payloadSchema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["program_id", "target", "status"],
            "properties": {
                "program_id": {"type": "string"},
                "target": {"type": "string"},
                "status": {"type": "string"},
                "steps_executed": {"type": "integer"},
            },
        },
    },
    {
        "name": "ghidra.task.changed",
        "description": "Emitted on Ghidra background task lifecycle transitions.",
        "delivery": ["poll", "push", "webhook"],
        "inputSchema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "task_id": {
                    "type": "string",
                    "description": "Optional task ID filter.",
                    "x-mcp-header": "Task-Id",
                }
            },
            "additionalProperties": False,
        },
        "payloadSchema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["taskId", "status"],
            "properties": {
                "taskId": {"type": "string"},
                "status": {"type": "string"},
                "statusMessage": {"type": "string"},
            },
        },
    },
]

EVENT_TYPES_BY_NAME: Dict[str, Dict[str, Any]] = {e["name"]: e for e in EVENT_TYPES}


@dataclass
class StoredEvent:
    seq: int
    event_id: str
    name: str
    timestamp: str
    ts_epoch: float
    data: Dict[str, Any]

    def cursor(self) -> str:
        return f"ev_{self.seq}"

    def to_occurrence(self, include_cursor: bool = False) -> Dict[str, Any]:
        occ: Dict[str, Any] = {
            "eventId": self.event_id,
            "name": self.name,
            "timestamp": self.timestamp,
            "data": self.data,
        }
        if include_cursor:
            occ["cursor"] = self.cursor()
        return occ


@dataclass
class WebhookSubscription:
    sub_id: str
    name: str
    arguments: Dict[str, Any]
    url: str
    secret_bytes: bytes
    expires_at: Optional[datetime]
    refresh_before: Optional[str]
    active: bool = True
    last_delivery_at: Optional[str] = None
    last_error: Optional[str] = None
    failed_since: Optional[str] = None

    def delivery_status(self) -> Dict[str, Any]:
        status: Dict[str, Any] = {
            "active": self.active,
            "lastDeliveryAt": self.last_delivery_at or _utc_iso(),
            "lastError": self.last_error,
        }
        if self.failed_since:
            status["failedSince"] = self.failed_since
        return status


def _parse_event_cursor(cursor: Optional[str]) -> Optional[int]:
    if cursor is None:
        return None
    if not isinstance(cursor, str) or not cursor.startswith("ev_"):
        raise MCPProtocolError(INVALID_PARAMS, f"Invalid event cursor: '{cursor}'")
    try:
        return int(cursor[3:])
    except ValueError:
        raise MCPProtocolError(INVALID_PARAMS, f"Invalid event cursor: '{cursor}'")


def _decode_whsec_secret(secret: str) -> bytes:
    if not isinstance(secret, str) or not secret.startswith("whsec_"):
        raise MCPProtocolError(
            INVALID_PARAMS,
            "Webhook secret must start with 'whsec_' followed by base64-encoded 24-64 random bytes",
        )
    raw_b64 = secret[len("whsec_") :]
    try:
        raw = base64.b64decode(raw_b64.encode("ascii"), validate=True)
    except Exception:
        raise MCPProtocolError(INVALID_PARAMS, "Webhook secret is not valid base64")
    if len(raw) < 24 or len(raw) > 64:
        raise MCPProtocolError(
            INVALID_PARAMS,
            f"Webhook secret decoded length must be 24..64 bytes (got {len(raw)})",
        )
    return raw


def sign_standard_webhook(
    secret_bytes: bytes, webhook_id: str, timestamp_sec: int, raw_body: bytes
) -> str:
    """Compute Standard Webhooks v1 HMAC-SHA256 signature."""
    msg = f"{webhook_id}.{timestamp_sec}.".encode("ascii") + raw_body
    digest = hmac.new(secret_bytes, msg, hashlib.sha256).digest()
    return "v1," + base64.b64encode(digest).decode("ascii")


def _matches_arguments(event_name: str, data: Dict[str, Any], arguments: Dict[str, Any]) -> bool:
    if not arguments:
        return True
    if "program_id" in arguments and arguments["program_id"] is not None:
        if data.get("program_id") != arguments["program_id"]:
            return False
    if "task_id" in arguments and arguments["task_id"] is not None:
        if data.get("taskId") != arguments["task_id"]:
            return False
    return True


class EventBus:
    """In-memory ring buffer + push stream fan-out + Standard Webhooks delivery."""

    def __init__(
        self,
        config: ServerConfig,
        webhook_transport: Optional[httpx.AsyncBaseTransport] = None,
    ):
        self.config = config
        self._seq = 0
        self._buffer: Deque[StoredEvent] = deque(maxlen=config.event_buffer_size)
        self._stream_queues: Dict[str, Tuple[str, Dict[str, Any], asyncio.Queue[StoredEvent]]] = {}
        self._webhooks: Dict[Tuple[str, str, str], WebhookSubscription] = {}
        self._webhook_transport = webhook_transport

    def _validate_event_type(self, name: Any) -> Dict[str, Any]:
        if not isinstance(name, str) or name not in EVENT_TYPES_BY_NAME:
            raise MCPProtocolError(
                EVENTS_NOT_FOUND,
                f"Unknown event type: '{name}'",
                data={"kind": "event"},
            )
        return EVENT_TYPES_BY_NAME[name]

    def latest_cursor(self) -> Optional[str]:
        return self._buffer[-1].cursor() if self._buffer else None

    async def emit(self, name: str, data: Dict[str, Any]) -> StoredEvent:
        """Record a domain event, fan out to live SSE streams, and dispatch webhooks."""
        self._seq += 1
        now_ts = time.time()
        ev = StoredEvent(
            seq=self._seq,
            event_id=f"evt_{self._seq}_{secrets.token_hex(6)}",
            name=name,
            timestamp=_utc_iso(),
            ts_epoch=now_ts,
            data=data,
        )
        self._buffer.append(ev)

        # Fan out to live push streams
        for _, (ev_name, args, queue) in list(self._stream_queues.items()):
            if ev_name == name and _matches_arguments(name, data, args):
                try:
                    queue.put_nowait(ev)
                except asyncio.QueueFull:
                    pass

        # Dispatch webhooks asynchronously
        matching_hooks = [
            sub
            for sub in list(self._webhooks.values())
            if sub.active
            and sub.name == name
            and _matches_arguments(name, data, sub.arguments)
            and (sub.expires_at is None or _utc_now() < sub.expires_at)
        ]
        for sub in matching_hooks:
            asyncio.create_task(self._deliver_webhook_event(sub, ev))

        return ev

    async def _post_webhook(
        self,
        sub: WebhookSubscription,
        payload: Dict[str, Any],
        webhook_id: str,
    ) -> Tuple[int, Optional[Dict[str, Any]]]:
        raw_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ts = int(time.time())
        sig = sign_standard_webhook(sub.secret_bytes, webhook_id, ts, raw_body)
        headers = {
            "Content-Type": "application/json",
            "webhook-id": webhook_id,
            "webhook-timestamp": str(ts),
            "webhook-signature": sig,
            "X-MCP-Subscription-Id": sub.sub_id,
        }
        client_kwargs: Dict[str, Any] = {"timeout": 10.0}
        if self._webhook_transport is not None:
            client_kwargs["transport"] = self._webhook_transport
        async with httpx.AsyncClient(**client_kwargs) as client:
            resp = await client.post(sub.url, content=raw_body, headers=headers)
            parsed: Optional[Dict[str, Any]] = None
            try:
                parsed = resp.json()
            except Exception:
                parsed = None
            return resp.status_code, parsed

    async def _deliver_webhook_event(
        self, sub: WebhookSubscription, ev: StoredEvent
    ) -> None:
        try:
            status, _ = await self._post_webhook(
                sub,
                ev.to_occurrence(include_cursor=True),
                webhook_id=ev.event_id,
            )
            sub.last_delivery_at = _utc_iso()
            if 200 <= status < 300:
                sub.last_error = None
                sub.failed_since = None
            elif status in (410, 413):
                sub.active = False
                sub.last_error = "http_4xx"
                sub.failed_since = sub.failed_since or _utc_iso()
            elif 400 <= status < 500:
                sub.last_error = "http_4xx"
                sub.failed_since = sub.failed_since or _utc_iso()
            else:
                sub.last_error = "http_5xx"
                sub.failed_since = sub.failed_since or _utc_iso()
        except httpx.TimeoutException:
            sub.last_error = "timeout"
            sub.failed_since = sub.failed_since or _utc_iso()
        except Exception:
            sub.last_error = "connection_refused"
            sub.failed_since = sub.failed_since or _utc_iso()

    def _replay_from(
        self,
        name: str,
        arguments: Dict[str, Any],
        cursor: Optional[str],
        max_age_ms: Optional[int],
    ) -> Tuple[List[StoredEvent], bool]:
        """Return matching buffered events after cursor, and whether history was truncated."""
        cursor_seq = _parse_event_cursor(cursor)
        truncated = False
        min_epoch: Optional[float] = None
        if max_age_ms is not None:
            if not isinstance(max_age_ms, int) or max_age_ms < 0:
                raise MCPProtocolError(INVALID_PARAMS, "maxAgeMs must be a non-negative integer")
            min_epoch = time.time() - (max_age_ms / 1000.0)

        if cursor_seq is not None and self._buffer:
            oldest_seq = self._buffer[0].seq
            if cursor_seq < oldest_seq - 1:
                truncated = True

        matched: List[StoredEvent] = []
        for ev in self._buffer:
            if ev.name != name:
                continue
            if cursor_seq is not None and ev.seq <= cursor_seq:
                continue
            if min_epoch is not None and ev.ts_epoch < min_epoch:
                continue
            if not _matches_arguments(name, ev.data, arguments):
                continue
            matched.append(ev)

        return matched, truncated

    # ------------------------------------------------------------------
    # JSON-RPC Handlers
    # ------------------------------------------------------------------

    def handle_list(
        self, ctx: RequestContext, server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        cursor = ctx.params.get("cursor")
        page, next_cursor = paginate_items(EVENT_TYPES, cursor, page_size=50)
        payload: Dict[str, Any] = {"events": page}
        if next_cursor is not None:
            payload["nextCursor"] = next_cursor
        return complete_result(payload, server_info=server_info)

    def handle_poll(
        self, ctx: RequestContext, server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        name = ctx.params.get("name")
        ev_type = self._validate_event_type(name)
        arguments = ctx.params.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise MCPProtocolError(INVALID_PARAMS, "arguments must be an object")
        validate_x_mcp_param_headers(ctx.headers_lower, arguments, ev_type["inputSchema"])

        cursor = ctx.params.get("cursor")
        max_age_ms = ctx.params.get("maxAgeMs")
        max_events = ctx.params.get("maxEvents", 50)
        if not isinstance(max_events, int) or max_events < 1:
            raise MCPProtocolError(INVALID_PARAMS, "maxEvents must be a positive integer")
        max_events = min(max_events, 200)

        matched, truncated = self._replay_from(name, arguments, cursor, max_age_ms)
        has_more = len(matched) > max_events
        page = matched[:max_events]
        next_cursor = page[-1].cursor() if page else (cursor or self.latest_cursor())

        return complete_result(
            {
                "events": [ev.to_occurrence(include_cursor=False) for ev in page],
                "cursor": next_cursor,
                "truncated": truncated,
                "hasMore": has_more,
                "nextPollMs": 1_000 if has_more else 5_000,
            },
            server_info=server_info,
        )

    async def handle_stream(
        self,
        ctx: RequestContext,
        server_info: Dict[str, Any],
        is_disconnected: Any,
        *,
        max_duration_s: Optional[float] = None,
    ) -> AsyncIterator[str]:
        """
        Async generator yielding SSE data frames for events/stream (SEP-3415).
        All frames are JSON-RPC notifications with _meta["io.modelcontextprotocol/subscriptionId"].
        """
        name = ctx.params.get("name")
        ev_type = self._validate_event_type(name)
        arguments = ctx.params.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise MCPProtocolError(INVALID_PARAMS, "arguments must be an object")
        validate_x_mcp_param_headers(ctx.headers_lower, arguments, ev_type["inputSchema"])

        cursor = ctx.params.get("cursor")
        max_age_ms = ctx.params.get("maxAgeMs")
        heartbeat_ms = ctx.params.get("heartbeatMs", 30_000)
        if not isinstance(heartbeat_ms, int) or heartbeat_ms < 500:
            heartbeat_ms = 30_000

        replayed, truncated = self._replay_from(name, arguments, cursor, max_age_ms)
        stream_key = secrets.token_hex(8)
        queue: asyncio.Queue[StoredEvent] = asyncio.Queue(maxsize=256)
        self._stream_queues[stream_key] = (name, arguments, queue)

        sub_meta = {META_SUBSCRIPTION_ID: ctx.request_id}
        last_cursor = replayed[-1].cursor() if replayed else (cursor or self.latest_cursor())

        def _sse(obj: Dict[str, Any]) -> str:
            return f"data: {json.dumps(obj, separators=(',', ':'))}\n\n"

        started = time.monotonic()
        try:
            # 1. Active notification first
            yield _sse(
                jsonrpc_notification(
                    "notifications/events/active",
                    {
                        "cursor": last_cursor,
                        "truncated": truncated,
                        "heartbeatMs": heartbeat_ms,
                        "_meta": sub_meta,
                    },
                )
            )
            # 2. Replay missed events
            for ev in replayed:
                occ = ev.to_occurrence(include_cursor=True)
                occ["_meta"] = sub_meta
                last_cursor = ev.cursor()
                yield _sse(jsonrpc_notification("notifications/events/event", occ))

            # 3. Live delivery + periodic JSON-RPC heartbeats
            hb_sec = heartbeat_ms / 1000.0
            while True:
                if await is_disconnected():
                    break
                if max_duration_s is not None and (time.monotonic() - started) >= max_duration_s:
                    yield _sse(
                        jsonrpc_success(
                            ctx.request_id,
                            complete_result(
                                {},
                                server_info=server_info,
                                extra_meta=sub_meta,
                            ),
                        )
                    )
                    break
                wait_timeout = hb_sec
                if max_duration_s is not None:
                    remaining = max(0.01, max_duration_s - (time.monotonic() - started))
                    wait_timeout = min(wait_timeout, remaining)
                try:
                    ev = await asyncio.wait_for(queue.get(), timeout=wait_timeout)
                    occ = ev.to_occurrence(include_cursor=True)
                    occ["_meta"] = sub_meta
                    last_cursor = ev.cursor()
                    yield _sse(jsonrpc_notification("notifications/events/event", occ))
                except asyncio.TimeoutError:
                    if await is_disconnected():
                        break
                    yield _sse(
                        jsonrpc_notification(
                            "notifications/events/heartbeat",
                            {"cursor": last_cursor, "_meta": sub_meta},
                        )
                    )
        finally:
            self._stream_queues.pop(stream_key, None)

    async def handle_subscribe(
        self, ctx: RequestContext, server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        name = ctx.params.get("name")
        ev_type = self._validate_event_type(name)
        arguments = ctx.params.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise MCPProtocolError(INVALID_PARAMS, "arguments must be an object")
        validate_x_mcp_param_headers(ctx.headers_lower, arguments, ev_type["inputSchema"])

        delivery = ctx.params.get("delivery")
        if not isinstance(delivery, dict):
            raise MCPProtocolError(INVALID_PARAMS, "Missing required 'delivery' object")
        mode = delivery.get("mode")
        if mode != "webhook":
            raise MCPProtocolError(
                EVENTS_UNSUPPORTED,
                f"Unsupported subscribe delivery mode: '{mode}'",
                data={"feature": "delivery.mode", "value": mode},
            )

        url = delivery.get("url")
        if not isinstance(url, str) or not url:
            raise MCPProtocolError(INVALID_PARAMS, "Missing required 'delivery.url'")
        parsed_url = urlparse(url)
        if parsed_url.scheme != "https":
            is_local = parsed_url.scheme == "http" and parsed_url.hostname in (
                "127.0.0.1",
                "localhost",
            )
            if not (is_local and self.config.allow_insecure_local_webhooks):
                raise MCPProtocolError(
                    EVENTS_CALLBACK_ENDPOINT_ERROR,
                    "Webhook delivery.url MUST use https://",
                    data={"reason": "insecure_scheme"},
                )

        secret_bytes = _decode_whsec_secret(delivery.get("secret", ""))

        # Capacity check
        same_event_count = sum(1 for s in self._webhooks.values() if s.name == name)
        arg_sig = json.dumps(arguments, sort_keys=True, separators=(",", ":"))
        sub_key = (name, arg_sig, url)
        if sub_key not in self._webhooks and same_event_count >= self.config.max_webhooks_per_event:
            raise MCPProtocolError(
                EVENTS_RESOURCE_EXHAUSTED,
                f"Maximum webhook subscriptions reached for '{name}'",
                data={"limit": "webhooks_per_event", "max": self.config.max_webhooks_per_event},
            )

        ttl_ms = ctx.params.get("ttlMs", 86_400_000)
        expires_at: Optional[datetime] = None
        refresh_before: Optional[str] = None
        if ttl_ms is not None:
            if not isinstance(ttl_ms, int) or ttl_ms <= 0:
                raise MCPProtocolError(INVALID_PARAMS, "ttlMs must be a positive integer or null")
            expires_at = _utc_now() + timedelta(milliseconds=ttl_ms)
            refresh_before = _utc_iso(
                _utc_now() + timedelta(milliseconds=max(1000, int(ttl_ms * 0.8)))
            )

        existing = self._webhooks.get(sub_key)
        sub_id = existing.sub_id if existing else f"whsub_{secrets.token_hex(10)}"
        sub = WebhookSubscription(
            sub_id=sub_id,
            name=name,
            arguments=arguments,
            url=url,
            secret_bytes=secret_bytes,
            expires_at=expires_at,
            refresh_before=refresh_before,
        )

        # Standard Webhooks verification challenge (SEP-3415)
        nonce = secrets.token_urlsafe(24)
        verify_id = f"msg_verification_{secrets.token_hex(8)}"
        try:
            status, resp_json = await self._post_webhook(
                sub,
                {"type": "verification", "challenge": nonce},
                webhook_id=verify_id,
            )
        except Exception as exc:
            raise MCPProtocolError(
                EVENTS_CALLBACK_ENDPOINT_ERROR,
                f"Webhook verification request failed: {exc}",
                data={"reason": "connection_failed"},
            )

        if not (200 <= status < 300) or not isinstance(resp_json, dict) or resp_json.get("challenge") != nonce:
            raise MCPProtocolError(
                EVENTS_CALLBACK_ENDPOINT_ERROR,
                "Webhook receiver failed verification challenge",
                data={"reason": "challenge_failed"},
            )

        sub.last_delivery_at = _utc_iso()
        self._webhooks[sub_key] = sub

        cursor = ctx.params.get("cursor")
        max_age_ms = ctx.params.get("maxAgeMs")
        replayed, truncated = self._replay_from(name, arguments, cursor, max_age_ms)
        for ev in replayed:
            asyncio.create_task(self._deliver_webhook_event(sub, ev))

        return complete_result(
            {
                "id": sub.sub_id,
                "refreshBefore": sub.refresh_before,
                "cursor": self.latest_cursor(),
                "truncated": truncated,
                "deliveryStatus": sub.delivery_status(),
            },
            server_info=server_info,
        )

    def handle_unsubscribe(
        self, ctx: RequestContext, server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        name = ctx.params.get("name")
        ev_type = self._validate_event_type(name)
        arguments = ctx.params.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise MCPProtocolError(INVALID_PARAMS, "arguments must be an object")
        validate_x_mcp_param_headers(ctx.headers_lower, arguments, ev_type["inputSchema"])

        delivery = ctx.params.get("delivery")
        if not isinstance(delivery, dict) or not isinstance(delivery.get("url"), str):
            raise MCPProtocolError(INVALID_PARAMS, "Missing required 'delivery.url'")
        arg_sig = json.dumps(arguments, sort_keys=True, separators=(",", ":"))
        sub_key = (name, arg_sig, delivery["url"])
        removed = self._webhooks.pop(sub_key, None)
        if removed is None:
            raise MCPProtocolError(
                EVENTS_NOT_FOUND,
                "Webhook subscription not found",
                data={"kind": "subscription"},
            )
        return complete_result({}, server_info=server_info)
