"""
MCP 2026-07-28 Subscriptions Hub (subscriptions/listen, SEP-2575).

Replaces HTTP GET SSE & resources/subscribe with a single long-lived POST SSE
endpoint delivering:
- Mandatory first frame: notifications/subscriptions/acknowledged
- notifications/tools/list_changed
- notifications/prompts/list_changed
- notifications/resources/list_changed
- notifications/resources/updated
- notifications/tasks (when client advertises io.modelcontextprotocol/tasks and
  passes notifications.taskIds)
- notifications/events/list_changed (when client passes notifications.eventsListChanged)
- Keep-alive SSE comment lines (:\r\n)
- Graceful completion frame with resultType: "complete" and
  _meta["io.modelcontextprotocol/subscriptionId"]
"""

from __future__ import annotations

import asyncio
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Dict, Optional, Set

from config import EXT_EVENTS, EXT_TASKS, ServerConfig
from protocol import (
    INVALID_PARAMS,
    META_SUBSCRIPTION_ID,
    MISSING_REQUIRED_CLIENT_CAPABILITY,
    MCPProtocolError,
    RequestContext,
    complete_result,
    jsonrpc_notification,
    jsonrpc_success,
)


@dataclass
class _SubscriptionSlot:
    slot_id: str
    request_id: Any
    queue: asyncio.Queue[Dict[str, Any]]
    tools_list_changed: bool = False
    prompts_list_changed: bool = False
    resources_list_changed: bool = False
    events_list_changed: bool = False
    resource_uris: Set[str] = field(default_factory=set)
    task_ids: Set[str] = field(default_factory=set)


class SubscriptionHub:
    """Broadcast hub for MCP 2026-07-28 subscriptions/listen streams."""

    def __init__(self, config: ServerConfig):
        self.config = config
        self._slots: Dict[str, _SubscriptionSlot] = {}

    async def notify_resources_updated(self, uri: str) -> None:
        for slot in list(self._slots.values()):
            if uri in slot.resource_uris:
                self._enqueue(
                    slot,
                    "notifications/resources/updated",
                    {"uri": uri},
                )

    async def notify_resources_list_changed(self) -> None:
        for slot in list(self._slots.values()):
            if slot.resources_list_changed:
                self._enqueue(slot, "notifications/resources/list_changed", {})

    async def notify_tools_list_changed(self) -> None:
        for slot in list(self._slots.values()):
            if slot.tools_list_changed:
                self._enqueue(slot, "notifications/tools/list_changed", {})

    async def notify_prompts_list_changed(self) -> None:
        for slot in list(self._slots.values()):
            if slot.prompts_list_changed:
                self._enqueue(slot, "notifications/prompts/list_changed", {})

    async def notify_events_list_changed(self) -> None:
        for slot in list(self._slots.values()):
            if slot.events_list_changed:
                self._enqueue(slot, "notifications/events/list_changed", {})

    async def notify_task_status(self, detailed_task: Dict[str, Any]) -> None:
        tid = detailed_task.get("taskId")
        if not tid:
            return
        for slot in list(self._slots.values()):
            if tid in slot.task_ids:
                self._enqueue(slot, "notifications/tasks", detailed_task)

    def _enqueue(
        self, slot: _SubscriptionSlot, method: str, params: Dict[str, Any]
    ) -> None:
        enriched = dict(params)
        meta = dict(enriched.get("_meta") or {})
        meta[META_SUBSCRIPTION_ID] = slot.request_id
        enriched["_meta"] = meta
        msg = jsonrpc_notification(method, enriched)
        try:
            slot.queue.put_nowait(msg)
        except asyncio.QueueFull:
            pass

    def validate_and_register(
        self, ctx: RequestContext
    ) -> tuple[_SubscriptionSlot, Dict[str, Any]]:
        notifications = ctx.params.get("notifications")
        if not isinstance(notifications, dict):
            raise MCPProtocolError(
                INVALID_PARAMS, "Missing required 'notifications' object"
            )

        honored: Dict[str, Any] = {}
        slot = _SubscriptionSlot(
            slot_id=secrets.token_hex(8),
            request_id=ctx.request_id,
            queue=asyncio.Queue(maxsize=256),
        )

        if notifications.get("toolsListChanged") is True:
            slot.tools_list_changed = True
            honored["toolsListChanged"] = True

        if notifications.get("promptsListChanged") is True:
            slot.prompts_list_changed = True
            honored["promptsListChanged"] = True

        if notifications.get("resourcesListChanged") is True:
            slot.resources_list_changed = True
            honored["resourcesListChanged"] = True

        res_subs = notifications.get("resourceSubscriptions")
        if res_subs is not None:
            if not isinstance(res_subs, list) or not all(
                isinstance(u, str) for u in res_subs
            ):
                raise MCPProtocolError(
                    INVALID_PARAMS, "resourceSubscriptions must be an array of URI strings"
                )
            slot.resource_uris = set(res_subs)
            honored["resourceSubscriptions"] = list(res_subs)

        task_ids = notifications.get("taskIds")
        if task_ids is not None:
            if not ctx.has_extension(EXT_TASKS):
                raise MCPProtocolError(
                    MISSING_REQUIRED_CLIENT_CAPABILITY,
                    f"Subscribing to taskIds requires '{EXT_TASKS}' client capability",
                    data={"requiredCapabilities": {"extensions": {EXT_TASKS: {}}}},
                    http_status=400,
                )
            if not isinstance(task_ids, list) or not all(
                isinstance(t, str) for t in task_ids
            ):
                raise MCPProtocolError(
                    INVALID_PARAMS, "taskIds must be an array of task ID strings"
                )
            slot.task_ids = set(task_ids)
            honored["taskIds"] = list(task_ids)

        if notifications.get("eventsListChanged") is True:
            if not ctx.has_extension(EXT_EVENTS):
                raise MCPProtocolError(
                    MISSING_REQUIRED_CLIENT_CAPABILITY,
                    f"Subscribing to eventsListChanged requires '{EXT_EVENTS}' client capability",
                    data={"requiredCapabilities": {"extensions": {EXT_EVENTS: {}}}},
                    http_status=400,
                )
            slot.events_list_changed = True
            honored["eventsListChanged"] = True

        self._slots[slot.slot_id] = slot
        return slot, honored

    async def stream(
        self,
        slot: _SubscriptionSlot,
        honored: Dict[str, Any],
        server_info: Dict[str, Any],
        is_disconnected: Any,
        *,
        initial_task_snapshots: Optional[list[Dict[str, Any]]] = None,
        max_duration_s: Optional[float] = None,
    ) -> AsyncIterator[str]:
        sub_meta = {META_SUBSCRIPTION_ID: slot.request_id}

        def _sse(obj: Dict[str, Any]) -> str:
            return f"data: {json.dumps(obj, separators=(',', ':'))}\n\n"

        started = time.monotonic()
        try:
            # 1. Mandatory first message: notifications/subscriptions/acknowledged
            yield _sse(
                jsonrpc_notification(
                    "notifications/subscriptions/acknowledged",
                    {"notifications": honored, "_meta": sub_meta},
                )
            )

            # Optionally emit current snapshot for already-terminal or active subscribed tasks
            if initial_task_snapshots:
                for snap in initial_task_snapshots:
                    enriched = dict(snap)
                    enriched["_meta"] = sub_meta
                    yield _sse(jsonrpc_notification("notifications/tasks", enriched))

            keepalive = max(0.5, float(self.config.sse_keepalive_seconds))
            while True:
                if await is_disconnected():
                    break
                if max_duration_s is not None and (time.monotonic() - started) >= max_duration_s:
                    yield _sse(
                        jsonrpc_success(
                            slot.request_id,
                            complete_result(
                                {},
                                server_info=server_info,
                                extra_meta=sub_meta,
                            ),
                        )
                    )
                    break
                wait_s = keepalive
                if max_duration_s is not None:
                    wait_s = min(wait_s, max(0.01, max_duration_s - (time.monotonic() - started)))
                try:
                    msg = await asyncio.wait_for(slot.queue.get(), timeout=wait_s)
                    yield _sse(msg)
                except asyncio.TimeoutError:
                    if await is_disconnected():
                        break
                    # Per 2026-07-28 Streamable HTTP spec: SSE keep-alive comment
                    yield ":\r\n"
        finally:
            self._slots.pop(slot.slot_id, None)
