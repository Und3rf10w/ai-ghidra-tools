"""
MCP Tasks Extension (io.modelcontextprotocol/tasks, Beta 2026-07-28 / SEP-2663).

Implements:
- Server-hosted durable tasks for long-running tools/call operations
  (analyze_binary, emulate_function, search_binary)
- Flattened CreateTaskResult (resultType: "task", ttlMs, pollIntervalMs)
- DetailedTask variants (working, input_required, completed, failed, cancelled)
- tasks/get, tasks/update (mid-flight inputResponses), tasks/cancel (cooperative)
- notifications/tasks fan-out via subscriptions/listen (taskIds)
- Strict -32021 MissingRequiredClientCapability enforcement when client omits
  extensions["io.modelcontextprotocol/tasks"]
- Tool CallToolResult with isError: true -> task status "completed" (NOT "failed");
  "failed" is strictly for JSON-RPC protocol/internal errors.
"""

from __future__ import annotations

import asyncio
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from config import EXT_TASKS, ServerConfig
from protocol import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    MISSING_REQUIRED_CLIENT_CAPABILITY,
    MCPProtocolError,
    RequestContext,
    complete_result,
)


TERMINAL_STATUSES = frozenset({"completed", "failed", "cancelled"})


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class TaskRecord:
    task_id: str
    tool_name: str
    principal: Optional[str]
    status: str = "working"
    status_message: Optional[str] = None
    created_at: str = field(default_factory=_utc_iso)
    last_updated_at: str = field(default_factory=_utc_iso)
    created_mono: float = field(default_factory=time.monotonic)
    ttl_ms: Optional[int] = 3_600_000
    poll_interval_ms: Optional[int] = 2_000
    input_requests: Optional[Dict[str, Any]] = None
    answered_input_keys: set[str] = field(default_factory=set)
    pending_input_future: Optional[asyncio.Future[Dict[str, Any]]] = None
    result: Optional[Dict[str, Any]] = None
    error: Optional[Dict[str, Any]] = None
    async_task: Optional[asyncio.Task[Any]] = None

    def is_expired(self, now_mono: Optional[float] = None) -> bool:
        if self.ttl_ms is None:
            return False
        now = now_mono if now_mono is not None else time.monotonic()
        return (now - self.created_mono) * 1000.0 >= self.ttl_ms

    def to_base_task(self) -> Dict[str, Any]:
        obj: Dict[str, Any] = {
            "taskId": self.task_id,
            "status": self.status,
            "createdAt": self.created_at,
            "lastUpdatedAt": self.last_updated_at,
            "ttlMs": self.ttl_ms,
        }
        if self.status_message is not None:
            obj["statusMessage"] = self.status_message
        if self.poll_interval_ms is not None and self.status not in TERMINAL_STATUSES:
            obj["pollIntervalMs"] = self.poll_interval_ms
        return obj

    def to_detailed_task(self) -> Dict[str, Any]:
        obj = self.to_base_task()
        if self.status == "input_required" and self.input_requests is not None:
            obj["inputRequests"] = self.input_requests
        elif self.status == "completed" and self.result is not None:
            obj["result"] = self.result
        elif self.status == "failed" and self.error is not None:
            obj["error"] = self.error
        return obj

    def to_create_task_result(self, server_info: Dict[str, Any]) -> Dict[str, Any]:
        res = self.to_base_task()
        res["resultType"] = "task"
        res["_meta"] = {"io.modelcontextprotocol/serverInfo": server_info}
        return res


class TaskHandle:
    """Passed into background task coroutines to report status or request input."""

    def __init__(self, manager: "TaskManager", record: TaskRecord):
        self._manager = manager
        self._record = record

    @property
    def task_id(self) -> str:
        return self._record.task_id

    async def set_status_message(self, message: str) -> None:
        if self._record.status in TERMINAL_STATUSES:
            return
        self._record.status_message = message
        self._record.last_updated_at = _utc_iso()
        await self._manager._notify(self._record)

    async def request_input(self, input_requests: Dict[str, Any], message: Optional[str] = None) -> Dict[str, Any]:
        """Transition task to input_required and await tasks/update responses."""
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Dict[str, Any]] = loop.create_future()
        self._record.status = "input_required"
        self._record.input_requests = input_requests
        if message:
            self._record.status_message = message
        self._record.pending_input_future = fut
        self._record.last_updated_at = _utc_iso()
        await self._manager._notify(self._record)
        responses = await fut
        self._record.status = "working"
        self._record.input_requests = None
        self._record.pending_input_future = None
        self._record.last_updated_at = _utc_iso()
        await self._manager._notify(self._record)
        return responses


TaskRunner = Callable[[TaskHandle], Awaitable[Dict[str, Any]]]
TaskNotifyCallback = Callable[[Dict[str, Any]], Awaitable[None]]


class TaskManager:
    """Manages lifecycle of MCP 2026-07-28 server-hosted tasks."""

    def __init__(
        self,
        config: ServerConfig,
        on_task_update: Optional[TaskNotifyCallback] = None,
    ):
        self.config = config
        self._tasks: Dict[str, TaskRecord] = {}
        self._on_task_update = on_task_update

    def set_notify_callback(self, callback: TaskNotifyCallback) -> None:
        self._on_task_update = callback

    @staticmethod
    def require_client_capability(ctx: RequestContext) -> None:
        if not ctx.has_extension(EXT_TASKS):
            raise MCPProtocolError(
                MISSING_REQUIRED_CLIENT_CAPABILITY,
                f"Client must advertise '{EXT_TASKS}' capability for task operations",
                data={"requiredCapabilities": {"extensions": {EXT_TASKS: {}}}},
                http_status=400,
            )

    def _prune_expired(self) -> None:
        now = time.monotonic()
        expired = [tid for tid, rec in self._tasks.items() if rec.is_expired(now)]
        for tid in expired:
            rec = self._tasks.pop(tid, None)
            if rec and rec.async_task and not rec.async_task.done():
                rec.async_task.cancel()

    def _get_record(self, task_id: str, principal: Optional[str]) -> TaskRecord:
        self._prune_expired()
        rec = self._tasks.get(task_id)
        if rec is None or rec.is_expired():
            raise MCPProtocolError(
                INVALID_PARAMS,
                f"Task not found or expired: '{task_id}'",
            )
        if rec.principal is not None and principal is not None and rec.principal != principal:
            raise MCPProtocolError(
                INVALID_PARAMS,
                f"Task not found or expired: '{task_id}'",
            )
        return rec

    async def _notify(self, record: TaskRecord) -> None:
        if self._on_task_update is not None:
            try:
                await self._on_task_update(record.to_detailed_task())
            except Exception:
                pass

    def create_task(
        self,
        *,
        ctx: RequestContext,
        tool_name: str,
        runner: TaskRunner,
        server_info: Dict[str, Any],
        status_message: Optional[str] = None,
        ttl_ms: Optional[int] = None,
        poll_interval_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Durably create a task record BEFORE returning CreateTaskResult,
        and schedule the background execution coroutine.
        """
        self.require_client_capability(ctx)
        self._prune_expired()

        task_id = f"tsk_{secrets.token_hex(12)}"
        record = TaskRecord(
            task_id=task_id,
            tool_name=tool_name,
            principal=ctx.principal,
            status="working",
            status_message=status_message or f"Running {tool_name}",
            ttl_ms=self.config.task_default_ttl_ms if ttl_ms is None else ttl_ms,
            poll_interval_ms=(
                self.config.task_poll_interval_ms
                if poll_interval_ms is None
                else poll_interval_ms
            ),
        )
        self._tasks[task_id] = record
        handle = TaskHandle(self, record)

        async def _execute() -> None:
            try:
                tool_result = await runner(handle)
                if record.status == "cancelled":
                    return
                # Per SEP-2663: CallToolResult (including isError: true) -> completed!
                record.status = "completed"
                record.status_message = "Completed"
                record.result = tool_result
                record.last_updated_at = _utc_iso()
                await self._notify(record)
            except asyncio.CancelledError:
                record.status = "cancelled"
                record.status_message = "Cancelled by client"
                record.last_updated_at = _utc_iso()
                await self._notify(record)
            except MCPProtocolError as exc:
                record.status = "failed"
                record.status_message = exc.message
                record.error = exc.to_error_object()
                record.last_updated_at = _utc_iso()
                await self._notify(record)
            except Exception as exc:
                record.status = "failed"
                record.status_message = str(exc)
                record.error = {
                    "code": INTERNAL_ERROR,
                    "message": f"Task execution failed: {exc}",
                }
                record.last_updated_at = _utc_iso()
                await self._notify(record)

        record.async_task = asyncio.create_task(_execute())
        return record.to_create_task_result(server_info)

    async def handle_get(
        self, ctx: RequestContext, server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        self.require_client_capability(ctx)
        task_id = ctx.params.get("taskId")
        if not isinstance(task_id, str) or not task_id:
            raise MCPProtocolError(INVALID_PARAMS, "Missing required string 'taskId'")
        rec = self._get_record(task_id, ctx.principal)
        return complete_result(rec.to_detailed_task(), server_info=server_info)

    async def handle_update(
        self, ctx: RequestContext, server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        self.require_client_capability(ctx)
        task_id = ctx.params.get("taskId")
        input_responses = ctx.params.get("inputResponses")
        if not isinstance(task_id, str) or not task_id:
            raise MCPProtocolError(INVALID_PARAMS, "Missing required string 'taskId'")
        if not isinstance(input_responses, dict):
            raise MCPProtocolError(
                INVALID_PARAMS, "Missing required object 'inputResponses'"
            )
        rec = self._get_record(task_id, ctx.principal)
        if rec.status == "input_required" and rec.pending_input_future and not rec.pending_input_future.done():
            # Ignore unknown or already-answered keys per spec
            valid_keys = set((rec.input_requests or {}).keys()) - rec.answered_input_keys
            accepted = {k: v for k, v in input_responses.items() if k in valid_keys}
            if accepted:
                rec.answered_input_keys.update(accepted.keys())
                rec.pending_input_future.set_result(accepted)
        return complete_result({}, server_info=server_info)

    async def handle_cancel(
        self, ctx: RequestContext, server_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        self.require_client_capability(ctx)
        task_id = ctx.params.get("taskId")
        if not isinstance(task_id, str) or not task_id:
            raise MCPProtocolError(INVALID_PARAMS, "Missing required string 'taskId'")
        rec = self._get_record(task_id, ctx.principal)
        if rec.status not in TERMINAL_STATUSES:
            rec.status = "cancelled"
            rec.status_message = "Cancellation requested"
            rec.last_updated_at = _utc_iso()
            if rec.pending_input_future and not rec.pending_input_future.done():
                rec.pending_input_future.cancel()
            if rec.async_task and not rec.async_task.done():
                rec.async_task.cancel()
            await self._notify(rec)
        # Per SEP-2663: cooperative cancellation always returns empty ack
        return complete_result({}, server_info=server_info)

    def get_snapshot_if_exists(self, task_id: str) -> Optional[Dict[str, Any]]:
        self._prune_expired()
        rec = self._tasks.get(task_id)
        return rec.to_detailed_task() if rec else None

    async def shutdown(self) -> None:
        for rec in list(self._tasks.values()):
            if rec.async_task and not rec.async_task.done():
                rec.async_task.cancel()
