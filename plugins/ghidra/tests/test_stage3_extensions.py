"""Stage 3 unit tests: MCP Tasks (SEP-2663), Events (SEP-3415), Skills (SEP-2640), & Subscriptions (SEP-2575)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets
import sys
import unittest
from pathlib import Path

import httpx

SERVER_DIR = Path(__file__).resolve().parent.parent / "servers" / "ghidra-mcp"
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from config import EXT_EVENTS, EXT_TASKS, PROTOCOL_VERSION, ServerConfig
from events import EventBus, sign_standard_webhook
from protocol import (
    EVENTS_CALLBACK_ENDPOINT_ERROR,
    EVENTS_NOT_FOUND,
    INVALID_PARAMS,
    META_SUBSCRIPTION_ID,
    MISSING_REQUIRED_CLIENT_CAPABILITY,
    MCPProtocolError,
    RequestContext,
    server_info_dict,
)
from skills import SkillRegistry
from subscriptions import SubscriptionHub
from tasks import TaskManager


def _ctx(
    method: str,
    params: dict,
    *,
    request_id=1,
    extensions: dict | None = None,
    headers_lower: dict | None = None,
) -> RequestContext:
    caps = {"extensions": extensions} if extensions is not None else {}
    return RequestContext(
        request_id=request_id,
        method=method,
        params=params,
        protocol_version=PROTOCOL_VERSION,
        client_capabilities=caps,
        headers_lower=headers_lower or {},
    )


class TestStage3Extensions(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.cfg = ServerConfig()
        self.sinfo = server_info_dict()

    # ------------------------------------------------------------------
    # Tasks (io.modelcontextprotocol/tasks, SEP-2663)
    # ------------------------------------------------------------------

    async def test_tasks_lifecycle_input_required_and_is_error_completed(self):
        tm = TaskManager(self.cfg)
        notifications = []

        async def on_upd(t):
            notifications.append(t)

        tm.set_notify_callback(on_upd)

        # Missing capability -> -32021
        with self.assertRaises(MCPProtocolError) as cm:
            await tm.handle_get(_ctx("tasks/get", {"taskId": "tsk_none"}), self.sinfo)
        self.assertEqual(cm.exception.code, MISSING_REQUIRED_CLIENT_CAPABILITY)
        self.assertIn(EXT_TASKS, cm.exception.data["requiredCapabilities"]["extensions"])

        # Task that requests mid-flight input and completes with CallToolResult(isError=True)
        async def runner(handle):
            resp = await handle.request_input(
                {"confirm": {"method": "elicitation/create", "params": {"mode": "form"}}},
                message="Need user choice",
            )
            return {
                "resultType": "complete",
                "isError": True,
                "content": [{"type": "text", "text": f"Got {resp['confirm']}"}],
            }

        ctx_tasks = _ctx("tools/call", {}, extensions={EXT_TASKS: {}})
        created = tm.create_task(
            ctx=ctx_tasks, tool_name="analyze_binary", runner=runner, server_info=self.sinfo
        )
        self.assertEqual(created["resultType"], "task")
        self.assertEqual(created["status"], "working")
        self.assertIn("ttlMs", created)
        self.assertIn("pollIntervalMs", created)
        tid = created["taskId"]

        # Wait until input_required
        for _ in range(50):
            snap = await tm.handle_get(
                _ctx("tasks/get", {"taskId": tid}, extensions={EXT_TASKS: {}}),
                self.sinfo,
            )
            if snap["status"] == "input_required":
                break
            await asyncio.sleep(0.01)
        self.assertEqual(snap["status"], "input_required")
        self.assertIn("confirm", snap["inputRequests"])

        # Supply input via tasks/update
        upd = await tm.handle_update(
            _ctx(
                "tasks/update",
                {"taskId": tid, "inputResponses": {"confirm": {"action": "accept"}}},
                extensions={EXT_TASKS: {}},
            ),
            self.sinfo,
        )
        self.assertEqual(upd["resultType"], "complete")

        # Wait until completed; per SEP-2663 isError=True MUST be status "completed" (NOT "failed")
        for _ in range(50):
            final = await tm.handle_get(
                _ctx("tasks/get", {"taskId": tid}, extensions={EXT_TASKS: {}}),
                self.sinfo,
            )
            if final["status"] == "completed":
                break
            await asyncio.sleep(0.01)
        self.assertEqual(final["status"], "completed")
        self.assertTrue(final["result"]["isError"])

    async def test_tasks_cooperative_cancel(self):
        tm = TaskManager(self.cfg)

        async def slow_runner(handle):
            await asyncio.sleep(10)
            return {"resultType": "complete", "content": []}

        created = tm.create_task(
            ctx=_ctx("tools/call", {}, extensions={EXT_TASKS: {}}),
            tool_name="emulate_function",
            runner=slow_runner,
            server_info=self.sinfo,
        )
        tid = created["taskId"]
        ack = await tm.handle_cancel(
            _ctx("tasks/cancel", {"taskId": tid}, extensions={EXT_TASKS: {}}),
            self.sinfo,
        )
        self.assertEqual(ack["resultType"], "complete")
        await asyncio.sleep(0.02)
        state = await tm.handle_get(
            _ctx("tasks/get", {"taskId": tid}, extensions={EXT_TASKS: {}}),
            self.sinfo,
        )
        self.assertEqual(state["status"], "cancelled")

    # ------------------------------------------------------------------
    # Events (io.modelcontextprotocol/events, SEP-3415)
    # ------------------------------------------------------------------

    async def test_events_list_poll_stream_and_webhooks(self):
        received_webhooks = []
        raw_secret = secrets.token_bytes(32)
        whsec = "whsec_" + base64.b64encode(raw_secret).decode("ascii")

        def webhook_handler(request: httpx.Request) -> httpx.Response:
            body = request.content
            wh_id = request.headers["webhook-id"]
            wh_ts = int(request.headers["webhook-timestamp"])
            wh_sig = request.headers["webhook-signature"]
            expected = sign_standard_webhook(raw_secret, wh_id, wh_ts, body)
            assert wh_sig == expected, f"Signature mismatch: {wh_sig} != {expected}"
            payload = json.loads(body.decode("utf-8"))
            received_webhooks.append((dict(request.headers), payload))
            if payload.get("type") == "verification":
                return httpx.Response(200, json={"challenge": payload["challenge"]})
            return httpx.Response(200, json={"ok": True})

        bus = EventBus(self.cfg, webhook_transport=httpx.MockTransport(webhook_handler))

        # 1. events/list
        listed = bus.handle_list(_ctx("events/list", {}), self.sinfo)
        names = {e["name"] for e in listed["events"]}
        self.assertIn("ghidra.analysis.completed", names)
        self.assertIn("ghidra.program.patched", names)

        # 2. Emit & poll with x-mcp-header validation
        await bus.emit("ghidra.analysis.completed", {"program_id": "p1/a.elf", "status": "success"})
        await bus.emit("ghidra.analysis.completed", {"program_id": "p2/b.elf", "status": "success"})

        polled = bus.handle_poll(
            _ctx(
                "events/poll",
                {"name": "ghidra.analysis.completed", "arguments": {"program_id": "p1/a.elf"}, "cursor": None},
                headers_lower={"mcp-param-program-id": "p1/a.elf"},
            ),
            self.sinfo,
        )
        self.assertEqual(len(polled["events"]), 1)
        self.assertEqual(polled["events"][0]["data"]["program_id"], "p1/a.elf")
        self.assertIsNotNone(polled["cursor"])

        # 3. events/stream replay + subscriptionId metadata
        async def not_disc():
            return False

        frames = []
        async for chunk in bus.handle_stream(
            _ctx(
                "events/stream",
                {"name": "ghidra.analysis.completed", "arguments": {}, "cursor": None, "heartbeatMs": 500},
                request_id="sub-42",
            ),
            self.sinfo,
            not_disc,
            max_duration_s=0.05,
        ):
            if chunk.startswith("data: "):
                frames.append(json.loads(chunk[6:]))
        self.assertEqual(frames[0]["method"], "notifications/events/active")
        self.assertEqual(frames[0]["params"]["_meta"][META_SUBSCRIPTION_ID], "sub-42")
        event_frames = [f for f in frames if f.get("method") == "notifications/events/event"]
        self.assertEqual(len(event_frames), 2)

        # 4. events/subscribe (https + verification challenge + HMAC delivery)
        sub_res = await bus.handle_subscribe(
            _ctx(
                "events/subscribe",
                {
                    "name": "ghidra.program.patched",
                    "arguments": {},
                    "delivery": {
                        "mode": "webhook",
                        "url": "https://receiver.example.com/hooks/ghidra",
                        "secret": whsec,
                    },
                },
            ),
            self.sinfo,
        )
        self.assertTrue(sub_res["id"].startswith("whsub_"))
        self.assertTrue(sub_res["deliveryStatus"]["active"])

        await bus.emit("ghidra.program.patched", {"program_id": "p1/a.elf", "address": "0x401000", "bytes": "9090"})
        await asyncio.sleep(0.05)
        self.assertGreaterEqual(len(received_webhooks), 2)
        self.assertEqual(received_webhooks[0][1]["type"], "verification")
        self.assertEqual(received_webhooks[1][1]["name"], "ghidra.program.patched")

        # 5. events/unsubscribe & unknown unsubscribe -> -32023
        unsub = bus.handle_unsubscribe(
            _ctx(
                "events/unsubscribe",
                {
                    "name": "ghidra.program.patched",
                    "arguments": {},
                    "delivery": {"url": "https://receiver.example.com/hooks/ghidra"},
                },
            ),
            self.sinfo,
        )
        self.assertEqual(unsub["resultType"], "complete")
        with self.assertRaises(MCPProtocolError) as cm_nf:
            bus.handle_unsubscribe(
                _ctx(
                    "events/unsubscribe",
                    {
                        "name": "ghidra.program.patched",
                        "arguments": {},
                        "delivery": {"url": "https://receiver.example.com/hooks/ghidra"},
                    },
                ),
                self.sinfo,
            )
        self.assertEqual(cm_nf.exception.code, EVENTS_NOT_FOUND)

        # 6. HTTP (non-HTTPS) webhook rejected -> -32027
        with self.assertRaises(MCPProtocolError) as cm_cb:
            await bus.handle_subscribe(
                _ctx(
                    "events/subscribe",
                    {
                        "name": "ghidra.program.patched",
                        "arguments": {},
                        "delivery": {"mode": "webhook", "url": "http://evil.example/hook", "secret": whsec},
                    },
                ),
                self.sinfo,
            )
        self.assertEqual(cm_cb.exception.code, EVENTS_CALLBACK_ENDPOINT_ERROR)

    # ------------------------------------------------------------------
    # Skills (io.modelcontextprotocol/skills, SEP-2640)
    # ------------------------------------------------------------------

    def test_skills_registry_manifests_and_directory_read(self):
        reg = SkillRegistry(self.cfg)
        listed = reg.handle_list(_ctx("skills/list", {}), self.sinfo)
        self.assertEqual(listed["resultType"], "complete")
        self.assertIn("ttlMs", listed)
        self.assertEqual(listed["cacheScope"], "public")

        skill_names = {s["frontmatter"]["name"] for s in listed["skills"]}
        self.assertEqual(
            skill_names,
            {
                "ghidra-scripting",
                "vulnerability-hunting",
                "malware-triage",
                "binary-patching-emulation",
            },
        )

        # Verify sha256 digests and sizes match exact raw bytes for every file
        for skill in listed["skills"]:
            got = reg.handle_get(_ctx("skills/get", {"uri": skill["uri"]}), self.sinfo)
            self.assertEqual(got["skill"]["uri"], skill["uri"])
            for res in skill["resources"]:
                content = reg.read_skill_resource(res["uri"])
                self.assertIsNotNone(content)
                raw = content["text"].encode("utf-8")
                self.assertEqual(len(raw), res["size"])
                self.assertEqual("sha256:" + hashlib.sha256(raw).hexdigest(), res["digest"])

        # Verify resources/directory/read & inode/directory
        root_dir = reg.handle_directory_read(
            _ctx("resources/directory/read", {"uri": "skill://ghidra-scripting"}),
            self.sinfo,
        )
        by_name = {r["name"]: r for r in root_dir["resources"]}
        self.assertEqual(by_name["SKILL.md"]["mimeType"], "text/markdown")
        self.assertEqual(by_name["references"]["mimeType"], "inode/directory")

        # Trailing slash MUST fail with -32602
        with self.assertRaises(MCPProtocolError) as cm:
            reg.handle_directory_read(
                _ctx("resources/directory/read", {"uri": "skill://ghidra-scripting/"}),
                self.sinfo,
            )
        self.assertEqual(cm.exception.code, INVALID_PARAMS)

    # ------------------------------------------------------------------
    # Subscriptions (subscriptions/listen, SEP-2575)
    # ------------------------------------------------------------------

    async def test_subscriptions_listen_ack_and_notifications(self):
        hub = SubscriptionHub(self.cfg)

        # taskIds without io.modelcontextprotocol/tasks -> -32021
        with self.assertRaises(MCPProtocolError) as cm:
            hub.validate_and_register(
                _ctx("subscriptions/listen", {"notifications": {"taskIds": ["tsk_1"]}})
            )
        self.assertEqual(cm.exception.code, MISSING_REQUIRED_CLIENT_CAPABILITY)

        slot, honored = hub.validate_and_register(
            _ctx(
                "subscriptions/listen",
                {
                    "notifications": {
                        "resourceSubscriptions": ["ghidra://p/b/overview"],
                        "taskIds": ["tsk_1"],
                        "eventsListChanged": True,
                    }
                },
                request_id=99,
                extensions={EXT_TASKS: {}, EXT_EVENTS: {}},
            )
        )
        self.assertEqual(honored["taskIds"], ["tsk_1"])

        async def _producer():
            await asyncio.sleep(0.01)
            await hub.notify_resources_updated("ghidra://p/b/overview")
            await hub.notify_task_status({"taskId": "tsk_1", "status": "completed"})

        prod = asyncio.create_task(_producer())

        async def not_disc():
            return False

        msgs = []
        async for chunk in hub.stream(slot, honored, self.sinfo, not_disc, max_duration_s=0.06):
            if chunk.startswith("data: "):
                msgs.append(json.loads(chunk[6:]))
        await prod

        self.assertEqual(msgs[0]["method"], "notifications/subscriptions/acknowledged")
        self.assertEqual(msgs[0]["params"]["_meta"][META_SUBSCRIPTION_ID], 99)
        methods = [m.get("method") for m in msgs]
        self.assertIn("notifications/resources/updated", methods)
        self.assertIn("notifications/tasks", methods)
        # Graceful completion frame
        self.assertEqual(msgs[-1]["id"], 99)
        self.assertEqual(msgs[-1]["result"]["resultType"], "complete")


if __name__ == "__main__":
    unittest.main()
