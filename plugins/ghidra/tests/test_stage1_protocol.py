"""Stage 1 unit tests: MCP 2026-07-28 protocol primitives, headers, cursors, MRTR state, and GhidraBridge."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parent.parent / "servers" / "ghidra-mcp"
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from config import PROTOCOL_VERSION, ServerConfig
from ghidra_bridge import GhidraBridge, make_program_id, parse_program_id
from protocol import (
    HEADER_MISMATCH,
    INVALID_PARAMS,
    META_CLIENT_CAPABILITIES,
    META_LOG_LEVEL,
    META_PROTOCOL_VERSION,
    UNSUPPORTED_PROTOCOL_VERSION,
    MCPProtocolError,
    complete_result,
    compute_request_digest,
    decode_cursor,
    decode_mcp_header_value,
    encode_cursor,
    encode_mcp_header_value,
    paginate_items,
    sign_request_state,
    validate_request_envelope,
    validate_x_mcp_param_headers,
    verify_request_state,
)


def _valid_meta(**overrides):
    meta = {
        META_PROTOCOL_VERSION: PROTOCOL_VERSION,
        META_CLIENT_CAPABILITIES: {},
    }
    meta.update(overrides)
    return meta


class TestStage1Protocol(unittest.TestCase):
    def test_valid_discover_envelope(self):
        body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": {"_meta": _valid_meta()},
        }
        headers = {
            "mcp-protocol-version": PROTOCOL_VERSION,
            "mcp-method": "server/discover",
            "accept": "application/json, text/event-stream",
        }
        ctx = validate_request_envelope(body, headers)
        self.assertEqual(ctx.method, "server/discover")
        self.assertEqual(ctx.protocol_version, PROTOCOL_VERSION)
        self.assertTrue(ctx.accepts_json)
        self.assertTrue(ctx.accepts_sse)

    def test_unsupported_protocol_version_returns_32022(self):
        body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": {"_meta": _valid_meta(**{META_PROTOCOL_VERSION: "2025-11-25"})},
        }
        headers = {
            "mcp-protocol-version": "2025-11-25",
            "mcp-method": "server/discover",
        }
        with self.assertRaises(MCPProtocolError) as cm:
            validate_request_envelope(body, headers)
        self.assertEqual(cm.exception.code, UNSUPPORTED_PROTOCOL_VERSION)
        self.assertEqual(cm.exception.http_status, 400)
        self.assertEqual(cm.exception.data["requested"], "2025-11-25")

    def test_header_mismatch_returns_32020(self):
        body = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "inspect_code", "_meta": _valid_meta()},
        }
        headers = {
            "mcp-protocol-version": PROTOCOL_VERSION,
            "mcp-method": "tools/call",
            "mcp-name": "wrong_tool",
        }
        with self.assertRaises(MCPProtocolError) as cm:
            validate_request_envelope(body, headers)
        self.assertEqual(cm.exception.code, HEADER_MISMATCH)
        self.assertEqual(cm.exception.http_status, 400)

    def test_base64_header_encoding_roundtrip(self):
        samples = [
            "plain_ascii",
            " leading space",
            "unicode-π-函数",
            "=?base64?already_sentinel?=",
        ]
        for s in samples:
            encoded = encode_mcp_header_value(s)
            self.assertEqual(decode_mcp_header_value(encoded), s)

    def test_x_mcp_param_header_validation(self):
        schema = {
            "type": "object",
            "properties": {
                "program_id": {"type": "string", "x-mcp-header": "Program-Id"},
                "depth": {"type": "integer", "x-mcp-header": "Depth"},
                "force": {"type": "boolean", "x-mcp-header": "Force"},
            },
        }
        # Exact match (including 2.0 == 2 numerical comparison for integers)
        validate_x_mcp_param_headers(
            {
                "mcp-param-program-id": "proj/bin",
                "mcp-param-depth": "2",
                "mcp-param-force": "true",
            },
            {"program_id": "proj/bin", "depth": 2.0, "force": True},
            schema,
        )
        # Missing required param header raises -32020
        with self.assertRaises(MCPProtocolError) as cm:
            validate_x_mcp_param_headers({}, {"program_id": "proj/bin"}, schema)
        self.assertEqual(cm.exception.code, HEADER_MISMATCH)

        # Absent/null arg MUST omit header
        with self.assertRaises(MCPProtocolError) as cm:
            validate_x_mcp_param_headers(
                {"mcp-param-program-id": "proj/bin"}, {"program_id": None}, schema
            )
        self.assertEqual(cm.exception.code, HEADER_MISMATCH)

    def test_invalid_log_level_rejected(self):
        body = {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "server/discover",
            "params": {"_meta": _valid_meta(**{META_LOG_LEVEL: "verbose"})},
        }
        headers = {
            "mcp-protocol-version": PROTOCOL_VERSION,
            "mcp-method": "server/discover",
        }
        with self.assertRaises(MCPProtocolError) as cm:
            validate_request_envelope(body, headers)
        self.assertEqual(cm.exception.code, INVALID_PARAMS)

    def test_pagination_cursors(self):
        items = list(range(12))
        page1, c1 = paginate_items(items, None, page_size=5)
        self.assertEqual(page1, [0, 1, 2, 3, 4])
        self.assertIsNotNone(c1)
        page2, c2 = paginate_items(items, c1, page_size=5)
        self.assertEqual(page2, [5, 6, 7, 8, 9])
        page3, c3 = paginate_items(items, c2, page_size=5)
        self.assertEqual(page3, [10, 11])
        self.assertIsNone(c3)
        self.assertEqual(decode_cursor(encode_cursor(7)), 7)
        with self.assertRaises(MCPProtocolError):
            decode_cursor("not-a-valid-cursor")
        with self.assertRaises(MCPProtocolError):
            decode_cursor("")

    def test_mrtr_hmac_request_state_integrity(self):
        secret = b"unit-test-secret-key-32-bytes-!!"
        dig = compute_request_digest("tools/call", "patch_bytes", {"address": "0x401000"})
        tok = sign_request_state(
            secret, payload={"step": 1}, principal="alice", request_digest=dig
        )
        verified = verify_request_state(secret, tok, principal="alice", request_digest=dig)
        self.assertEqual(verified, {"step": 1})

        # Tampered principal rejected
        with self.assertRaises(MCPProtocolError):
            verify_request_state(secret, tok, principal="bob", request_digest=dig)

        # Tampered digest rejected
        other_dig = compute_request_digest("tools/call", "patch_bytes", {"address": "0x402000"})
        with self.assertRaises(MCPProtocolError):
            verify_request_state(secret, tok, principal="alice", request_digest=other_dig)

        # Tampered signature rejected
        with self.assertRaises(MCPProtocolError):
            verify_request_state(secret, tok[:-2] + "AA", principal="alice", request_digest=dig)

    def test_cacheable_complete_result(self):
        res = complete_result(
            {"tools": []},
            server_info={"name": "ghidra-mcp", "version": "2.0.0"},
            ttl_ms=60000,
            cache_scope="public",
        )
        self.assertEqual(res["resultType"], "complete")
        self.assertEqual(res["ttlMs"], 60000)
        self.assertEqual(res["cacheScope"], "public")
        self.assertIn("io.modelcontextprotocol/serverInfo", res["_meta"])

    def test_stateless_program_id_and_bridge_cache(self):
        pid = make_program_id("claude_abcd", "ls")
        self.assertEqual(pid, "claude_abcd/ls")
        self.assertEqual(parse_program_id(pid), ("claude_abcd", "ls"))
        with self.assertRaises(ValueError):
            parse_program_id("missing_slash")

        with tempfile.TemporaryDirectory() as tmp:
            bridge = GhidraBridge(ghidra_install=tmp, workspace=tmp, require_install=False)
            bridge._save_program_metadata(
                "proj1",
                "sample.elf",
                {"language": "x86:LE:64:default", "function_count": 42},
            )
            cached = bridge.list_cached_projects()
            self.assertEqual(len(cached), 1)
            self.assertEqual(cached[0]["program_id"], "proj1/sample.elf")
            self.assertEqual(cached[0]["function_count"], 42)


if __name__ == "__main__":
    unittest.main()
