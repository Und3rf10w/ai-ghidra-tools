"""Stage 2 unit tests: OAuth 2.1 Resource Server (RFC 9728/8707/step-up) & SEP-2127 Server Card."""

from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parent.parent / "servers" / "ghidra-mcp"
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from auth import (
    AuthChallengeError,
    OAuthResourceServer,
    mint_hs256_jwt,
    validate_origin,
)
from config import (
    EXT_EVENTS,
    SCOPE_ADMIN,
    SCOPE_ANALYZE,
    SCOPE_READ,
    SCOPE_WRITE,
    ServerConfig,
)
from server_card import (
    SERVER_CARD_CORS_HEADERS,
    SERVER_CARD_MEDIA_TYPE,
    SERVER_CARD_SCHEMA_URL,
    build_ai_catalog,
    build_server_card,
    serialize_server_card,
)


def _assert_no_null_or_float(obj):
    if isinstance(obj, dict):
        for v in obj.values():
            _assert_no_null_or_float(v)
    elif isinstance(obj, list):
        for v in obj:
            _assert_no_null_or_float(v)
    else:
        assert obj is not None, "SEP-2127 extensionsInfo forbids null"
        assert not isinstance(obj, float), "SEP-2127 extensionsInfo forbids float"


class TestStage2AuthAndServerCard(unittest.IsolatedAsyncioTestCase):
    def test_origin_validation_dns_rebinding_protection(self):
        cfg = ServerConfig()
        self.assertTrue(validate_origin(None, cfg))
        self.assertTrue(validate_origin("http://127.0.0.1:8765", cfg))
        self.assertTrue(validate_origin("http://localhost:3000", cfg))
        self.assertFalse(validate_origin("https://evil.example.com", cfg))
        self.assertFalse(validate_origin("javascript:alert(1)", cfg))

        strict_cfg = ServerConfig(allowed_origins=["https://app.trusted.example"])
        self.assertTrue(validate_origin("https://app.trusted.example", strict_cfg))
        self.assertFalse(validate_origin("http://localhost:3000", strict_cfg))

    async def test_oauth_401_and_403_step_up_and_audience_binding(self):
        cfg = ServerConfig(
            auth_mode="bearer",
            jwt_secret="super-secret-jwt-key-for-tests",
            authorization_servers=["https://auth.example.com"],
            public_base_url="https://mcp.example.com",
        )
        rs = OAuthResourceServer(cfg)

        # 1. Missing token -> 401 with resource_metadata
        with self.assertRaises(AuthChallengeError) as cm:
            await rs.authenticate(None)
        self.assertEqual(cm.exception.status_code, 401)
        self.assertIn("resource_metadata=", cm.exception.www_authenticate)
        self.assertIn("/.well-known/oauth-protected-resource/mcp", cm.exception.www_authenticate)

        # 2. Wrong audience (RFC 8707) -> rejected with 401
        wrong_aud_tok = mint_hs256_jwt(
            cfg.jwt_secret,
            sub="alice",
            aud="https://other-server.example.com/mcp",
            scopes=[SCOPE_READ],
            iss="https://auth.example.com",
        )
        with self.assertRaises(AuthChallengeError) as cm2:
            await rs.authenticate(f"Bearer {wrong_aud_tok}")
        self.assertEqual(cm2.exception.status_code, 401)

        # 3. Valid read token -> passes auth, fails write scope with 403 insufficient_scope
        read_tok = mint_hs256_jwt(
            cfg.jwt_secret,
            sub="alice",
            aud="https://mcp.example.com/mcp",
            scopes=[SCOPE_READ],
            iss="https://auth.example.com",
        )
        principal = await rs.authenticate(f"Bearer {read_tok}")
        self.assertIsNotNone(principal)
        self.assertEqual(principal.subject, "alice")
        rs.require_scopes(principal, [SCOPE_READ])

        with self.assertRaises(AuthChallengeError) as cm3:
            rs.require_scopes(principal, [SCOPE_WRITE], operation="patch_bytes")
        self.assertEqual(cm3.exception.status_code, 403)
        self.assertIn('error="insufficient_scope"', cm3.exception.www_authenticate)
        self.assertIn('scope="ghidra:write"', cm3.exception.www_authenticate)

        # 4. Scope hierarchy: ghidra:admin implies read/analyze/write/events
        admin_tok = mint_hs256_jwt(
            cfg.jwt_secret,
            sub="root",
            aud="https://mcp.example.com/mcp",
            scopes=[SCOPE_ADMIN],
            iss="https://auth.example.com",
        )
        admin_p = await rs.authenticate(f"Bearer {admin_tok}")
        rs.require_scopes(admin_p, [SCOPE_READ, SCOPE_ANALYZE, SCOPE_WRITE])

    def test_protected_resource_and_dev_as_metadata(self):
        cfg = ServerConfig(
            auth_mode="bearer",
            authorization_servers=["https://auth.example.com"],
            public_base_url="https://mcp.example.com",
            enable_dev_oauth_metadata=True,
        )
        rs = OAuthResourceServer(cfg)
        prm = rs.protected_resource_metadata()
        self.assertEqual(prm["resource"], "https://mcp.example.com/mcp")
        self.assertEqual(prm["authorization_servers"], ["https://auth.example.com"])
        self.assertNotIn("offline_access", prm["scopes_supported"])

        asm = rs.dev_authorization_server_metadata()
        self.assertIn("S256", asm["code_challenge_methods_supported"])
        self.assertTrue(asm["authorization_response_iss_parameter_supported"])
        self.assertTrue(asm["client_id_metadata_document_supported"])
        self.assertIn(
            "urn:ietf:params:oauth:grant-profile:id-jag",
            asm["authorization_grant_profiles_supported"],
        )
        self.assertIn("private_key_jwt", asm["token_endpoint_auth_methods_supported"])

    def test_server_card_sep_2127_schema_compliance(self):
        cfg = ServerConfig(public_base_url="https://ghidra.example.com")
        card = build_server_card(cfg)

        self.assertEqual(card["$schema"], SERVER_CARD_SCHEMA_URL)
        self.assertRegex(card["name"], r"^[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+$")
        self.assertLessEqual(len(card["description"]), 100)
        self.assertGreaterEqual(len(card["description"]), 1)

        # SEP-2127 explicitly omits runtime capabilities & primitives
        for forbidden in ("capabilities", "tools", "resources", "prompts", "authentication", "serverInfo"):
            self.assertNotIn(forbidden, card)

        remote = card["remotes"][0]
        self.assertEqual(remote["type"], "streamable-http")
        self.assertEqual(remote["url"], "https://ghidra.example.com/mcp")
        self.assertIn("2026-07-28", remote["supportedProtocolVersions"])
        self.assertIn(EXT_EVENTS, remote["extensionsInfo"])
        _assert_no_null_or_float(remote["extensionsInfo"])

        body, etag = serialize_server_card(cfg)
        self.assertTrue(etag.startswith('"') and etag.endswith('"'))
        self.assertEqual(json.loads(body.decode("utf-8"))["name"], card["name"])

        catalog = build_ai_catalog(cfg)
        self.assertEqual(catalog["entries"][0]["type"], SERVER_CARD_MEDIA_TYPE)
        self.assertEqual(
            catalog["entries"][0]["url"],
            "https://ghidra.example.com/mcp/server-card",
        )
        self.assertEqual(SERVER_CARD_CORS_HEADERS["Access-Control-Expose-Headers"], "ETag")


if __name__ == "__main__":
    unittest.main()
