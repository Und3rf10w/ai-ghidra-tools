"""
MCP Server Card (SEP-2127 / modelcontextprotocol/ext-server-card) &
Domain-Level AI Catalog (/.well-known/ai-catalog.json).

Strict SEP-2127 compliance:
- Served at <streamable-http-url>/server-card (e.g. GET /mcp/server-card)
- Content-Type: application/mcp-server-card+json
- ETag + If-None-Match -> 304 Not Modified + Cache-Control: public, max-age=3600
- Required CORS headers:
    Access-Control-Allow-Origin: *
    Access-Control-Allow-Methods: GET
    Access-Control-Allow-Headers: Content-Type, If-None-Match
    Access-Control-Expose-Headers: ETag
- Exact Draft 2020-12 schema:
    $schema = https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json
    name (3..200 chars, namespace/name), version, description (<=100 chars),
    title, websiteUrl, repository, remotes[].
- Explicitly omits runtime capabilities, tools, resources, prompts, authentication.
- remotes[].extensionsInfo values strictly contain JSONObject/array/string/int/bool
  (no null or floats per schema.json).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Optional, Tuple

from config import (
    EXT_EVENTS,
    EXT_SKILLS,
    EXT_TASKS,
    EXT_UI,
    SERVER_CARD_NAME,
    SERVER_DESCRIPTION,
    SERVER_TITLE,
    SERVER_VERSION,
    SUPPORTED_VERSIONS,
    ServerConfig,
)


SERVER_CARD_SCHEMA_URL = (
    "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json"
)
SERVER_CARD_MEDIA_TYPE = "application/mcp-server-card+json"
AI_CATALOG_MEDIA_TYPE = "application/ai-catalog+json"

SERVER_CARD_CORS_HEADERS: Dict[str, str] = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET",
    "Access-Control-Allow-Headers": "Content-Type, If-None-Match",
    "Access-Control-Expose-Headers": "ETag",
}


def build_server_card(
    config: ServerConfig,
    *,
    request_base_url: Optional[str] = None,
) -> Dict[str, Any]:
    """Build the SEP-2127 ServerCard JSON document."""
    base = (request_base_url or config.canonical_base_url).rstrip("/")
    path = config.mcp_path if config.mcp_path.startswith("/") else f"/{config.mcp_path}"
    remote_url = f"{base}{path}"

    # Description MUST be 1..100 characters per SEP-2127 schema.json
    desc = SERVER_DESCRIPTION[:100]

    remote: Dict[str, Any] = {
        "type": "streamable-http",
        "url": remote_url,
        "supportedProtocolVersions": list(SUPPORTED_VERSIONS),
        "extensionsInfo": {
            EXT_UI: {
                "mimeTypes": ["text/html;profile=mcp-app"],
                "views": 3,
            },
            EXT_TASKS: {
                "longRunningTools": [
                    "analyze_binary",
                    "emulate_function",
                    "search_binary",
                ]
            },
            EXT_SKILLS: {
                "directoryRead": True,
                "scheme": "skill",
            },
            EXT_EVENTS: {
                "deliveryModes": ["poll", "push", "webhook"],
                "webhooks": {
                    "signatureVersion": "v1",
                    "maxPayloadBytes": 262144,
                },
            },
        },
    }

    card: Dict[str, Any] = {
        "$schema": SERVER_CARD_SCHEMA_URL,
        "name": SERVER_CARD_NAME,
        "version": SERVER_VERSION,
        "title": SERVER_TITLE[:100],
        "description": desc,
        "websiteUrl": config.website_url,
        "repository": {
            "source": config.repository_source,
            "url": config.repository_url,
        },
        "remotes": [remote],
    }
    return card


def serialize_server_card(
    config: ServerConfig,
    *,
    request_base_url: Optional[str] = None,
) -> Tuple[bytes, str]:
    """Return (serialized_utf8_bytes, strong_etag)."""
    card = build_server_card(config, request_base_url=request_base_url)
    body = json.dumps(card, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(body).hexdigest()[:24]
    etag = f'"{digest}"'
    return body, etag


def build_ai_catalog(
    config: ServerConfig,
    *,
    request_base_url: Optional[str] = None,
) -> Dict[str, Any]:
    """Build domain-level /.well-known/ai-catalog.json linking to /mcp/server-card."""
    base = (request_base_url or config.canonical_base_url).rstrip("/")
    path = config.mcp_path if config.mcp_path.startswith("/") else f"/{config.mcp_path}"
    card_url = f"{base}{path}/server-card"
    return {
        "entries": [
            {
                "identifier": "urn:air:und3rf10w:ghidra:ghidra-mcp",
                "type": SERVER_CARD_MEDIA_TYPE,
                "url": card_url,
            }
        ]
    }
