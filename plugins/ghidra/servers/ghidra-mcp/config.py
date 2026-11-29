"""
Configuration for the Ghidra MCP Server (2026-07-28 Streamable HTTP).
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional


PROTOCOL_VERSION = "2026-07-28"
SUPPORTED_VERSIONS = [PROTOCOL_VERSION]

SERVER_NAME = "ghidra-mcp"
SERVER_CARD_NAME = "io.github.und3rf10w/ghidra-mcp"
SERVER_VERSION = "2.0.0"
SERVER_TITLE = "Ghidra Reverse Engineering MCP Server"
SERVER_DESCRIPTION = (
    "Binary analysis, decompilation, CFG, emulation, and patching via Ghidra."
)

# Official MCP extension identifiers
EXT_UI = "io.modelcontextprotocol/ui"
EXT_TASKS = "io.modelcontextprotocol/tasks"
EXT_SKILLS = "io.modelcontextprotocol/skills"
EXT_EVENTS = "io.modelcontextprotocol/events"
EXT_OAUTH_CLIENT_CREDENTIALS = "io.modelcontextprotocol/oauth-client-credentials"
EXT_ENTERPRISE_AUTH = "io.modelcontextprotocol/enterprise-managed-authorization"

# Supported OAuth scopes (in hierarchy order)
SCOPE_READ = "ghidra:read"
SCOPE_ANALYZE = "ghidra:analyze"
SCOPE_WRITE = "ghidra:write"
SCOPE_EVENTS = "ghidra:events"
SCOPE_ADMIN = "ghidra:admin"

ALL_SCOPES = [SCOPE_READ, SCOPE_ANALYZE, SCOPE_WRITE, SCOPE_EVENTS]


def _split_csv(value: Optional[str]) -> List[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def _parse_static_tokens(raw: Optional[str]) -> Dict[str, Dict[str, object]]:
    """
    Parse GHIDRA_MCP_TOKENS env var.

    Format: "token1=sub1:scope1+scope2,token2=sub2:ghidra:admin"
    """
    tokens: Dict[str, Dict[str, object]] = {}
    if not raw:
        return tokens
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry or "=" not in entry:
            continue
        token, spec = entry.split("=", 1)
        token = token.strip()
        if not token:
            continue
        if ":" in spec:
            sub, scopes_str = spec.split(":", 1)
            scopes = [s.strip() for s in scopes_str.split("+") if s.strip()]
        else:
            sub = spec.strip() or "local-user"
            scopes = list(ALL_SCOPES)
        tokens[token] = {"sub": sub.strip() or "local-user", "scopes": scopes}
    return tokens


@dataclass
class ServerConfig:
    """Runtime configuration for Ghidra MCP Server."""

    host: str = "127.0.0.1"
    port: int = 8765
    mcp_path: str = "/mcp"
    public_base_url: Optional[str] = None

    # Origin allowlist for DNS rebinding protection.
    # Empty list defaults to localhost/127.0.0.1/[::1] origins.
    allowed_origins: List[str] = field(default_factory=list)

    # Authorization settings
    # Modes:
    #   "none"   - unauthenticated local development (default when bound to 127.0.0.1)
    #   "bearer" - enforce OAuth 2.1 Bearer tokens & scopes (401/403 + RFC 9728)
    auth_mode: str = "none"
    authorization_servers: List[str] = field(default_factory=list)
    jwt_secret: Optional[str] = None
    jwt_algorithms: List[str] = field(default_factory=lambda: ["HS256"])
    jwks_url: Optional[str] = None
    introspection_url: Optional[str] = None
    introspection_client_id: Optional[str] = None
    introspection_client_secret: Optional[str] = None
    static_tokens: Dict[str, Dict[str, object]] = field(default_factory=dict)
    enable_dev_oauth_metadata: bool = False

    # HMAC secret for MRTR requestState integrity protection
    state_secret: bytes = field(default_factory=lambda: secrets.token_bytes(32))

    # Ghidra paths
    ghidra_install: Optional[str] = None
    ghidra_workspace: Optional[str] = None
    plugin_root: Path = field(
        default_factory=lambda: Path(__file__).resolve().parent.parent.parent
    )

    # Limits & caching
    default_ttl_ms: int = 60_000
    discover_ttl_ms: int = 3_600_000
    task_default_ttl_ms: int = 3_600_000
    task_poll_interval_ms: int = 2_000
    event_buffer_size: int = 1_000
    max_webhooks_per_event: int = 32
    sse_keepalive_seconds: float = 15.0
    allow_insecure_local_webhooks: bool = False

    # Optional repository metadata for Server Card
    website_url: str = "https://github.com/und3rf10w/ai-ghidra-tools"
    repository_url: str = "https://github.com/und3rf10w/ai-ghidra-tools"
    repository_source: str = "github"

    @property
    def canonical_base_url(self) -> str:
        if self.public_base_url:
            return self.public_base_url.rstrip("/")
        return f"http://{self.host}:{self.port}"

    @property
    def canonical_mcp_url(self) -> str:
        path = self.mcp_path if self.mcp_path.startswith("/") else f"/{self.mcp_path}"
        return f"{self.canonical_base_url}{path}"

    @property
    def server_card_url(self) -> str:
        return f"{self.canonical_mcp_url}/server-card"

    @property
    def protected_resource_metadata_url(self) -> str:
        path = self.mcp_path.lstrip("/")
        if path:
            return f"{self.canonical_base_url}/.well-known/oauth-protected-resource/{path}"
        return f"{self.canonical_base_url}/.well-known/oauth-protected-resource"

    @property
    def effective_authorization_servers(self) -> List[str]:
        if self.authorization_servers:
            return list(self.authorization_servers)
        return [self.canonical_base_url]

    @property
    def skills_dir(self) -> Path:
        return self.plugin_root / "skills"

    @classmethod
    def from_env(cls) -> "ServerConfig":
        state_secret_raw = os.environ.get("GHIDRA_MCP_STATE_SECRET")
        state_secret = (
            state_secret_raw.encode("utf-8")
            if state_secret_raw
            else secrets.token_bytes(32)
        )
        return cls(
            host=os.environ.get("GHIDRA_MCP_HOST", "127.0.0.1"),
            port=int(os.environ.get("GHIDRA_MCP_PORT", "8765")),
            mcp_path=os.environ.get("GHIDRA_MCP_PATH", "/mcp"),
            public_base_url=os.environ.get("GHIDRA_MCP_PUBLIC_URL"),
            allowed_origins=_split_csv(os.environ.get("GHIDRA_MCP_ALLOWED_ORIGINS")),
            auth_mode=os.environ.get("GHIDRA_MCP_AUTH_MODE", "none").lower(),
            authorization_servers=_split_csv(
                os.environ.get("GHIDRA_MCP_AUTH_SERVERS")
            ),
            jwt_secret=os.environ.get("GHIDRA_MCP_JWT_SECRET"),
            jwt_algorithms=_split_csv(os.environ.get("GHIDRA_MCP_JWT_ALGS")) or ["HS256"],
            jwks_url=os.environ.get("GHIDRA_MCP_JWKS_URL"),
            introspection_url=os.environ.get("GHIDRA_MCP_INTROSPECTION_URL"),
            introspection_client_id=os.environ.get("GHIDRA_MCP_INTROSPECTION_CLIENT_ID"),
            introspection_client_secret=os.environ.get(
                "GHIDRA_MCP_INTROSPECTION_CLIENT_SECRET"
            ),
            static_tokens=_parse_static_tokens(os.environ.get("GHIDRA_MCP_TOKENS")),
            enable_dev_oauth_metadata=(
                os.environ.get("GHIDRA_MCP_DEV_OAUTH_METADATA", "false").lower()
                in ("1", "true", "yes")
            ),
            state_secret=state_secret,
            ghidra_install=os.environ.get("GHIDRA_INSTALL"),
            ghidra_workspace=os.environ.get("GHIDRA_WORKSPACE"),
            allow_insecure_local_webhooks=(
                os.environ.get("GHIDRA_MCP_ALLOW_LOCAL_WEBHOOKS", "false").lower()
                in ("1", "true", "yes")
            ),
        )
