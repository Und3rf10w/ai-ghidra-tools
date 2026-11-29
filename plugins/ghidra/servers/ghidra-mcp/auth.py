"""
MCP 2026-07-28 Authorization (OAuth 2.1 Resource Server + RFC 9728 Protected
Resource Metadata + RFC 8707 audience/resource validation + step-up scope
challenges + Enterprise Managed Authorization & OAuth Client Credentials support).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

from config import (
    ALL_SCOPES,
    SCOPE_ADMIN,
    SCOPE_ANALYZE,
    SCOPE_EVENTS,
    SCOPE_READ,
    SCOPE_WRITE,
    SERVER_TITLE,
    ServerConfig,
)


# Scope hierarchy: higher scopes imply lower scopes (per MCP 2026-07-28 auth spec)
SCOPE_IMPLIED: Dict[str, FrozenSet[str]] = {
    SCOPE_ADMIN: frozenset({SCOPE_ADMIN, SCOPE_WRITE, SCOPE_ANALYZE, SCOPE_READ, SCOPE_EVENTS}),
    SCOPE_WRITE: frozenset({SCOPE_WRITE, SCOPE_ANALYZE, SCOPE_READ}),
    SCOPE_ANALYZE: frozenset({SCOPE_ANALYZE, SCOPE_READ}),
    SCOPE_EVENTS: frozenset({SCOPE_EVENTS, SCOPE_READ}),
    SCOPE_READ: frozenset({SCOPE_READ}),
}


@dataclass(frozen=True)
class AuthPrincipal:
    """Verified OAuth 2.1 caller identity & effective scopes."""

    subject: str
    scopes: FrozenSet[str]
    audience: Optional[str] = None
    issuer: Optional[str] = None
    claims: Dict[str, Any] = field(default_factory=dict)

    def has_scopes(self, required: Iterable[str]) -> bool:
        effective: set[str] = set()
        for scope in self.scopes:
            effective.update(SCOPE_IMPLIED.get(scope, {scope}))
        return all(req in effective for req in required)


class AuthChallengeError(Exception):
    """Raised when an HTTP 401 or 403 WWW-Authenticate challenge must be returned."""

    def __init__(
        self,
        status_code: int,
        www_authenticate: str,
        detail: str,
    ):
        super().__init__(detail)
        self.status_code = status_code
        self.www_authenticate = www_authenticate
        self.detail = detail


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def mint_hs256_jwt(
    secret: str,
    *,
    sub: str,
    aud: str,
    scopes: Iterable[str],
    iss: str,
    expires_in: int = 3600,
    extra_claims: Optional[Dict[str, Any]] = None,
) -> str:
    """Helper to mint an HS256 JWT (used by tests and local dev setups)."""
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload: Dict[str, Any] = {
        "iss": iss,
        "sub": sub,
        "aud": aud,
        "scope": " ".join(scopes),
        "iat": now,
        "exp": now + expires_in,
    }
    if extra_claims:
        payload.update(extra_claims)
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def normalize_resource_uri(uri: str) -> str:
    """Normalize canonical MCP resource URI per RFC 8707 / MCP 2026-07-28."""
    parsed = urlparse(uri)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path.rstrip("/")
    return f"{scheme}://{netloc}{path}"


def validate_origin(origin: Optional[str], config: ServerConfig) -> bool:
    """
    Validate HTTP Origin header to prevent DNS rebinding (MCP 2026-07-28).
    If Origin is absent (non-browser CLI/SDK client), allow.
    If Origin is present, MUST match allowed_origins or loopback when bound locally.
    """
    if not origin:
        return True
    parsed = urlparse(origin)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False

    if config.allowed_origins:
        return origin.rstrip("/") in {o.rstrip("/") for o in config.allowed_origins}

    # Default local-safe allowlist: localhost / 127.0.0.1 / ::1
    host = parsed.hostname.lower()
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    if config.public_base_url:
        pub = urlparse(config.public_base_url)
        if pub.scheme == parsed.scheme and pub.netloc.lower() == parsed.netloc.lower():
            return True
    return False


class OAuthResourceServer:
    """
    OAuth 2.1 Resource Server implementing MCP 2026-07-28 authorization:
    - RFC 9728 Protected Resource Metadata (/.well-known/oauth-protected-resource[/{path}])
    - WWW-Authenticate challenges for 401 and 403 insufficient_scope step-up
    - RFC 8707 audience / resource indicator validation (rejects wrong-audience tokens)
    - Supports HS256 JWT, PyJWT/JWKS (if installed), OAuth 2.0 token introspection,
      and static dev tokens (never forwards tokens upstream).
    """

    def __init__(self, config: ServerConfig):
        self.config = config
        self._jwks_cache: Optional[Tuple[float, Dict[str, Any]]] = None

    def protected_resource_metadata(self, request_base_url: Optional[str] = None) -> Dict[str, Any]:
        """Return RFC 9728 Protected Resource Metadata document."""
        base = (request_base_url or self.config.canonical_base_url).rstrip("/")
        path = self.config.mcp_path if self.config.mcp_path.startswith("/") else f"/{self.config.mcp_path}"
        resource = normalize_resource_uri(f"{base}{path}")
        return {
            "resource": resource,
            "resource_name": SERVER_TITLE,
            "authorization_servers": self.config.effective_authorization_servers,
            "scopes_supported": list(ALL_SCOPES),
            "bearer_methods_supported": ["header"],
            "resource_documentation": self.config.website_url,
        }

    def dev_authorization_server_metadata(self, request_base_url: Optional[str] = None) -> Dict[str, Any]:
        """
        Optional RFC 8414 Authorization Server Metadata for local dev/testing,
        advertising PKCE S256, RFC 9207 iss, CIMD, OAuth Client Credentials
        (SEP-1046), and Enterprise Managed Authorization ID-JAG (SEP-990).
        """
        issuer = (request_base_url or self.config.canonical_base_url).rstrip("/")
        return {
            "issuer": issuer,
            "authorization_endpoint": f"{issuer}/oauth/authorize",
            "token_endpoint": f"{issuer}/oauth/token",
            "jwks_uri": f"{issuer}/.well-known/jwks.json",
            "response_types_supported": ["code"],
            "grant_types_supported": [
                "authorization_code",
                "refresh_token",
                "client_credentials",
                "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ],
            "authorization_grant_profiles_supported": [
                "urn:ietf:params:oauth:grant-profile:id-jag"
            ],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": [
                "private_key_jwt",
                "client_secret_basic",
                "none",
            ],
            "token_endpoint_auth_signing_alg_values_supported": ["RS256", "ES256"],
            "authorization_response_iss_parameter_supported": True,
            "client_id_metadata_document_supported": True,
            "scopes_supported": list(ALL_SCOPES),
        }

    def _resource_metadata_url(self, request_base_url: Optional[str]) -> str:
        base = (request_base_url or self.config.canonical_base_url).rstrip("/")
        path = self.config.mcp_path.lstrip("/")
        if path:
            return f"{base}/.well-known/oauth-protected-resource/{path}"
        return f"{base}/.well-known/oauth-protected-resource"

    def build_www_authenticate(
        self,
        *,
        request_base_url: Optional[str] = None,
        scopes: Optional[Iterable[str]] = None,
        error: Optional[str] = None,
        error_description: Optional[str] = None,
    ) -> str:
        parts: List[str] = []
        if error:
            parts.append(f'error="{error}"')
        if scopes:
            scope_str = " ".join(s for s in scopes if s != "offline_access")
            if scope_str:
                parts.append(f'scope="{scope_str}"')
        rm_url = self._resource_metadata_url(request_base_url)
        parts.append(f'resource_metadata="{rm_url}"')
        if error_description:
            safe_desc = error_description.replace('"', "'")
            parts.append(f'error_description="{safe_desc}"')
        return "Bearer " + ", ".join(parts)

    async def authenticate(
        self,
        authorization_header: Optional[str],
        *,
        request_base_url: Optional[str] = None,
    ) -> Optional[AuthPrincipal]:
        """
        Authenticate the incoming request.
        Returns None when auth_mode == "none" (unauthenticated local mode).
        Raises AuthChallengeError (401) if auth is required and token is missing/invalid.
        """
        if self.config.auth_mode != "bearer":
            return None

        if not authorization_header or not authorization_header.startswith("Bearer "):
            raise AuthChallengeError(
                401,
                self.build_www_authenticate(
                    request_base_url=request_base_url,
                    scopes=[SCOPE_READ],
                ),
                "Missing Bearer access token",
            )

        token = authorization_header[len("Bearer ") :].strip()
        if not token:
            raise AuthChallengeError(
                401,
                self.build_www_authenticate(
                    request_base_url=request_base_url,
                    scopes=[SCOPE_READ],
                    error="invalid_token",
                    error_description="Empty bearer token",
                ),
                "Empty Bearer access token",
            )

        principal = await self._verify_token(token, request_base_url=request_base_url)
        if principal is None:
            raise AuthChallengeError(
                401,
                self.build_www_authenticate(
                    request_base_url=request_base_url,
                    scopes=[SCOPE_READ],
                    error="invalid_token",
                    error_description="Access token is invalid, expired, or not issued for this resource",
                ),
                "Invalid or expired Bearer token",
            )
        return principal

    def require_scopes(
        self,
        principal: Optional[AuthPrincipal],
        required_scopes: Iterable[str],
        *,
        request_base_url: Optional[str] = None,
        operation: str = "this operation",
    ) -> None:
        """
        Verify authenticated principal has all required scopes.
        Raises AuthChallengeError (403 insufficient_scope) on failure.
        """
        if self.config.auth_mode != "bearer":
            return
        req_list = list(required_scopes)
        if not req_list:
            return
        if principal is None:
            raise AuthChallengeError(
                401,
                self.build_www_authenticate(
                    request_base_url=request_base_url,
                    scopes=req_list,
                ),
                "Authentication required",
            )
        if not principal.has_scopes(req_list):
            raise AuthChallengeError(
                403,
                self.build_www_authenticate(
                    request_base_url=request_base_url,
                    scopes=req_list,
                    error="insufficient_scope",
                    error_description=f"Additional scopes required for {operation}",
                ),
                f"Insufficient scope for {operation}",
            )

    def _expected_audiences(self, request_base_url: Optional[str]) -> FrozenSet[str]:
        candidates = {normalize_resource_uri(self.config.canonical_mcp_url)}
        if request_base_url:
            base = request_base_url.rstrip("/")
            path = self.config.mcp_path if self.config.mcp_path.startswith("/") else f"/{self.config.mcp_path}"
            candidates.add(normalize_resource_uri(f"{base}{path}"))
        return frozenset(candidates)

    def _audience_matches(self, aud_claim: Any, expected: FrozenSet[str]) -> bool:
        if isinstance(aud_claim, str):
            return normalize_resource_uri(aud_claim) in expected
        if isinstance(aud_claim, list):
            return any(
                isinstance(item, str) and normalize_resource_uri(item) in expected
                for item in aud_claim
            )
        return False

    async def _verify_token(
        self, token: str, *, request_base_url: Optional[str] = None
    ) -> Optional[AuthPrincipal]:
        # 1. Static dev/service tokens (exact constant-time lookup)
        for known_tok, info in self.config.static_tokens.items():
            if hmac.compare_digest(token, known_tok):
                scopes = frozenset(str(s) for s in info.get("scopes", []))  # type: ignore[union-attr]
                return AuthPrincipal(
                    subject=str(info.get("sub", "static-client")),
                    scopes=scopes,
                    audience=self.config.canonical_mcp_url,
                    issuer="static",
                )

        # 2. Local HS256 JWT validation (built-in, zero external crypto deps)
        if self.config.jwt_secret and token.count(".") == 2:
            principal = self._verify_hs256_jwt(token, request_base_url=request_base_url)
            if principal is not None:
                return principal

        # 3. Optional JWKS asymmetric JWT validation via PyJWT if installed
        if self.config.jwks_url and token.count(".") == 2:
            principal = await self._verify_jwks_jwt(token, request_base_url=request_base_url)
            if principal is not None:
                return principal

        # 4. Optional RFC 7662 OAuth 2.0 Token Introspection
        if self.config.introspection_url:
            principal = await self._verify_introspection(
                token, request_base_url=request_base_url
            )
            if principal is not None:
                return principal

        return None

    def _verify_hs256_jwt(
        self, token: str, *, request_base_url: Optional[str] = None
    ) -> Optional[AuthPrincipal]:
        try:
            h_b64, p_b64, s_b64 = token.split(".")
            header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
            if header.get("alg") != "HS256":
                return None
            signing_input = f"{h_b64}.{p_b64}".encode("ascii")
            expected_sig = hmac.new(
                self.config.jwt_secret.encode("utf-8"),  # type: ignore[union-attr]
                signing_input,
                hashlib.sha256,
            ).digest()
            actual_sig = _b64url_decode(s_b64)
            if not hmac.compare_digest(actual_sig, expected_sig):
                return None
            claims = json.loads(_b64url_decode(p_b64).decode("utf-8"))
        except Exception:
            return None

        return self._principal_from_claims(claims, request_base_url=request_base_url)

    async def _verify_jwks_jwt(
        self, token: str, *, request_base_url: Optional[str] = None
    ) -> Optional[AuthPrincipal]:
        try:
            import jwt  # type: ignore[import-not-found]
            from jwt import PyJWKClient  # type: ignore[import-not-found]
        except ImportError:
            return None

        try:
            jwk_client = PyJWKClient(self.config.jwks_url)  # type: ignore[arg-type]
            signing_key = jwk_client.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=self.config.jwt_algorithms,
                options={"verify_aud": False},
            )
        except Exception:
            return None

        return self._principal_from_claims(claims, request_base_url=request_base_url)

    async def _verify_introspection(
        self, token: str, *, request_base_url: Optional[str] = None
    ) -> Optional[AuthPrincipal]:
        auth = None
        if self.config.introspection_client_id and self.config.introspection_client_secret:
            auth = (
                self.config.introspection_client_id,
                self.config.introspection_client_secret,
            )
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.post(
                    self.config.introspection_url,  # type: ignore[arg-type]
                    data={"token": token},
                    auth=auth,
                )
            if resp.status_code != 200:
                return None
            claims = resp.json()
            if not claims.get("active"):
                return None
        except Exception:
            return None
        return self._principal_from_claims(claims, request_base_url=request_base_url)

    def _principal_from_claims(
        self, claims: Dict[str, Any], *, request_base_url: Optional[str] = None
    ) -> Optional[AuthPrincipal]:
        now = int(time.time())
        exp = claims.get("exp")
        if exp is not None and now >= int(exp):
            return None
        nbf = claims.get("nbf")
        if nbf is not None and now < int(nbf):
            return None

        # RFC 8707 audience check (strictly required by MCP 2026-07-28)
        expected_auds = self._expected_audiences(request_base_url)
        if not self._audience_matches(claims.get("aud"), expected_auds):
            return None

        # Optional issuer check against configured authorization_servers
        if self.config.authorization_servers:
            iss = claims.get("iss")
            if not isinstance(iss, str) or iss.rstrip("/") not in {
                s.rstrip("/") for s in self.config.authorization_servers
            }:
                return None

        raw_scope = claims.get("scope", "")
        if isinstance(raw_scope, str):
            scopes = frozenset(s for s in raw_scope.split() if s)
        elif isinstance(raw_scope, list):
            scopes = frozenset(str(s) for s in raw_scope if s)
        else:
            scopes = frozenset()

        sub = str(claims.get("sub") or claims.get("client_id") or "authenticated")
        return AuthPrincipal(
            subject=sub,
            scopes=scopes,
            audience=str(claims.get("aud")),
            issuer=claims.get("iss"),
            claims=claims,
        )


# Operation -> required scopes mapping
TOOL_REQUIRED_SCOPES: Dict[str, Tuple[str, ...]] = {
    "analyze_binary": (SCOPE_ANALYZE,),
    "inspect_program": (SCOPE_READ,),
    "inspect_code": (SCOPE_READ,),
    "trace_references": (SCOPE_READ,),
    "search_binary": (SCOPE_READ,),
    "annotate_program": (SCOPE_WRITE,),
    "patch_bytes": (SCOPE_WRITE,),
    "emulate_function": (SCOPE_ANALYZE,),
    "ui_refresh_function": (SCOPE_READ,),
    "ui_quick_annotate": (SCOPE_WRITE,),
}


def required_scopes_for_request(method: str, params: Dict[str, Any]) -> Tuple[str, ...]:
    """Determine OAuth scopes required for an MCP JSON-RPC request."""
    if method == "server/discover":
        return ()
    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        return TOOL_REQUIRED_SCOPES.get(tool_name, (SCOPE_READ,))
    if method.startswith("events/"):
        return (SCOPE_EVENTS,)
    if method in ("tasks/update", "tasks/cancel"):
        return (SCOPE_ANALYZE,)
    return (SCOPE_READ,)
