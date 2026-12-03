"""
MCP 2026-07-28 protocol primitives, JSON-RPC error codes, header validation,
RFC-2047-style header value decoding, pagination cursors, and HMAC-protected
MRTR requestState utilities.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from config import (
    PROTOCOL_VERSION,
    SERVER_DESCRIPTION,
    SERVER_NAME,
    SERVER_TITLE,
    SERVER_VERSION,
    SUPPORTED_VERSIONS,
)


# Standard JSON-RPC 2.0 error codes
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

# MCP 2026-07-28 reserved specification error codes (-32020..-32099)
HEADER_MISMATCH = -32020
MISSING_REQUIRED_CLIENT_CAPABILITY = -32021
UNSUPPORTED_PROTOCOL_VERSION = -32022

# MCP Events extension (SEP-3415) error codes
EVENTS_NOT_FOUND = -32023
EVENTS_FORBIDDEN = -32024
EVENTS_RESOURCE_EXHAUSTED = -32025
EVENTS_UNSUPPORTED = -32026
EVENTS_CALLBACK_ENDPOINT_ERROR = -32027

# Reserved _meta keys (MCP 2026-07-28)
META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CLIENT_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo"
META_LOG_LEVEL = "io.modelcontextprotocol/logLevel"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"
META_SUBSCRIPTION_ID = "io.modelcontextprotocol/subscriptionId"

VALID_LOG_LEVELS = frozenset(
    {"debug", "info", "notice", "warning", "error", "critical", "alert", "emergency"}
)

LOG_LEVEL_SEVERITY: Dict[str, int] = {
    "debug": 0,
    "info": 1,
    "notice": 2,
    "warning": 3,
    "error": 4,
    "critical": 5,
    "alert": 6,
    "emergency": 7,
}

# Methods that require Mcp-Name on Streamable HTTP and the body param key they map to
MCP_NAME_PARAM_BY_METHOD: Dict[str, str] = {
    "tools/call": "name",
    "resources/read": "uri",
    "prompts/get": "name",
    "tasks/get": "taskId",
    "tasks/update": "taskId",
    "tasks/cancel": "taskId",
    "events/poll": "name",
    "events/stream": "name",
    "events/subscribe": "name",
    "events/unsubscribe": "name",
}

BASE64_SENTINEL_PREFIX = "=?base64?"
BASE64_SENTINEL_SUFFIX = "?="

# RFC 9110 tchar for x-mcp-header validation
_TCHAR_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


class MCPProtocolError(Exception):
    """Structured JSON-RPC error with associated HTTP status code."""

    def __init__(
        self,
        code: int,
        message: str,
        *,
        data: Optional[Dict[str, Any]] = None,
        http_status: int = 200,
    ):
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data
        self.http_status = http_status

    def to_error_object(self) -> Dict[str, Any]:
        err: Dict[str, Any] = {"code": self.code, "message": self.message}
        if self.data is not None:
            err["data"] = self.data
        return err

    def to_jsonrpc_response(self, request_id: Any = None) -> Dict[str, Any]:
        resp: Dict[str, Any] = {
            "jsonrpc": "2.0",
            "error": self.to_error_object(),
        }
        if request_id is not None:
            resp["id"] = request_id
        return resp


def server_info_dict(website_url: Optional[str] = None) -> Dict[str, Any]:
    """Return the server Implementation object for _meta['io.modelcontextprotocol/serverInfo']."""
    info: Dict[str, Any] = {
        "name": SERVER_NAME,
        "version": SERVER_VERSION,
        "title": SERVER_TITLE,
        "description": SERVER_DESCRIPTION,
    }
    if website_url:
        info["websiteUrl"] = website_url
    return info


def complete_result(
    payload: Dict[str, Any],
    *,
    server_info: Optional[Dict[str, Any]] = None,
    ttl_ms: Optional[int] = None,
    cache_scope: Optional[str] = None,
    extra_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Wrap a result object with MCP 2026-07-28 resultType, caching fields, and serverInfo."""
    result: Dict[str, Any] = {"resultType": "complete", **payload}
    if ttl_ms is not None:
        result["ttlMs"] = max(0, int(ttl_ms))
    if cache_scope is not None:
        result["cacheScope"] = cache_scope
    meta: Dict[str, Any] = dict(result.get("_meta") or {})
    if server_info is not None:
        meta[META_SERVER_INFO] = server_info
    if extra_meta:
        meta.update(extra_meta)
    if meta:
        result["_meta"] = meta
    return result


def jsonrpc_success(request_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def jsonrpc_notification(method: str, params: Dict[str, Any]) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "method": method, "params": params}


def encode_mcp_header_value(value: Any) -> str:
    """
    Encode a primitive value for Mcp-Name / Mcp-Param-{Name} per MCP 2026-07-28.
    """
    if isinstance(value, bool):
        raw = "true" if value else "false"
    elif isinstance(value, int):
        raw = str(value)
    elif isinstance(value, str):
        raw = value
    else:
        raw = str(value)

    needs_b64 = False
    if raw.startswith(BASE64_SENTINEL_PREFIX) and raw.endswith(BASE64_SENTINEL_SUFFIX):
        needs_b64 = True
    elif raw != raw.strip(" \t"):
        needs_b64 = True
    else:
        for ch in raw:
            code = ord(ch)
            if code < 0x20 or code > 0x7E:
                needs_b64 = True
                break
    if needs_b64:
        encoded = base64.b64encode(raw.encode("utf-8")).decode("ascii")
        return f"{BASE64_SENTINEL_PREFIX}{encoded}{BASE64_SENTINEL_SUFFIX}"
    return raw


def decode_mcp_header_value(header_val: str) -> str:
    """
    Decode Mcp-Name / Mcp-Param-{Name} header value (supports =?base64?...?=).
    """
    if header_val.startswith(BASE64_SENTINEL_PREFIX) and header_val.endswith(
        BASE64_SENTINEL_SUFFIX
    ):
        inner = header_val[len(BASE64_SENTINEL_PREFIX) : -len(BASE64_SENTINEL_SUFFIX)]
        try:
            return base64.b64decode(inner.encode("ascii"), validate=True).decode("utf-8")
        except Exception as exc:
            raise MCPProtocolError(
                HEADER_MISMATCH,
                f"Malformed base64-encoded MCP header value: {exc}",
                http_status=400,
            )
    return header_val


def extract_x_mcp_headers(input_schema: Dict[str, Any]) -> Dict[str, Tuple[str, str]]:
    """
    Inspect top-level statically reachable properties in an inputSchema for
    `x-mcp-header` annotations.

    Returns mapping: property_name -> (header_suffix, json_type).
    """
    props = input_schema.get("properties")
    if not isinstance(props, dict):
        return {}
    mapping: Dict[str, Tuple[str, str]] = {}
    seen_lower: set[str] = set()
    for prop_name, prop_schema in props.items():
        if not isinstance(prop_schema, dict):
            continue
        header_name = prop_schema.get("x-mcp-header")
        if not header_name:
            continue
        prop_type = prop_schema.get("type")
        if prop_type not in ("string", "integer", "boolean"):
            continue
        if not isinstance(header_name, str) or not _TCHAR_RE.match(header_name):
            continue
        lower = header_name.lower()
        if lower in seen_lower:
            continue
        seen_lower.add(lower)
        mapping[prop_name] = (header_name, prop_type)
    return mapping


def validate_x_mcp_param_headers(
    headers_lower: Dict[str, str],
    arguments: Optional[Dict[str, Any]],
    input_schema: Dict[str, Any],
) -> None:
    """
    Validate Mcp-Param-{Name} headers against arguments for properties annotated
    with x-mcp-header (MCP 2026-07-28 SEP-2243).
    """
    args = arguments if isinstance(arguments, dict) else {}
    header_map = extract_x_mcp_headers(input_schema)
    for prop_name, (header_suffix, prop_type) in header_map.items():
        full_header_lower = f"mcp-param-{header_suffix.lower()}"
        raw_header = headers_lower.get(full_header_lower)
        arg_val = args.get(prop_name)

        if arg_val is None:
            if raw_header is not None:
                raise MCPProtocolError(
                    HEADER_MISMATCH,
                    f"Header Mcp-Param-{header_suffix} sent but argument '{prop_name}' is absent or null",
                    http_status=400,
                )
            continue

        if raw_header is None:
            raise MCPProtocolError(
                HEADER_MISMATCH,
                f"Missing required header Mcp-Param-{header_suffix} for argument '{prop_name}'",
                http_status=400,
            )

        decoded = decode_mcp_header_value(raw_header)
        if prop_type == "boolean":
            expected = "true" if arg_val is True else "false"
            if not isinstance(arg_val, bool) or decoded != expected:
                raise MCPProtocolError(
                    HEADER_MISMATCH,
                    f"Header Mcp-Param-{header_suffix} does not match boolean argument '{prop_name}'",
                    http_status=400,
                )
        elif prop_type == "integer":
            try:
                header_num = int(decoded)
            except ValueError:
                raise MCPProtocolError(
                    HEADER_MISMATCH,
                    f"Header Mcp-Param-{header_suffix} is not a valid integer",
                    http_status=400,
                )
            # Per spec: integers compared numerically (e.g. 42.0 == 42)
            if isinstance(arg_val, bool) or not isinstance(arg_val, (int, float)):
                raise MCPProtocolError(
                    HEADER_MISMATCH,
                    f"Argument '{prop_name}' must be an integer",
                    http_status=400,
                )
            if float(arg_val) != float(header_num):
                raise MCPProtocolError(
                    HEADER_MISMATCH,
                    f"Header Mcp-Param-{header_suffix} ({header_num}) does not match argument '{prop_name}' ({arg_val})",
                    http_status=400,
                )
        else:
            if not isinstance(arg_val, str) or decoded != arg_val:
                raise MCPProtocolError(
                    HEADER_MISMATCH,
                    f"Header Mcp-Param-{header_suffix} does not match string argument '{prop_name}'",
                    http_status=400,
                )


@dataclass
class RequestContext:
    """Validated per-request stateless context (MCP 2026-07-28)."""

    request_id: Any
    method: str
    params: Dict[str, Any]
    protocol_version: str
    client_capabilities: Dict[str, Any]
    client_info: Optional[Dict[str, Any]] = None
    progress_token: Optional[Union[str, int]] = None
    log_level: Optional[str] = None
    headers_lower: Dict[str, str] = field(default_factory=dict)
    principal: Optional[str] = None
    scopes: Tuple[str, ...] = ()
    accepts_sse: bool = False
    accepts_json: bool = True

    def has_extension(self, ext_id: str) -> bool:
        extensions = self.client_capabilities.get("extensions")
        return isinstance(extensions, dict) and ext_id in extensions

    def extension_settings(self, ext_id: str) -> Optional[Dict[str, Any]]:
        extensions = self.client_capabilities.get("extensions")
        if isinstance(extensions, dict) and isinstance(extensions.get(ext_id), dict):
            return extensions[ext_id]
        return None

    def supports_ui_mcp_app(self) -> bool:
        settings = self.extension_settings("io.modelcontextprotocol/ui")
        if not settings:
            return False
        mime_types = settings.get("mimeTypes")
        return isinstance(mime_types, list) and "text/html;profile=mcp-app" in mime_types

    def supports_elicitation_form(self) -> bool:
        elicit = self.client_capabilities.get("elicitation")
        return isinstance(elicit, dict) and isinstance(elicit.get("form"), dict)

    def should_log(self, level: str) -> bool:
        if not self.log_level:
            return False
        return LOG_LEVEL_SEVERITY.get(level, 0) >= LOG_LEVEL_SEVERITY.get(
            self.log_level, 99
        )


def validate_request_envelope(
    body: Any,
    headers_lower: Dict[str, str],
) -> RequestContext:
    """
    Validate JSON-RPC 2.0 structure, MCP 2026-07-28 required _meta fields,
    and Streamable HTTP headers (MCP-Protocol-Version, Mcp-Method, Mcp-Name).
    """
    if not isinstance(body, dict):
        raise MCPProtocolError(
            INVALID_REQUEST,
            "Request body must be a single JSON-RPC 2.0 object",
            http_status=400,
        )
    if body.get("jsonrpc") != "2.0":
        raise MCPProtocolError(
            INVALID_REQUEST,
            "Invalid JSON-RPC version; expected '2.0'",
            http_status=400,
        )
    method = body.get("method")
    if not isinstance(method, str) or not method:
        raise MCPProtocolError(
            INVALID_REQUEST,
            "JSON-RPC request must include a non-empty string 'method'",
            http_status=400,
        )

    request_id = body.get("id")
    params = body.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise MCPProtocolError(
            INVALID_PARAMS,
            "'params' must be a JSON object",
            http_status=400,
        )

    # Validate required _meta fields (MCP 2026-07-28)
    meta = params.get("_meta")
    if not isinstance(meta, dict):
        raise MCPProtocolError(
            INVALID_PARAMS,
            "Missing required 'params._meta' object (MCP 2026-07-28)",
            http_status=400,
        )

    proto_ver = meta.get(META_PROTOCOL_VERSION)
    if not isinstance(proto_ver, str) or not proto_ver:
        raise MCPProtocolError(
            INVALID_PARAMS,
            f"Missing required params._meta['{META_PROTOCOL_VERSION}']",
            http_status=400,
        )

    if proto_ver not in SUPPORTED_VERSIONS:
        raise MCPProtocolError(
            UNSUPPORTED_PROTOCOL_VERSION,
            f"Unsupported protocol version '{proto_ver}'",
            data={"supported": list(SUPPORTED_VERSIONS), "requested": proto_ver},
            http_status=400,
        )

    client_caps = meta.get(META_CLIENT_CAPABILITIES)
    if not isinstance(client_caps, dict):
        raise MCPProtocolError(
            INVALID_PARAMS,
            f"Missing required params._meta['{META_CLIENT_CAPABILITIES}']",
            http_status=400,
        )

    client_info = meta.get(META_CLIENT_INFO)
    if client_info is not None and not isinstance(client_info, dict):
        raise MCPProtocolError(
            INVALID_PARAMS,
            f"params._meta['{META_CLIENT_INFO}'] must be an object",
            http_status=400,
        )

    log_level = meta.get(META_LOG_LEVEL)
    if log_level is not None:
        if not isinstance(log_level, str) or log_level not in VALID_LOG_LEVELS:
            raise MCPProtocolError(
                INVALID_PARAMS,
                f"Invalid log level '{log_level}'",
                http_status=400,
            )

    progress_token = meta.get("progressToken")
    if progress_token is not None and (
        isinstance(progress_token, bool) or not isinstance(progress_token, (str, int))
    ):
        raise MCPProtocolError(
            INVALID_PARAMS,
            "params._meta.progressToken must be a string or integer",
            http_status=400,
        )

    # Validate Streamable HTTP headers (SEP-2243)
    hdr_proto = headers_lower.get("mcp-protocol-version")
    if hdr_proto is None:
        raise MCPProtocolError(
            HEADER_MISMATCH,
            "Missing required HTTP header 'MCP-Protocol-Version'",
            http_status=400,
        )
    if hdr_proto != proto_ver:
        raise MCPProtocolError(
            HEADER_MISMATCH,
            f"HTTP header MCP-Protocol-Version ('{hdr_proto}') does not match params._meta ('{proto_ver}')",
            http_status=400,
        )

    hdr_method = headers_lower.get("mcp-method")
    if hdr_method is None:
        raise MCPProtocolError(
            HEADER_MISMATCH,
            "Missing required HTTP header 'Mcp-Method'",
            http_status=400,
        )
    if hdr_method != method:
        raise MCPProtocolError(
            HEADER_MISMATCH,
            f"HTTP header Mcp-Method ('{hdr_method}') does not match JSON-RPC method ('{method}')",
            http_status=400,
        )

    # Validate Mcp-Name where required
    name_param_key = MCP_NAME_PARAM_BY_METHOD.get(method)
    if name_param_key is not None:
        expected_name = params.get(name_param_key)
        hdr_name = headers_lower.get("mcp-name")
        if hdr_name is None:
            raise MCPProtocolError(
                HEADER_MISMATCH,
                f"Missing required HTTP header 'Mcp-Name' for method '{method}'",
                http_status=400,
            )
        if not isinstance(expected_name, str) or not expected_name:
            raise MCPProtocolError(
                INVALID_PARAMS,
                f"Missing required string parameter '{name_param_key}' for method '{method}'",
                http_status=400,
            )
        decoded_name = decode_mcp_header_value(hdr_name)
        if decoded_name != expected_name:
            raise MCPProtocolError(
                HEADER_MISMATCH,
                f"HTTP header Mcp-Name ('{decoded_name}') does not match params.{name_param_key} ('{expected_name}')",
                http_status=400,
            )

    accept = headers_lower.get("accept", "")
    accepts_json = "application/json" in accept or "*/*" in accept
    accepts_sse = "text/event-stream" in accept or "*/*" in accept

    return RequestContext(
        request_id=request_id,
        method=method,
        params=params,
        protocol_version=proto_ver,
        client_capabilities=client_caps,
        client_info=client_info,
        progress_token=progress_token,
        log_level=log_level,
        headers_lower=headers_lower,
        accepts_sse=accepts_sse,
        accepts_json=accepts_json,
    )


# ---------------------------------------------------------------------------
# Opaque Pagination Cursors
# ---------------------------------------------------------------------------


def encode_cursor(offset: int) -> str:
    payload = json.dumps({"o": offset}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def decode_cursor(cursor: Optional[str]) -> int:
    if cursor is None:
        return 0
    if not isinstance(cursor, str) or cursor == "":
        raise MCPProtocolError(INVALID_PARAMS, "Invalid pagination cursor")
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        obj = json.loads(raw.decode("utf-8"))
        offset = obj.get("o")
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            raise ValueError("offset must be non-negative int")
        return offset
    except Exception:
        raise MCPProtocolError(INVALID_PARAMS, f"Invalid pagination cursor: '{cursor}'")


def paginate_items(
    items: Sequence[Any],
    cursor: Optional[str],
    page_size: int = 50,
) -> Tuple[List[Any], Optional[str]]:
    offset = decode_cursor(cursor)
    if offset > len(items) and len(items) > 0:
        raise MCPProtocolError(INVALID_PARAMS, "Pagination cursor out of range")
    page = list(items[offset : offset + page_size])
    next_cursor = (
        encode_cursor(offset + page_size) if offset + page_size < len(items) else None
    )
    return page, next_cursor


# ---------------------------------------------------------------------------
# MRTR HMAC-Protected requestState (SEP-2322)
# ---------------------------------------------------------------------------


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(token: str) -> bytes:
    padded = token + "=" * (-len(token) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def compute_request_digest(method: str, name: str, arguments: Dict[str, Any]) -> str:
    canonical = json.dumps(
        {"m": method, "n": name, "a": arguments},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()[:32]


def sign_request_state(
    secret: bytes,
    *,
    payload: Dict[str, Any],
    principal: Optional[str],
    request_digest: str,
    ttl_seconds: int = 300,
) -> str:
    """Create an HMAC-SHA256 integrity-protected MRTR requestState token."""
    envelope = {
        "p": payload,
        "sub": principal or "anonymous",
        "dig": request_digest,
        "exp": int(time.time()) + ttl_seconds,
    }
    raw = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(secret, raw, hashlib.sha256).digest()
    return f"{_b64url_encode(raw)}.{_b64url_encode(sig)}"


def verify_request_state(
    secret: bytes,
    token: str,
    *,
    principal: Optional[str],
    request_digest: str,
) -> Dict[str, Any]:
    """Verify HMAC signature, expiration, principal binding, and request digest."""
    if not isinstance(token, str) or "." not in token:
        raise MCPProtocolError(INVALID_PARAMS, "Malformed requestState token")
    raw_b64, sig_b64 = token.split(".", 1)
    try:
        raw = _b64url_decode(raw_b64)
        sig = _b64url_decode(sig_b64)
    except Exception:
        raise MCPProtocolError(INVALID_PARAMS, "Invalid requestState encoding")

    expected_sig = hmac.new(secret, raw, hashlib.sha256).digest()
    if not hmac.compare_digest(sig, expected_sig):
        raise MCPProtocolError(INVALID_PARAMS, "Invalid requestState signature")

    try:
        envelope = json.loads(raw.decode("utf-8"))
    except Exception:
        raise MCPProtocolError(INVALID_PARAMS, "Corrupt requestState payload")

    if int(time.time()) > int(envelope.get("exp", 0)):
        raise MCPProtocolError(INVALID_PARAMS, "requestState token has expired")
    if envelope.get("sub") != (principal or "anonymous"):
        raise MCPProtocolError(
            INVALID_PARAMS, "requestState token is bound to a different principal"
        )
    if envelope.get("dig") != request_digest:
        raise MCPProtocolError(
            INVALID_PARAMS, "requestState token does not match the originating request"
        )
    payload = envelope.get("p")
    return payload if isinstance(payload, dict) else {}
