"""
MCP Apps (`io.modelcontextprotocol/ui`, Stable `2026-01-26`) UI resources and
tool metadata helpers for the Ghidra MCP Server.

All UI resources are served under the `ui://` scheme with MIME type
`text/html;profile=mcp-app` and strict default-deny CSP metadata.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List, Optional

from .binary_overview import UI_BINARY_OVERVIEW_HTML
from .call_graph import UI_CALL_GRAPH_HTML
from .code_viewer import UI_CODE_VIEWER_HTML

MCP_APP_PROTOCOL_VERSION = "2026-01-26"
MCP_APP_MIME_TYPE = "text/html;profile=mcp-app"

UI_BINARY_OVERVIEW_URI = "ui://ghidra/binary-overview.html"
UI_CODE_VIEWER_URI = "ui://ghidra/code-viewer.html"
UI_CALL_GRAPH_URI = "ui://ghidra/call-graph.html"

_DEFAULT_RESOURCE_META: Dict[str, Any] = {
    "ui": {
        "csp": {
            "connectDomains": [],
            "resourceDomains": [],
            "frameDomains": [],
            "baseUriDomains": [],
        },
        "permissions": {
            "clipboardWrite": {},
        },
        "prefersBorder": True,
    }
}

_UI_REGISTRY: Dict[str, Dict[str, Any]] = {
    UI_BINARY_OVERVIEW_URI: {
        "uri": UI_BINARY_OVERVIEW_URI,
        "name": "ghidra-binary-overview",
        "title": "Ghidra Binary Overview",
        "description": (
            "Interactive binary analysis dashboard displaying program metadata, "
            "memory map with R/W/X permission badges, functions, symbols, classes, "
            "and cached Ghidra projects."
        ),
        "mimeType": MCP_APP_MIME_TYPE,
        "html": UI_BINARY_OVERVIEW_HTML,
    },
    UI_CODE_VIEWER_URI: {
        "uri": UI_CODE_VIEWER_URI,
        "name": "ghidra-code-viewer",
        "title": "Ghidra Code Viewer",
        "description": (
            "Interactive function inspector with syntax-highlighted decompiled C, "
            "disassembly listing, pan/zoom SVG control flow graph, and inline "
            "symbol rename / comment annotation controls."
        ),
        "mimeType": MCP_APP_MIME_TYPE,
        "html": UI_CODE_VIEWER_HTML,
    },
    UI_CALL_GRAPH_URI: {
        "uri": UI_CALL_GRAPH_URI,
        "name": "ghidra-call-graph",
        "title": "Ghidra Call Graph & Cross-References",
        "description": (
            "Interactive layered SVG call graph (callers left, root center, callees right) "
            "with click-to-recenter navigation and searchable incoming/outgoing "
            "cross-references table."
        ),
        "mimeType": MCP_APP_MIME_TYPE,
        "html": UI_CALL_GRAPH_HTML,
    },
}


def list_ui_resources() -> List[Dict[str, Any]]:
    """
    Return MCP `Resource` descriptors for all registered `ui://` MCP Apps.
    """
    resources: List[Dict[str, Any]] = []
    for entry in _UI_REGISTRY.values():
        resources.append(
            {
                "uri": entry["uri"],
                "name": entry["name"],
                "title": entry["title"],
                "description": entry["description"],
                "mimeType": entry["mimeType"],
                "_meta": copy.deepcopy(_DEFAULT_RESOURCE_META),
            }
        )
    return resources


def read_ui_resource(uri: str) -> Optional[Dict[str, Any]]:
    """
    Return an MCP `TextResourceContents` dict for a registered `ui://` resource,
    or `None` if the URI is unknown.
    """
    entry = _UI_REGISTRY.get(uri)
    if entry is None:
        return None
    return {
        "uri": entry["uri"],
        "mimeType": entry["mimeType"],
        "text": entry["html"],
        "_meta": copy.deepcopy(_DEFAULT_RESOURCE_META),
    }


def ui_tool_meta(
    resource_uri: Optional[str] = None,
    visibility: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Build tool `_meta` for MCP Apps (`io.modelcontextprotocol/ui`, 2026-01-26).

    Per specification, tool `_meta.ui` only carries `resourceUri` and/or
    `visibility` — never `csp`, `permissions`, or `prefersBorder` (which belong
    exclusively on the `ui://` resource).
    """
    ui_meta: Dict[str, Any] = {}
    if resource_uri is not None:
        ui_meta["resourceUri"] = resource_uri
    if visibility is not None:
        ui_meta["visibility"] = list(visibility)
    return {"ui": ui_meta}


__all__ = [
    "MCP_APP_PROTOCOL_VERSION",
    "MCP_APP_MIME_TYPE",
    "UI_BINARY_OVERVIEW_URI",
    "UI_CODE_VIEWER_URI",
    "UI_CALL_GRAPH_URI",
    "UI_BINARY_OVERVIEW_HTML",
    "UI_CODE_VIEWER_HTML",
    "UI_CALL_GRAPH_HTML",
    "list_ui_resources",
    "read_ui_resource",
    "ui_tool_meta",
]
