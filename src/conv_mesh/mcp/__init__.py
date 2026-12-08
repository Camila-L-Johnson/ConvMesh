"""Bidirectional multi-workspace MCP server and 4-panel SEP-1865 UI."""

from __future__ import annotations

import importlib
from typing import Any, List

_LAZY_EXPORTS = {
    "APP_MIME_TYPE": "conv_mesh.mcp.server",
    "APP_RESOURCE_URI": "conv_mesh.mcp.server",
    "SERVER_NAME": "conv_mesh.mcp.server",
    "SERVER_VERSION": "conv_mesh.mcp.server",
    "TOOLS": "conv_mesh.mcp.server",
    "McpSession": "conv_mesh.mcp.server",
    "main": "conv_mesh.mcp.server",
    "process_jsonrpc_message": "conv_mesh.mcp.server",
    "run_stdio_server": "conv_mesh.mcp.server",
}


def __getattr__(name: str) -> Any:
    mod_name = _LAZY_EXPORTS.get(name)
    if mod_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod = importlib.import_module(mod_name)
    val = getattr(mod, name)
    globals()[name] = val
    return val


def __dir__() -> List[str]:
    return sorted(set(globals().keys()) | set(__all__))


__all__ = sorted(_LAZY_EXPORTS.keys())
