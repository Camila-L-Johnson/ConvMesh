"""Portable lifecycle hook engine for conv_mesh."""

from __future__ import annotations

import importlib

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, List

_LAZY_EXPORTS = {
    "detect_matched_rules": "conv_mesh.hooks.shell_parser",
    "extract_invoked_commands": "conv_mesh.hooks.shell_parser",
    "match_command_rules": "conv_mesh.hooks.shell_parser",
    "split_segments": "conv_mesh.hooks.shell_parser",
    "evaluate_payload": "conv_mesh.hooks.pretool",
    "handle_post_tool_use": "conv_mesh.hooks.posttool",
    "adapt_hook_output": "conv_mesh.hooks.wire_adapter",
    "normalize_hook_input": "conv_mesh.hooks.wire_adapter",
    "main": "conv_mesh.hooks.cli",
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
