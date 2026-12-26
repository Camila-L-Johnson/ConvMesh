"""Non-destructive multi-IDE hook and MCP configuration generators for conv-mesh."""

from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import sys
import threading
import tomllib
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

from conv_mesh import __version__ as _PKG_VERSION

SUPPORTED_IDES: Tuple[str, ...] = (
    "antigravity",
    "claude-code",
    "gemini-cli",
    "cursor",
    "codex",
    "goose",
    "vscode",
    "generic",
)

IDE_DESCRIPTIONS: Dict[str, str] = {
    "antigravity": "Antigravity named hooks (.agents/hooks.json) and workspace plugin bundle (.agents/plugins/conv-mesh/{plugin.json,mcp_config.json})",
    "claude-code": "Claude Code hooks (.claude/settings.local.json or .claude/settings.json) and workspace MCP (.mcp.json)",
    "gemini-cli": "Gemini CLI BeforeTool/AfterTool hooks and MCP server (.gemini/settings.json)",
    "cursor": "Cursor matcher-scoped lifecycle hooks (preToolUse, afterShellExecution, afterFileEdit) and MCP server (.cursor/mcp.json)",
    "codex": "Codex CLI config merge (.codex/config.toml) and workspace MCP config (.mcp.json)",
    "goose": "Goose global extension guidance (~/.config/goose/config.yaml; plus .goosehints when --with-skills is set)",
    "vscode": "VS Code MCP stdio server config (.vscode/mcp.json)",
    "generic": "Universal stdio MCP config (.mcp.json) and delimited AGENTS.md rules (Windsurf, Zed, Cline, Roo Code, JetBrains, Neovim, Aider)",
}

_CURSOR_FILE_EDIT_MATCHER = "Edit|Write|StrReplace|MultiStrReplace|Delete|MultiEdit|NotebookEdit|apply_patch"
_TIGHT_TOOL_MATCHER = "run_command|edit_file|write_file|replace_file_content|multi_replace_file_content|write_to_file"


def _hook_cmd(event: str, *, hook_entrypoint: str = "conv-mesh-hook") -> str:
    return f"{hook_entrypoint} {event}"


def _split_mcp_entrypoint(mcp_entrypoint: str) -> Tuple[str, List[str]]:
    clean = str(mcp_entrypoint or "").strip() or "conv-mesh-mcp"
    if not any(ch.isspace() for ch in clean):
        return clean, []
    try:
        if Path(clean).exists():
            return clean, []
    except OSError:
        pass
    try:
        parts = shlex.split(clean, posix=(sys.platform != "win32"))
        if sys.platform == "win32":
            parts = [p.strip('"') for p in parts if p.strip('"')]
    except ValueError:
        parts = clean.split()
    if not parts:
        return clean, []
    return parts[0], parts[1:]


def _mcp_server_entry(mcp_entrypoint: str = "conv-mesh-mcp", *, enable_gpu_probe: bool = False) -> Dict[str, Any]:
    cmd, args = _split_mcp_entrypoint(mcp_entrypoint)
    env: Dict[str, str] = {
        "CONV_MESH_ENABLE_ACTIVE_WAKEUP": "1",
    }
    if enable_gpu_probe:
        env["CONV_MESH_GPU_PROBE"] = "auto"
    return {
        "command": cmd,
        "args": args,
        "env": env,
    }


def detect_present_ides(repo_root: Path) -> List[str]:
    root = Path(repo_root).expanduser().resolve()
    detected: List[str] = []
    markers = (
        ("antigravity", (".agents/hooks.json", ".agents/plugins", ".agents/rules", ".agents/workflows")),
        ("claude-code", (".claude", "CLAUDE.md")),
        ("gemini-cli", (".gemini",)),
        ("cursor", (".cursor", ".cursorrules")),
        ("codex", (".codex", "AGENTS.md")),
        ("goose", (".goose", ".goosehints")),
        ("vscode", (".vscode",)),
    )
    for ide_name, rels in markers:
        if any((root / r).exists() for r in rels):
            detected.append(ide_name)
    return detected


def _validate_entrypoint(raw: str, name: str) -> str:
    val = str(raw or "").strip()
    if not val:
        raise ValueError(f"{name} must not be empty")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val):
        raise ValueError(f"{name} contains forbidden control characters")
    return val


def _toml_escape_str(text: str) -> str:
    return (
        str(text)
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\t", "\\t")
    )


def _strip_jsonc(raw: str) -> str:
    out: List[str] = []
    n = len(raw)
    i = 0
    in_str = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(raw[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] not in ("\n", "\r"):
                i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                i += 1
            i += 2 if i + 1 < n else 1
            continue
        out.append(ch)
        i += 1
    no_comments = "".join(out)
    out2: List[str] = []
    m = len(no_comments)
    j = 0
    in_str2 = False
    while j < m:
        ch = no_comments[j]
        if in_str2:
            out2.append(ch)
            if ch == "\\" and j + 1 < m:
                out2.append(no_comments[j + 1])
                j += 2
                continue
            if ch == '"':
                in_str2 = False
            j += 1
            continue
        if ch == '"':
            in_str2 = True
            out2.append(ch)
            j += 1
            continue
        if ch == ",":
            k = j + 1
            while k < m and no_comments[k] in (" ", "\t", "\r", "\n"):
                k += 1
            if k < m and no_comments[k] in ("}", "]"):
                j += 1
                continue
        out2.append(ch)
        j += 1
    return "".join(out2)


def _read_json_dict(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        return {}
    raw_text = path.read_text(encoding="utf-8")
    if not raw_text.strip():
        return {}
    try:
        parsed = json.loads(raw_text)
    except ValueError:
        try:
            parsed = json.loads(_strip_jsonc(raw_text))
        except ValueError as exc:
            raise ValueError(f"Refusing to overwrite malformed JSON config '{path}': {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"Refusing to overwrite non-object JSON config '{path}'")
    return parsed


def _ensure_contained_write_target(path: Path, repo_root: Path) -> None:
    root_res = repo_root.resolve()
    cur = path
    for ancestor in (cur, *cur.parents):
        if ancestor == root_res:
            break
        if ancestor.is_symlink():
            res_anc = ancestor.resolve()
            if not res_anc.is_relative_to(root_res):
                raise ValueError(f"Refusing to write through symlink outside repo root: {ancestor}")
    res_target = path.resolve()
    if not res_target.is_relative_to(root_res):
        raise ValueError(f"Refusing to write config outside repo root: {path}")


def _write_json_atomic(path: Path, data: Dict[str, Any], *, repo_root: Path) -> None:
    _ensure_contained_write_target(path, repo_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    _ensure_contained_write_target(path, repo_root)
    payload = (json.dumps(data, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}.tmp")
    with open(tmp, "wb") as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _write_text_atomic(path: Path, text: str, *, repo_root: Path) -> None:
    _ensure_contained_write_target(path, repo_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    _ensure_contained_write_target(path, repo_root)
    payload = text.replace("\r\n", "\n").encode("utf-8")
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}.tmp")
    with open(tmp, "wb") as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _merge_hook_entry(existing: Any, cmd: str, matcher: str = "") -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = list(existing) if isinstance(existing, list) else []
    for entry in items:
        if isinstance(entry, dict):
            if str(entry.get("command") or "").strip() == cmd:
                if matcher == "" and entry.get("matcher") == "*":
                    entry["matcher"] = ""
                elif matcher and entry.get("matcher") in ("", "*", None):
                    entry["matcher"] = matcher
                return items
            hooks_list = entry.get("hooks")
            if isinstance(hooks_list, list):
                for h in hooks_list:
                    if isinstance(h, dict) and str(h.get("command") or "").strip() == cmd:
                        if matcher == "" and entry.get("matcher") == "*":
                            entry["matcher"] = ""
                        elif matcher and entry.get("matcher") in ("", "*", None):
                            entry["matcher"] = matcher
                        return items
    items.append(
        {
            "matcher": matcher,
            "hooks": [{"type": "command", "command": cmd}],
        }
    )
    return items


def _merge_flat_hook_entry(existing: Any, cmd: str) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = list(existing) if isinstance(existing, list) else []
    for entry in items:
        if isinstance(entry, dict):
            if str(entry.get("command") or "").strip() == cmd:
                return items
            hooks_list = entry.get("hooks")
            if isinstance(hooks_list, list):
                for h in hooks_list:
                    if isinstance(h, dict) and str(h.get("command") or "").strip() == cmd:
                        return items
    items.append({"type": "command", "command": cmd})
    return items


def _upsert_codex_toml_mcp(existing_text: str, mcp_entry: Dict[str, Any]) -> str:
    cmd = str(mcp_entry.get("command") or "conv-mesh-mcp")
    args = [str(a) for a in (mcp_entry.get("args") or ())]
    args_toml = "[" + ", ".join(f'"{_toml_escape_str(a)}"' for a in args) + "]"
    env_map = dict(mcp_entry.get("env") or {"CONV_MESH_ENABLE_ACTIVE_WAKEUP": "1"})
    block_lines = [
        "[mcp_servers.conv_mesh]",
        f'command = "{_toml_escape_str(cmd)}"',
        f"args = {args_toml}",
        "",
        "[mcp_servers.conv_mesh.env]",
    ]
    for k, v in env_map.items():
        block_lines.append(f'{k} = "{_toml_escape_str(str(v))}"')
    block_text = "\n".join(block_lines) + "\n"

    clean_existing = existing_text.replace("\r\n", "\n")
    if not clean_existing.strip():
        return block_text

    lines = clean_existing.splitlines(keepends=True)
    kept: List[str] = []
    skip_section = False
    replaced = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and not stripped.startswith("[["):
            hdr = stripped.strip("[]").strip()
            if hdr in ("mcp_servers.conv_mesh", "mcp_servers.conv_mesh.env") or hdr.startswith("mcp_servers.conv_mesh."):
                if not replaced:
                    kept.append(block_text)
                    replaced = True
                skip_section = True
                continue
            skip_section = False
        if not skip_section:
            kept.append(line)

    merged = "".join(kept)
    if not replaced:
        if merged and not merged.endswith("\n"):
            merged += "\n"
        if merged and not merged.endswith("\n\n"):
            merged += "\n"
        merged += block_text
    return merged


def get_ide_guidance(
    ide_names: Sequence[str],
    *,
    mcp_entrypoint: str = "conv-mesh-mcp",
    enable_gpu_probe: bool = False,
) -> List[Dict[str, str]]:
    guidance: List[Dict[str, str]] = []
    if "goose" in ide_names:
        cmd, args = _split_mcp_entrypoint(mcp_entrypoint)
        yaml_cmd = json.dumps(cmd, ensure_ascii=True, allow_nan=False)
        yaml_args = json.dumps(args, ensure_ascii=True, allow_nan=False)
        gpu_env_line = '      CONV_MESH_GPU_PROBE: "auto"\n' if enable_gpu_probe else ""
        snippet = (
            "# Add under extensions in ~/.config/goose/config.yaml\n"
            "extensions:\n"
            "  conv-mesh:\n"
            "    name: conv-mesh\n"
            "    type: stdio\n"
            f"    cmd: {yaml_cmd}\n"
            f"    args: {yaml_args}\n"
            "    envs:\n"
            '      CONV_MESH_ENABLE_ACTIVE_WAKEUP: "1"\n'
            f"{gpu_env_line}"
            "    enabled: true\n"
        )
        guidance.append(
            {
                "ide": "goose",
                "target": "~/.config/goose/config.yaml",
                "note": (
                    "Goose loads MCP extensions from global ~/.config/goose/config.yaml "
                    "(workspace sidecars are not autoloaded). Add the snippet below there."
                ),
                "snippet": snippet,
            }
        )
    return guidance


def _read_text_quiet(path: Path) -> str:
    if not path.is_file():
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _read_toml_validated(path: Path) -> str:
    if not path.is_file():
        return ""
    raw_text = path.read_text(encoding="utf-8")
    if not raw_text.strip():
        return ""
    try:
        tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Refusing to overwrite malformed TOML config '{path}': {exc}") from exc
    return raw_text


def build_ide_plan(
    repo_root: Path,
    ide_names: Sequence[str],
    *,
    hook_entrypoint: str = "conv-mesh-hook",
    mcp_entrypoint: str = "conv-mesh-mcp",
    with_skills: bool = False,
    enable_gpu_probe: bool = False,
    claude_shared: bool = False,
) -> List[Dict[str, Any]]:
    """Build deterministic merge plans for each requested IDE."""
    root = Path(repo_root).expanduser().resolve()
    clean_hook_ep = _validate_entrypoint(hook_entrypoint, "hook_entrypoint")
    clean_mcp_ep = _validate_entrypoint(mcp_entrypoint, "mcp_entrypoint")
    pre_cmd = _hook_cmd("pretool", hook_entrypoint=clean_hook_ep)
    post_cmd = _hook_cmd("posttool", hook_entrypoint=clean_hook_ep)
    preinv_cmd = _hook_cmd("preinvocation", hook_entrypoint=clean_hook_ep)
    stop_cmd = _hook_cmd("stop", hook_entrypoint=clean_hook_ep)
    mcp_entry = _mcp_server_entry(clean_mcp_ep, enable_gpu_probe=bool(enable_gpu_probe))
    plans: List[Dict[str, Any]] = []

    for ide in ide_names:
        if ide == "antigravity":
            hooks_p = root / ".agents" / "hooks.json"
            h_doc = _read_json_dict(hooks_p)
            cm_hooks = dict(h_doc.get("conv-mesh") or {}) if isinstance(h_doc.get("conv-mesh"), dict) else {}
            cm_hooks["PreToolUse"] = _merge_hook_entry(cm_hooks.get("PreToolUse"), pre_cmd, matcher=_TIGHT_TOOL_MATCHER)
            cm_hooks["PostToolUse"] = _merge_hook_entry(cm_hooks.get("PostToolUse"), post_cmd, matcher=_TIGHT_TOOL_MATCHER)
            cm_hooks["PreInvocation"] = _merge_flat_hook_entry(cm_hooks.get("PreInvocation"), preinv_cmd)
            cm_hooks["Stop"] = _merge_flat_hook_entry(cm_hooks.get("Stop"), stop_cmd)
            h_doc["conv-mesh"] = cm_hooks
            plans.append({"ide": ide, "path": hooks_p, "format": "json", "content": h_doc})

            plugin_dir = root / ".agents" / "plugins" / "conv-mesh"
            plugin_manifest_p = plugin_dir / "plugin.json"
            p_doc = _read_json_dict(plugin_manifest_p)
            p_doc.setdefault("name", "conv-mesh")
            p_doc.setdefault("displayName", "Conv Mesh")
            p_doc["version"] = str(_PKG_VERSION)
            p_doc.setdefault(
                "description",
                "Local multi-agent concurrency plane: compute slots, lockfile OCC, Git worktree merge queue, and peer mailbox.",
            )
            p_doc.setdefault("author", {"name": "Conv Mesh Contributors"})
            p_doc.setdefault(
                "suggestedPrompts",
                [
                    "Open the Conv Mesh dashboard to inspect active compute slots, worktrees, and peer messages",
                    "Check workspace status and claim a lockfile lease or compute slot before running a heavy build",
                    "Create an isolated Git worktree for this feature and coordinate merges with parallel sessions",
                ],
            )
            plans.append({"ide": ide, "path": plugin_manifest_p, "format": "json", "content": p_doc})

            mcp_p = plugin_dir / "mcp_config.json"
            m_doc = _read_json_dict(mcp_p)
            servers = dict(m_doc.get("mcpServers") or {}) if isinstance(m_doc.get("mcpServers"), dict) else {}
            servers["conv-mesh"] = mcp_entry
            m_doc["mcpServers"] = servers
            plans.append({"ide": ide, "path": mcp_p, "format": "json", "content": m_doc})

        elif ide == "claude-code":
            cfg_p = root / ".claude" / ("settings.json" if claude_shared else "settings.local.json")
            c_doc = _read_json_dict(cfg_p)
            c_hooks = dict(c_doc.get("hooks") or {}) if isinstance(c_doc.get("hooks"), dict) else {}
            c_hooks["PreToolUse"] = _merge_hook_entry(c_hooks.get("PreToolUse"), pre_cmd, matcher="")
            c_hooks["PostToolUse"] = _merge_hook_entry(c_hooks.get("PostToolUse"), post_cmd, matcher="")
            c_doc["hooks"] = c_hooks
            plans.append({"ide": ide, "path": cfg_p, "format": "json", "content": c_doc})

            mcp_p = root / ".mcp.json"
            m_doc = _read_json_dict(mcp_p)
            servers = dict(m_doc.get("mcpServers") or {}) if isinstance(m_doc.get("mcpServers"), dict) else {}
            servers["conv-mesh"] = mcp_entry
            m_doc["mcpServers"] = servers
            plans.append({"ide": ide, "path": mcp_p, "format": "json", "content": m_doc})

        elif ide == "gemini-cli":
            cfg_p = root / ".gemini" / "settings.json"
            g_doc = _read_json_dict(cfg_p)
            g_hooks = dict(g_doc.get("hooks") or {}) if isinstance(g_doc.get("hooks"), dict) else {}
            g_hooks["BeforeTool"] = _merge_hook_entry(g_hooks.get("BeforeTool"), pre_cmd, matcher="")
            g_hooks["AfterTool"] = _merge_hook_entry(g_hooks.get("AfterTool"), post_cmd, matcher="")
            g_doc["hooks"] = g_hooks
            servers = dict(g_doc.get("mcpServers") or {}) if isinstance(g_doc.get("mcpServers"), dict) else {}
            servers["conv-mesh"] = mcp_entry
            g_doc["mcpServers"] = servers
            plans.append({"ide": ide, "path": cfg_p, "format": "json", "content": g_doc})

        elif ide == "cursor":
            hooks_p = root / ".cursor" / "hooks.json"
            cu_doc = _read_json_dict(hooks_p)
            cu_doc.setdefault("version", 1)
            cu_hooks = dict(cu_doc.get("hooks") or {}) if isinstance(cu_doc.get("hooks"), dict) else {}
            # Retain preToolUse with empty matcher so file edits and shell commands fire once without beforeShellExecution
            pre_list = list(cu_hooks.get("preToolUse") or []) if isinstance(cu_hooks.get("preToolUse"), list) else []
            found_pre = False
            for x in pre_list:
                if isinstance(x, dict) and str(x.get("command") or "").strip() == pre_cmd:
                    if x.get("matcher") in ("*", _CURSOR_FILE_EDIT_MATCHER, None):
                        x["matcher"] = ""
                    found_pre = True
            if not found_pre:
                pre_list.append({"matcher": "", "command": pre_cmd})
            cu_hooks["preToolUse"] = pre_list

            for ev_name, cmd_str in (
                ("afterShellExecution", post_cmd),
                ("afterFileEdit", post_cmd),
            ):
                ev_list = list(cu_hooks.get(ev_name) or []) if isinstance(cu_hooks.get(ev_name), list) else []
                if not any(isinstance(x, dict) and str(x.get("command") or "").strip() == cmd_str for x in ev_list):
                    ev_list.append({"command": cmd_str})
                cu_hooks[ev_name] = ev_list
            cu_doc["hooks"] = cu_hooks
            plans.append({"ide": ide, "path": hooks_p, "format": "json", "content": cu_doc})

            mcp_p = root / ".cursor" / "mcp.json"
            m_doc = _read_json_dict(mcp_p)
            servers = dict(m_doc.get("mcpServers") or {}) if isinstance(m_doc.get("mcpServers"), dict) else {}
            servers["conv-mesh"] = mcp_entry
            m_doc["mcpServers"] = servers
            plans.append({"ide": ide, "path": mcp_p, "format": "json", "content": m_doc})

        elif ide == "codex":
            toml_p = root / ".codex" / "config.toml"
            toml_text = _upsert_codex_toml_mcp(_read_toml_validated(toml_p), mcp_entry)
            plans.append({"ide": ide, "path": toml_p, "format": "text", "content": toml_text})

            mcp_p = root / ".mcp.json"
            m_doc = _read_json_dict(mcp_p)
            servers = dict(m_doc.get("mcpServers") or {}) if isinstance(m_doc.get("mcpServers"), dict) else {}
            servers["conv-mesh"] = mcp_entry
            m_doc["mcpServers"] = servers
            plans.append({"ide": ide, "path": mcp_p, "format": "json", "content": m_doc})

        elif ide == "goose":
            # Goose loads MCP extensions globally from ~/.config/goose/config.yaml;
            # guidance is returned in apply_ide_configs() instead of writing an inert workspace sidecar.
            pass

        elif ide == "vscode":
            mcp_p = root / ".vscode" / "mcp.json"
            v_doc = _read_json_dict(mcp_p)
            servers = dict(v_doc.get("servers") or {}) if isinstance(v_doc.get("servers"), dict) else {}
            servers["conv-mesh"] = {
                "type": "stdio",
                "command": mcp_entry["command"],
                "args": list(mcp_entry["args"]),
                "env": dict(mcp_entry["env"]),
            }
            v_doc["servers"] = servers
            plans.append({"ide": ide, "path": mcp_p, "format": "json", "content": v_doc})

        elif ide == "generic":
            from conv_mesh.community import render_compact_rule_block, upsert_delimited_block

            mcp_p = root / ".mcp.json"
            m_doc = _read_json_dict(mcp_p)
            servers = dict(m_doc.get("mcpServers") or {}) if isinstance(m_doc.get("mcpServers"), dict) else {}
            servers["conv-mesh"] = mcp_entry
            m_doc["mcpServers"] = servers
            plans.append({"ide": ide, "path": mcp_p, "format": "json", "content": m_doc})

            ag_p = root / "AGENTS.md"
            merged_ag = upsert_delimited_block(_read_text_quiet(ag_p), render_compact_rule_block("generic"))
            plans.append({"ide": ide, "path": ag_p, "format": "text", "content": merged_ag})

    if with_skills:
        from conv_mesh.community import (
            SKILL_SPECS,
            load_skill_markdown,
            render_compact_rule_block,
            render_cursor_mdc_rule,
            upsert_delimited_block,
        )

        loaded_skills = [(dir_name, load_skill_markdown(slug)) for slug, dir_name in SKILL_SPECS]
        for ide in ide_names:
            if ide in ("antigravity", "codex", "generic"):
                for dir_name, md_txt in loaded_skills:
                    plans.append(
                        {
                            "ide": ide,
                            "path": root / ".agents" / "skills" / dir_name / "SKILL.md",
                            "format": "text",
                            "content": md_txt,
                        }
                    )
            elif ide == "claude-code":
                for dir_name, md_txt in loaded_skills:
                    plans.append(
                        {
                            "ide": ide,
                            "path": root / ".claude" / "skills" / dir_name / "SKILL.md",
                            "format": "text",
                            "content": md_txt,
                        }
                    )
            elif ide == "gemini-cli":
                for dir_name, md_txt in loaded_skills:
                    plans.append(
                        {
                            "ide": ide,
                            "path": root / ".gemini" / "skills" / dir_name / "SKILL.md",
                            "format": "text",
                            "content": md_txt,
                        }
                    )
            elif ide == "cursor":
                plans.append(
                    {
                        "ide": ide,
                        "path": root / ".cursor" / "rules" / "conv-mesh.mdc",
                        "format": "text",
                        "content": render_cursor_mdc_rule(),
                    }
                )
            elif ide == "vscode":
                cop_p = root / ".github" / "copilot-instructions.md"
                merged = upsert_delimited_block(_read_text_quiet(cop_p), render_compact_rule_block("vscode"))
                plans.append({"ide": ide, "path": cop_p, "format": "text", "content": merged})
            elif ide == "goose":
                gh_p = root / ".goosehints"
                merged = upsert_delimited_block(_read_text_quiet(gh_p), render_compact_rule_block("goose"))
                plans.append({"ide": ide, "path": gh_p, "format": "text", "content": merged})

    return plans


def apply_ide_configs(
    repo_root: Path,
    ide_target: str,
    *,
    dry_run: bool = False,
    hook_entrypoint: str = "conv-mesh-hook",
    mcp_entrypoint: str = "conv-mesh-mcp",
    with_skills: bool = False,
    enable_gpu_probe: bool = False,
    claude_shared: bool = False,
) -> Dict[str, Any]:
    root = Path(repo_root).expanduser().resolve()
    clean = str(ide_target or "auto").strip().lower()
    if clean == "all":
        targets = list(SUPPORTED_IDES)
    elif clean == "auto":
        targets = detect_present_ides(root)
        if not targets:
            targets = ["claude-code", "vscode"]
    else:
        requested = [x.strip().lower() for x in clean.split(",") if x.strip()]
        invalid = [x for x in requested if x not in SUPPORTED_IDES]
        if invalid:
            raise ValueError(f"Unsupported IDE target(s): {invalid}. Supported: {list(SUPPORTED_IDES)}")
        targets = requested

    plans = build_ide_plan(
        root,
        targets,
        hook_entrypoint=hook_entrypoint,
        mcp_entrypoint=mcp_entrypoint,
        with_skills=with_skills,
        enable_gpu_probe=enable_gpu_probe,
        claude_shared=claude_shared,
    )
    dedup_by_path: Dict[str, Dict[str, Any]] = {}
    for item in plans:
        key = str(item["path"]).replace("\\", "/")
        dedup_by_path[key] = item

    written: List[Dict[str, str]] = []
    for key in sorted(dedup_by_path.keys()):
        item = dedup_by_path[key]
        path = Path(item["path"])
        if not dry_run:
            if item["format"] == "json":
                _write_json_atomic(path, item["content"], repo_root=root)
            else:
                _write_text_atomic(path, str(item["content"]), repo_root=root)
        written.append(
            {
                "ide": str(item["ide"]),
                "path": key,
                "format": str(item["format"]),
                "action": "dry_run" if dry_run else "written",
            }
        )

    guidance = get_ide_guidance(targets, mcp_entrypoint=mcp_entrypoint, enable_gpu_probe=bool(enable_gpu_probe))
    return {
        "ok": True,
        "mode": clean,
        "resolved_ides": targets,
        "with_skills": bool(with_skills),
        "enable_gpu_probe": bool(enable_gpu_probe),
        "claude_shared": bool(claude_shared),
        "dry_run": bool(dry_run),
        "files": written,
        "guidance": guidance,
        "platform": sys.platform,
    }
