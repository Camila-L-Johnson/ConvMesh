"""Non-destructive multi-IDE hook and MCP configuration generators for conv-mesh."""

from __future__ import annotations

import json
import os
import re
import secrets
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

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
    "antigravity": "Antigravity protojson hooks (.agents/hooks.json) and MCP config (.agents/mcp_config.json)",
    "claude-code": "Claude Code hooks (.claude/settings.local.json) and workspace MCP (.mcp.json)",
    "gemini-cli": "Gemini CLI BeforeTool/AfterTool hooks and MCP server (.gemini/settings.json)",
    "cursor": "Cursor lifecycle hooks (preToolUse, beforeShellExecution, afterShellExecution, afterFileEdit) and MCP server (.cursor/mcp.json)",
    "codex": "Codex CLI workspace MCP config (.mcp.json) and config.toml snippet (.codex/conv_mesh_mcp.toml)",
    "goose": "Goose local stdio MCP extension snippet (.goose/conv_mesh_extension.yaml)",
    "vscode": "VS Code MCP stdio server config (.vscode/mcp.json)",
    "generic": "Universal stdio MCP config (.mcp.json) and delimited AGENTS.md rules (Windsurf, Zed, Cline, Roo Code, JetBrains, Neovim, Aider)",
}


def _hook_cmd(event: str, *, hook_entrypoint: str = "conv-mesh-hook") -> str:
    return f"{hook_entrypoint} {event}"


def _mcp_server_entry(mcp_entrypoint: str = "conv-mesh-mcp") -> Dict[str, Any]:
    return {
        "command": mcp_entrypoint,
        "args": [],
        "env": {
            "CONV_MESH_ENABLE_ACTIVE_WAKEUP": "1",
        },
    }


def detect_present_ides(repo_root: Path) -> List[str]:
    root = Path(repo_root).expanduser().resolve()
    detected: List[str] = []
    markers = (
        ("antigravity", (".agents",)),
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
    return re.sub(r",(\s*[}\]])", r"\1", no_comments)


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


def _merge_hook_entry(existing: Any, cmd: str, matcher: str = "*") -> List[Dict[str, Any]]:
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
    items.append(
        {
            "matcher": matcher,
            "hooks": [{"type": "command", "command": cmd}],
        }
    )
    return items


def _read_text_quiet(path: Path) -> str:
    if not path.is_file():
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def build_ide_plan(
    repo_root: Path,
    ide_names: Sequence[str],
    *,
    hook_entrypoint: str = "conv-mesh-hook",
    mcp_entrypoint: str = "conv-mesh-mcp",
    with_skills: bool = False,
) -> List[Dict[str, Any]]:
    """Build deterministic merge plans for each requested IDE."""
    root = Path(repo_root).expanduser().resolve()
    clean_hook_ep = _validate_entrypoint(hook_entrypoint, "hook_entrypoint")
    clean_mcp_ep = _validate_entrypoint(mcp_entrypoint, "mcp_entrypoint")
    pre_cmd = _hook_cmd("pretool", hook_entrypoint=clean_hook_ep)
    post_cmd = _hook_cmd("posttool", hook_entrypoint=clean_hook_ep)
    mcp_entry = _mcp_server_entry(clean_mcp_ep)
    plans: List[Dict[str, Any]] = []

    for ide in ide_names:
        if ide == "antigravity":
            hooks_p = root / ".agents" / "hooks.json"
            h_doc = _read_json_dict(hooks_p)
            h_hooks = dict(h_doc.get("hooks") or {}) if isinstance(h_doc.get("hooks"), dict) else {}
            h_hooks["PreToolUse"] = _merge_hook_entry(h_hooks.get("PreToolUse"), pre_cmd)
            h_hooks["PostToolUse"] = _merge_hook_entry(h_hooks.get("PostToolUse"), post_cmd)
            h_doc["hooks"] = h_hooks
            plans.append({"ide": ide, "path": hooks_p, "format": "json", "content": h_doc})

            mcp_p = root / ".agents" / "mcp_config.json"
            m_doc = _read_json_dict(mcp_p)
            servers = dict(m_doc.get("mcpServers") or {}) if isinstance(m_doc.get("mcpServers"), dict) else {}
            servers["conv-mesh"] = mcp_entry
            m_doc["mcpServers"] = servers
            plans.append({"ide": ide, "path": mcp_p, "format": "json", "content": m_doc})

        elif ide == "claude-code":
            cfg_p = root / ".claude" / "settings.local.json"
            c_doc = _read_json_dict(cfg_p)
            c_hooks = dict(c_doc.get("hooks") or {}) if isinstance(c_doc.get("hooks"), dict) else {}
            c_hooks["PreToolUse"] = _merge_hook_entry(c_hooks.get("PreToolUse"), pre_cmd)
            c_hooks["PostToolUse"] = _merge_hook_entry(c_hooks.get("PostToolUse"), post_cmd)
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
            g_hooks["BeforeTool"] = _merge_hook_entry(g_hooks.get("BeforeTool"), pre_cmd)
            g_hooks["AfterTool"] = _merge_hook_entry(g_hooks.get("AfterTool"), post_cmd)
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
            for ev_name, cmd_str in (
                ("preToolUse", pre_cmd),
                ("beforeShellExecution", pre_cmd),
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
            toml_p = root / ".codex" / "conv_mesh_mcp.toml"
            toml_text = (
                "# Add this section to ~/.codex/config.toml or .codex/config.toml\n"
                "[mcp_servers.conv_mesh]\n"
                f'command = "{_toml_escape_str(clean_mcp_ep)}"\n'
                "args = []\n"
                "\n"
                "[mcp_servers.conv_mesh.env]\n"
                'CONV_MESH_ENABLE_ACTIVE_WAKEUP = "1"\n'
            )
            plans.append({"ide": ide, "path": toml_p, "format": "text", "content": toml_text})

            mcp_p = root / ".mcp.json"
            m_doc = _read_json_dict(mcp_p)
            servers = dict(m_doc.get("mcpServers") or {}) if isinstance(m_doc.get("mcpServers"), dict) else {}
            servers["conv-mesh"] = mcp_entry
            m_doc["mcpServers"] = servers
            plans.append({"ide": ide, "path": mcp_p, "format": "json", "content": m_doc})

        elif ide == "goose":
            yaml_p = root / ".goose" / "conv_mesh_extension.yaml"
            yaml_cmd = json.dumps(clean_mcp_ep, ensure_ascii=True, allow_nan=False)
            yaml_text = (
                "# Import into Goose extensions (~/.config/goose/config.yaml)\n"
                "extensions:\n"
                "  conv-mesh:\n"
                "    name: conv-mesh\n"
                "    type: stdio\n"
                f"    cmd: {yaml_cmd}\n"
                "    args: []\n"
                "    envs:\n"
                '      CONV_MESH_ENABLE_ACTIVE_WAKEUP: "1"\n'
                "    enabled: true\n"
            )
            plans.append({"ide": ide, "path": yaml_p, "format": "text", "content": yaml_text})

        elif ide == "vscode":
            mcp_p = root / ".vscode" / "mcp.json"
            v_doc = _read_json_dict(mcp_p)
            servers = dict(v_doc.get("servers") or {}) if isinstance(v_doc.get("servers"), dict) else {}
            servers["conv-mesh"] = {
                "type": "stdio",
                "command": clean_mcp_ep,
                "args": [],
                "env": {
                    "CONV_MESH_ENABLE_ACTIVE_WAKEUP": "1",
                },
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

    return {
        "ok": True,
        "mode": clean,
        "resolved_ides": targets,
        "with_skills": bool(with_skills),
        "dry_run": bool(dry_run),
        "files": written,
        "platform": sys.platform,
    }
