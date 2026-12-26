"""Cross-host hook wire-protocol adapter across agentic IDEs and CLIs."""

from __future__ import annotations

import os
import re
import sys

_FLAT_ARG_KEYS = (
    "command",
    "CommandLine",
    "commandLine",
    "command_line",
    "cmd",
    "file_path",
    "filePath",
    "path",
    "Path",
    "TargetFile",
    "target_file",
    "TargetPath",
    "targetPath",
    "edits",
    "Edits",
    "replacements",
    "ReplacementChunks",
    "old_string",
    "new_string",
    "oldString",
    "newString",
    "old_str",
    "new_str",
    "TargetContent",
    "ReplacementContent",
    "StartLine",
    "EndLine",
    "patch",
    "diff",
    "input",
    "expected_sha256",
    "file_sha256",
)
_APPLY_PATCH_FILE_RE = re.compile(
    r"^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+?)\s*$|^\*\*\*\s+Move\s+to:\s*(.+?)\s*$",
    re.MULTILINE,
)
_UNIFIED_DIFF_FILE_RE = re.compile(r"^\+\+\+\s+(?:b/)?([^\t\r\n]+)", re.MULTILINE)


def _decode_file_uri_local(raw: str) -> str:
    s = str(raw or "").strip()
    if not s.lower().startswith("file://"):
        return s
    from urllib.parse import unquote as _url_unquote, urlparse as _urlparse

    parsed = _urlparse(s)
    if parsed.netloc and parsed.netloc.lower() != "localhost":
        return ""
    path_str = _url_unquote(parsed.path or "")
    if len(path_str) >= 3 and path_str[0] == "/" and path_str[1].isalpha() and path_str[2] == ":":
        path_str = path_str[1:]
    return path_str


def _extract_patch_file_paths(raw_patch: str) -> List[str]:
    text = str(raw_patch or "")
    if not text or ("\n" not in text and "***" not in text and "+++" not in text):
        return []
    found: List[str] = []
    for m in _APPLY_PATCH_FILE_RE.finditer(text):
        cand = (m.group(1) or m.group(2) or "").strip()
        if cand and cand != "/dev/null":
            found.append(cand)
    if not found:
        for m in _UNIFIED_DIFF_FILE_RE.finditer(text):
            cand = m.group(1).strip()
            if cand and cand != "/dev/null":
                found.append(cand)
    return found

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Dict, List, Optional, Set, Tuple

SESSION_ENV_VARS: Tuple[str, ...] = (
    "CONV_MESH_HOLDER_ID",
    "ANTIGRAVITY_CONVERSATION_ID",
    "CLAUDE_CODE_SESSION_ID",
    "CLAUDE_SESSION_ID",
    "GEMINI_CLI_SESSION_ID",
    "CURSOR_COMPOSER_ID",
    "CODEX_SESSION_ID",
    "GOOSE_SESSION_ID",
    "VSCODE_AGENT_SESSION_ID",
)

_COMMAND_TOOL_NAMES = frozenset(
    {
        "run_command",
        "bash",
        "execute_command",
        "shell",
        "terminal",
        "run_shell_command",
        "shell_command",
        "run_terminal_cmd",
        "run_in_terminal",
        "exec_command",
        "developer__shell",
    }
)
_FILE_EDIT_TOOL_NAMES = frozenset(
    {
        "edit_file",
        "write_file",
        "replace_file_content",
        "multi_replace_file_content",
        "write_to_file",
        "edit",
        "write",
        "multiedit",
        "notebookedit",
        "replace",
        "edit_in_file",
        "apply_patch",
        "str_replace",
        "str_replace_editor",
        "create_file",
        "patch_file",
        "text_editor",
        "developer__text_editor",
        "write_file_content",
        "strreplace",
        "multistrreplace",
        "delete",
        "replace_string_in_file",
        "multi_replace_string_in_file",
    }
)

_BEFORE_AFTER_TOOL_EVENTS = frozenset({"BeforeTool", "AfterTool", "BeforeAgent", "AfterAgent"})
_CURSOR_EVENTS = frozenset(
    {
        "beforeShellExecution",
        "afterShellExecution",
        "beforeMCPExecution",
        "afterMCPExecution",
        "afterFileEdit",
        "beforeReadFile",
        "preToolUse",
        "postToolUse",
    }
)


_AGENT_PLUGINS_1_1_ENV_VALUES = frozenset({"agent_plugins_1_1", "agent-plugins-1.1", "portable_1_1"})


def is_antigravity_payload(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    return any(
        k in payload
        for k in ("toolCall", "transcriptPath", "artifactDirectoryPath", "workspacePaths", "hookEventName", "conversationId")
    )


def detect_host_schema(payload: Any) -> str:
    env_schema = os.environ.get("CONV_MESH_WIRE_SCHEMA", "").strip().lower()
    if env_schema in _AGENT_PLUGINS_1_1_ENV_VALUES:
        return "agent_plugins_1_1"
    if is_antigravity_payload(payload):
        return "antigravity"
    if isinstance(payload, dict):
        ev = str(payload.get("hook_event_name") or payload.get("event") or "").strip()
        if ev in _BEFORE_AFTER_TOOL_EVENTS or "mcp_context" in payload:
            return "gemini_cli"
        if (
            ev in _CURSOR_EVENTS
            or "composer_id" in payload
            or "generation_id" in payload
            or "cursor_version" in payload
            or "workspace_roots" in payload
        ):
            return "cursor"
        if "codex_session_id" in payload or ("turn_id" in payload and "thread_id" in payload):
            return "codex"
        if "goose_session_id" in payload or "extension_name" in payload:
            return "goose"
        if "vscode_session_id" in payload or "workspaceFolders" in payload:
            return "vscode"
        if (
            "tool_profile" in payload
            or ("hook_event_name" in payload and "continuation_active" in payload)
            or (
                payload.get("hook_event_name") == "PostToolUse"
                and "tool_result" in payload
                and "tool_response" not in payload
            )
        ):
            return "agent_plugins_1_1"
        if "tool_name" in payload or "tool_input" in payload or "hook_event_name" in payload:
            if os.environ.get("GEMINI_CLI_SESSION_ID", "").strip():
                return "gemini_cli"
            return "claude_code"
    return "generic"


def _collect_candidate_dicts(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    tc = payload.get("toolCall")
    if isinstance(tc, dict):
        if isinstance(tc.get("args"), dict):
            out.append(tc["args"])
        if isinstance(tc.get("arguments"), dict):
            out.append(tc["arguments"])
        out.append(tc)
    for k in ("tool_input", "toolInput", "args", "arguments", "parameters", "input"):
        sub = payload.get(k)
        if isinstance(sub, dict):
            out.append(sub)
    out.append(payload)
    return out


def extract_tool_name(payload: Dict[str, Any]) -> str:
    tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    raw = str(
        tc.get("name")
        or payload.get("tool_name")
        or payload.get("toolName")
        or payload.get("name")
        or ""
    ).strip()
    if raw:
        return raw
    ev = str(payload.get("hook_event_name") or payload.get("event") or "").strip()
    if ev in ("beforeShellExecution", "afterShellExecution"):
        return "shell"
    if ev == "afterFileEdit":
        return "edit_file"
    return ""


def is_command_tool(tool_name: str) -> bool:
    return str(tool_name or "").strip().lower() in _COMMAND_TOOL_NAMES


def is_file_edit_tool(tool_name: str) -> bool:
    return str(tool_name or "").strip().lower() in _FILE_EDIT_TOOL_NAMES


def extract_tool_args(payload: Dict[str, Any]) -> Dict[str, Any]:
    tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    for cand in (
        tc.get("args"),
        tc.get("arguments"),
        payload.get("tool_input"),
        payload.get("toolInput"),
        payload.get("args"),
        payload.get("arguments"),
        payload.get("parameters"),
        payload.get("input"),
    ):
        if isinstance(cand, dict):
            return cand
    if any(k in payload for k in _FLAT_ARG_KEYS):
        return {k: payload[k] for k in _FLAT_ARG_KEYS if k in payload}
    return {}


def extract_command_line(args: Dict[str, Any]) -> str:
    for key in ("CommandLine", "commandLine", "command_line", "command", "cmd"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return ""


def extract_target_files(payload: Dict[str, Any]) -> List[str]:
    if not isinstance(payload, dict):
        return []
    found: List[str] = []
    seen: Set[str] = set()

    def _add(raw_val: Any) -> None:
        if isinstance(raw_val, str):
            s = raw_val.strip()
            if s.lower().startswith("file://"):
                s = _decode_file_uri_local(s).strip()
            if s and s not in seen:
                seen.add(s)
                found.append(s)

    for d in _collect_candidate_dicts(payload):
        for key in (
            "Path",
            "TargetFile",
            "file_path",
            "filePath",
            "target_file",
            "TargetPath",
            "targetPath",
            "path",
            "notebook_path",
            "filename",
        ):
            _add(d.get(key))
        for list_key in ("Paths", "TargetFiles", "file_paths", "filePaths", "target_files", "paths", "files", "replacements"):
            items = d.get(list_key)
            if isinstance(items, (list, tuple)):
                for item in items:
                    if isinstance(item, dict):
                        for sub_k in (
                            "Path",
                            "TargetFile",
                            "file_path",
                            "filePath",
                            "target_file",
                            "TargetPath",
                            "targetPath",
                            "path",
                        ):
                            _add(item.get(sub_k))
                    else:
                        _add(item)
        for patch_key in ("patch", "diff", "input"):
            raw_patch = d.get(patch_key)
            if isinstance(raw_patch, str):
                for pf in _extract_patch_file_paths(raw_patch):
                    _add(pf)
    return found


def extract_conversation_id(payload: Optional[Dict[str, Any]] = None) -> str:
    if isinstance(payload, dict):
        for key in (
            "conversationId",
            "conversation_id",
            "session_id",
            "sessionId",
            "composer_id",
            "generation_id",
            "codex_session_id",
            "goose_session_id",
            "vscode_session_id",
            "thread_id",
        ):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        conv = payload.get("conversation")
        if isinstance(conv, dict):
            cid = conv.get("id") or conv.get("conversationId")
            if isinstance(cid, str) and cid.strip():
                return cid.strip()
    for env_key in SESSION_ENV_VARS:
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    return f"pid_{os.getppid()}"


def extract_parent_run_id(payload: Optional[Dict[str, Any]] = None) -> str:
    if isinstance(payload, dict):
        for key in (
            "parentRunId",
            "parent_run_id",
            "parentConversationId",
            "parent_conversation_id",
            "orchestratorRunId",
            "orchestrator_run_id",
            "swarmId",
            "swarm_id",
            "runId",
            "run_id",
        ):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        conv = payload.get("conversation")
        if isinstance(conv, dict):
            for key in (
                "parentRunId",
                "parent_run_id",
                "parentConversationId",
                "parent_conversation_id",
                "swarmId",
                "swarm_id",
                "runId",
                "run_id",
            ):
                val = conv.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()
    for env_key in (
        "CONV_MESH_PARENT_RUN_ID",
        "CONV_MESH_PARENT_CID",
        "ANTIGRAVITY_PARENT_CONVERSATION_ID",
        "CONV_MESH_SWARM_ID",
    ):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    return ""


def extract_root_conversation_id(payload: Optional[Dict[str, Any]] = None) -> str:
    if isinstance(payload, dict):
        for key in ("rootConversationId", "root_conversation_id"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        conv = payload.get("conversation")
        if isinstance(conv, dict):
            for key in ("rootConversationId", "root_conversation_id"):
                val = conv.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()
    env_root = os.environ.get("CONV_MESH_ROOT_CID", "").strip()
    if env_root:
        return env_root
    return extract_parent_run_id(payload)


def extract_intent_summary(payload: Optional[Dict[str, Any]], args: Optional[Dict[str, Any]], fallback: str) -> str:
    for container in (args, payload):
        if not isinstance(container, dict):
            continue
        for key in ("intentSummary", "intent_summary", "Instruction", "Description", "summary", "description"):
            val = container.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()[:160]
    return str(fallback or "")[:160]


def _normalize_event_name(raw_event: str, default_event: str) -> str:
    clean = str(raw_event or "").strip()
    if not clean:
        return default_event
    low = clean.lower()
    if low in ("beforetool", "beforeshellexecution", "beforemcpexecution", "pretooluse", "pre-tool-use"):
        return "PreToolUse"
    if low in ("aftertool", "aftershellexecution", "aftermcpexecution", "afterfileedit", "posttooluse", "post-tool-use"):
        return "PostToolUse"
    if low in ("preinvocation", "pre-invocation", "pre_invocation"):
        return "PreInvocation"
    if low in ("userpromptsubmit", "user-prompt-submit", "user_prompt_submit"):
        return "UserPromptSubmit"
    if low in ("sessionstart", "session-start", "session_start"):
        return "SessionStart"
    if low in ("stop",):
        return "Stop"
    return clean


def _detect_payload_error(payload: Dict[str, Any]) -> bool:
    if payload.get("error") or payload.get("is_error") or payload.get("isError"):
        return True
    status_val = str(payload.get("status") or "").strip().lower()
    if status_val in ("error", "failed", "failure"):
        return True
    for exit_k in ("exit_code", "exitCode"):
        ec = payload.get(exit_k)
        if ec is not None and not isinstance(ec, bool):
            try:
                if int(ec) != 0:
                    return True
            except (TypeError, ValueError):
                pass
    for resp_key in ("tool_response", "tool_result"):
        tool_resp = payload.get(resp_key)
        if isinstance(tool_resp, dict):
            if tool_resp.get("is_error") or tool_resp.get("isError") or tool_resp.get("error"):
                return True
            tr_status = str(tool_resp.get("status") or "").strip().lower()
            if tr_status in ("error", "failed", "failure"):
                return True
            for exit_k in ("exit_code", "exitCode"):
                tr_ec = tool_resp.get(exit_k)
                if tr_ec is not None and not isinstance(tr_ec, bool):
                    try:
                        if int(tr_ec) != 0:
                            return True
                    except (TypeError, ValueError):
                        pass
    return False


def _extract_workspace_paths(payload: Dict[str, Any]) -> List[str]:
    raw_ws = (
        payload.get("workspacePaths")
        or payload.get("workspace_paths")
        or payload.get("workspace_roots")
        or payload.get("workspaceFolders")
        or []
    )
    out: List[str] = []
    if isinstance(raw_ws, list):
        for item in raw_ws:
            if isinstance(item, str) and item.strip():
                out.append(item.strip())
            elif isinstance(item, dict):
                p = str(item.get("path") or item.get("fsPath") or item.get("uri") or "").strip()
                if p.lower().startswith("file://"):
                    p = _decode_file_uri_local(p)
                if p:
                    out.append(p)
    return out


def normalize_hook_input(payload: Any, *, default_event: str = "PreToolUse") -> Dict[str, Any]:
    if not isinstance(payload, dict):
        return {
            "host_schema": "generic",
            "hook_event": default_event,
            "tool_name": "",
            "tool_args": {},
            "command_line": "",
            "target_files": [],
            "conversation_id": extract_conversation_id(None),
            "parent_run_id": extract_parent_run_id(None),
            "root_conversation_id": extract_root_conversation_id(None),
            "cwd_hint": "",
            "workspace_paths": [],
            "has_error": False,
            "release_lease": False,
            "raw_payload": {},
        }
    tool_name = extract_tool_name(payload)
    tool_args = extract_tool_args(payload)
    ws_paths = _extract_workspace_paths(payload)
    raw_event = str(
        payload.get("hookEventName")
        or payload.get("hook_event_name")
        or payload.get("event")
        or ""
    ).strip()
    event_name = _normalize_event_name(raw_event, default_event)
    return {
        "host_schema": detect_host_schema(payload),
        "hook_event": event_name,
        "tool_name": tool_name,
        "tool_args": tool_args,
        "command_line": extract_command_line(tool_args),
        "target_files": extract_target_files(payload),
        "conversation_id": extract_conversation_id(payload),
        "parent_run_id": extract_parent_run_id(payload),
        "root_conversation_id": extract_root_conversation_id(payload),
        "cwd_hint": str(payload.get("cwd") or "").strip(),
        "workspace_paths": ws_paths,
        "has_error": _detect_payload_error(payload),
        "release_lease": bool(payload.get("releaseLease") or payload.get("release_lease") or False),
        "raw_payload": payload,
    }


def should_emit_empty_stdout(
    payload: Any,
    adapted_out: Any,
    *,
    hook_event: str = "PreToolUse",
) -> bool:
    _ = hook_event
    return detect_host_schema(payload) == "agent_plugins_1_1" and isinstance(adapted_out, dict) and not adapted_out


def adapt_hook_output(
    payload: Any,
    result: Dict[str, Any],
    *,
    hook_event: str = "PreToolUse",
) -> Dict[str, Any]:
    schema = detect_host_schema(payload)
    emit_add_ctx = os.environ.get("CONV_MESH_HOOK_EMIT_ADDITIONAL_CONTEXT") == "1"
    ev = _normalize_event_name(hook_event, "PreToolUse")

    if ev in ("PreInvocation", "UserPromptSubmit", "SessionStart"):
        add_ctx = str(result.get("additionalContext") or result.get("additional_context") or "").strip()
        if not add_ctx:
            return {}
        if schema == "antigravity":
            return {"injectSteps": [{"systemMessage": {"systemMessage": add_ctx}}]}
        if schema == "agent_plugins_1_1":
            return {"additional_context": add_ctx}
        if schema == "claude_code":
            cc_ev = "UserPromptSubmit" if ev == "PreInvocation" else ev
            return {
                "hookSpecificOutput": {
                    "hookEventName": cc_ev,
                    "additionalContext": add_ctx,
                }
            }
        if schema == "gemini_cli":
            return {
                "hookSpecificOutput": {
                    "hookEventName": "BeforeAgent",
                    "additionalContext": add_ctx,
                }
            }
        if schema == "cursor":
            return {"agent_message": add_ctx, "agentMessage": add_ctx}
        return {"additionalContext": add_ctx}

    if ev == "Stop":
        dec = str(result.get("decision") or "").strip().lower()
        if schema in ("antigravity", "agent_plugins_1_1"):
            if dec == "continue":
                out_stop: Dict[str, Any] = {"decision": "continue"}
                if result.get("reason"):
                    out_stop["reason"] = str(result["reason"])
                return out_stop
            return {}
        if dec in ("continue", "block"):
            out_stop_other: Dict[str, Any] = {"decision": dec}
            if result.get("reason"):
                out_stop_other["reason"] = str(result["reason"])
            return out_stop_other
        return {}

    if ev == "PostToolUse":
        if schema == "agent_plugins_1_1":
            add_ctx = str(result.get("additionalContext") or result.get("additional_context") or "").strip()
            return {"additional_context": add_ctx} if add_ctx else {}
        if schema == "antigravity" and not emit_add_ctx:
            add_ctx = str(result.get("additionalContext") or "").strip()
            violations = result.get("violations") or []
            if add_ctx or violations:
                summary = add_ctx.replace("\n", " | ")[:240]
                sys.stderr.write(f"[CONV_MESH POSTTOOL] violations={len(violations)}: {summary}\n")
            out: Dict[str, Any] = {}
            if "overwriteResult" in result:
                out["overwriteResult"] = result["overwriteResult"]
            return out
        if schema == "claude_code":
            add_ctx = str(result.get("additionalContext") or "").strip()
            if not add_ctx:
                return {}
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "additionalContext": add_ctx,
                }
            }
        if schema == "gemini_cli":
            add_ctx = str(result.get("additionalContext") or "").strip()
            if not add_ctx:
                return {}
            return {
                "hookSpecificOutput": {
                    "hookEventName": "AfterTool",
                    "additionalContext": add_ctx,
                }
            }
        if schema == "cursor":
            add_ctx = str(result.get("additionalContext") or "").strip()
            return {"agent_message": add_ctx, "agentMessage": add_ctx} if add_ctx else {}
        if schema in ("codex", "goose", "vscode"):
            add_ctx = str(result.get("additionalContext") or "").strip()
            return {"additionalContext": add_ctx} if add_ctx else {}
        return {
            k: v
            for k, v in result.items()
            if k not in ("shared_collision", "peer_cid", "peer_intent", "mailbox_advisory")
        }

    # PreToolUse
    if schema == "agent_plugins_1_1":
        dec = str(result.get("decision") or "allow").strip().lower()
        add_ctx = str(result.get("additionalContext") or result.get("additional_context") or "").strip()
        if dec == "deny":
            out_ap: Dict[str, Any] = {"decision": "deny"}
            if result.get("reason"):
                out_ap["reason"] = str(result["reason"])
            if add_ctx:
                out_ap["additional_context"] = add_ctx
            return out_ap
        if dec in ("ask", "force_ask"):
            out_ap = {"decision": "ask"}
            if result.get("reason"):
                out_ap["reason"] = str(result["reason"])
            if add_ctx:
                out_ap["additional_context"] = add_ctx
            return out_ap
        out_ap = {"decision": "allow"}
        if add_ctx:
            out_ap["additional_context"] = add_ctx
        return out_ap

    if schema == "antigravity" and not emit_add_ctx:
        out_ag: Dict[str, Any] = {
            k: result[k]
            for k in ("decision", "reason", "permissionOverrides", "overwrite")
            if k in result
        }
        out_ag.setdefault("decision", "allow")
        add_ctx = str(result.get("additionalContext") or "").strip()
        if add_ctx:
            existing_reason = str(out_ag.get("reason") or "").strip()
            out_ag["reason"] = f"{existing_reason} | {add_ctx}" if existing_reason else add_ctx
            sys.stderr.write(f"[CONV_MESH CONTEXT] {add_ctx}\n")
        return out_ag

    if schema == "claude_code":
        dec = str(result.get("decision") or "allow").strip().lower()
        perm = "deny" if dec == "deny" else ("ask" if dec in ("ask", "force_ask") else "allow")
        hook_out: Dict[str, Any] = {
            "hookEventName": "PreToolUse",
            "permissionDecision": perm,
        }
        if result.get("reason"):
            hook_out["permissionDecisionReason"] = str(result["reason"])
        if result.get("additionalContext"):
            hook_out["additionalContext"] = str(result["additionalContext"])
        if isinstance(result.get("overwrite"), dict):
            hook_out["updatedInput"] = dict(result["overwrite"])
        return {"hookSpecificOutput": hook_out}

    if schema == "gemini_cli":
        dec = str(result.get("decision") or "allow").strip().lower()
        out_gc: Dict[str, Any] = {
            "decision": "deny" if dec == "deny" else ("ask" if dec in ("ask", "force_ask") else "allow"),
        }
        if result.get("reason"):
            out_gc["reason"] = str(result["reason"])
        add_ctx = str(result.get("additionalContext") or "").strip()
        if add_ctx:
            out_gc["hookSpecificOutput"] = {
                "hookEventName": "BeforeTool",
                "additionalContext": add_ctx,
            }
        return out_gc

    if schema == "cursor":
        dec = str(result.get("decision") or "allow").strip().lower()
        perm = "deny" if dec == "deny" else ("ask" if dec in ("ask", "force_ask") else "allow")
        out_cur: Dict[str, Any] = {"permission": perm}
        if result.get("reason"):
            reason_s = str(result["reason"])
            out_cur["user_message"] = reason_s
            out_cur["agent_message"] = reason_s
            out_cur["userMessage"] = reason_s
            out_cur["agentMessage"] = reason_s
        add_ctx = str(result.get("additionalContext") or "").strip()
        if add_ctx:
            prev = str(out_cur.get("agent_message") or "").strip()
            combined = f"{prev} | {add_ctx}" if prev else add_ctx
            out_cur["agent_message"] = combined
            out_cur["agentMessage"] = combined
        return out_cur

    if schema in ("codex", "goose", "vscode"):
        dec = str(result.get("decision") or "allow").strip().lower()
        norm_dec = "deny" if dec == "deny" else ("ask" if dec in ("ask", "force_ask") else "allow")
        out_cgv: Dict[str, Any] = {"decision": norm_dec}
        if result.get("reason"):
            out_cgv["reason"] = str(result["reason"])
        if result.get("additionalContext"):
            out_cgv["additionalContext"] = str(result["additionalContext"])
        return out_cgv

    return {
        k: v
        for k, v in result.items()
        if k not in ("shared_collision", "peer_cid", "peer_intent", "mailbox_advisory")
    }
