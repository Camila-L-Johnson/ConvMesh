"""Zero-dependency POSIX and PowerShell command tokenizer for hook rule matching."""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Dict, List, Optional, Sequence, Tuple

_HEREDOC_OP_RE = re.compile(r"<<-?\s*(?:'([A-Za-z0-9_]+)'|\"([A-Za-z0-9_]+)\"|([A-Za-z0-9_]+))")
_ENV_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")

_GENERIC_WRAPPERS = frozenset({"env", "sudo", "nohup", "time", "nice", "command", "exec", "wsl", "timeout"})
_WSL_VALUE_FLAGS = frozenset({"-d", "--distribution", "-u", "--user", "--cd", "--shell-type"})
_WSL_LIFECYCLE_FLAGS = frozenset({"--shutdown", "-t", "--terminate"})
_WSL_INFO_FLAGS = frozenset(
    {
        "-l",
        "--list",
        "-v",
        "--verbose",
        "--status",
        "--unregister",
        "--export",
        "--import",
        "--install",
        "--update",
        "--version",
        "-h",
        "--help",
    }
)
_TIMEOUT_VALUE_FLAGS = frozenset({"-k", "--kill-after", "-s", "--signal"})
_UV_POETRY_GLOBAL_VALUE_FLAGS = frozenset(
    {"--directory", "-C", "--project", "--python", "-p", "--config-file", "--cache-dir", "--python-preference", "--color"}
)
_UV_POETRY_RUN_VALUE_FLAGS = frozenset(
    {
        "--directory",
        "-C",
        "--project",
        "--python",
        "-p",
        "--with",
        "--with-editable",
        "--with-requirements",
        "--from",
        "--env-file",
        "--group",
        "--extra",
        "--package",
        "--index",
        "--default-index",
    }
)
_NPX_VALUE_FLAGS = frozenset({"-p", "--package", "--userconfig", "--cache"})
_SHELL_WRAPPER_FLAGS: Dict[str, frozenset[str]] = {
    "bash": frozenset({"-c", "-lc"}),
    "sh": frozenset({"-c", "-lc"}),
    "zsh": frozenset({"-c", "-lc"}),
    "dash": frozenset({"-c", "-lc"}),
    "cmd": frozenset({"/c", "/k"}),
    "powershell": frozenset({"-command", "-c"}),
    "pwsh": frozenset({"-command", "-c"}),
}
_PYTHON_CMDS = frozenset({"python", "python3", "pythonw", "py"})
_PYTHON_VERSIONED_RE = re.compile(r"^python(?:3(?:\.\d+)*t?|2(?:\.\d+)*)?w?$")
_POSIX_SHELLS = frozenset({"bash", "sh", "zsh", "dash"})
_SUDO_VALUE_FLAGS = frozenset({"-u", "-g", "-c", "-h", "-p", "-r", "-t", "-u", "--user", "--group", "--chdir", "--prompt"})
_NICE_VALUE_FLAGS = frozenset({"-n", "--adjustment"})
_TIME_VALUE_FLAGS = frozenset({"-f", "-o", "--format", "--output"})
_EXEC_VALUE_FLAGS = frozenset({"-a"})
_PYTHON_VALUE_FLAGS = frozenset({"-w", "-x", "--check-hash-based-pycs"})
_CTRL_FLOW_HEADS = frozenset(
    {"if", "elif", "elseif", "else", "while", "until", "for", "foreach", "switch", "try", "catch", "finally", "do"}
)
_CTRL_FLOW_PREFIXES = ("if(", "elseif(", "while(", "for(", "foreach(", "switch(")
_NON_EXEC_DATA_HEADS = frozenset(
    {
        "echo",
        "printf",
        "write-output",
        "write-host",
        "write-verbose",
        "write-debug",
        "write-information",
        "write-warning",
        "write-error",
        "out-string",
        "out-host",
        "out-null",
        "out-file",
        "rg",
        "grep",
        "findstr",
        "cat",
        "select-string",
        "sls",
    }
)


def cmd_stem(raw_tok: str) -> str:
    s = str(raw_tok or "").strip()
    if not s:
        return ""
    s = s.replace("\\", "/").rstrip("/")
    base = s.rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".bat", ".cmd", ".ps1"):
        if base.endswith(ext):
            base = base[: -len(ext)]
            break
    return base


def script_stem(raw_tok: str) -> str:
    s = str(raw_tok or "").strip().replace("\\", "/")
    if not s:
        return ""
    base = s.rsplit("/", 1)[-1].lower()
    for ext in (".py", ".sh", ".ps1", ".js", ".ts"):
        if base.endswith(ext):
            return base[: -len(ext)]
    return base


def strip_heredocs(cmd: str) -> str:
    if "<<" not in cmd:
        return cmd
    lines = cmd.splitlines(keepends=True)
    kept: List[str] = []
    pending_delims: List[str] = []
    for line in lines:
        if pending_delims:
            if line.strip() == pending_delims[0]:
                pending_delims.pop(0)
            continue
        kept.append(line)
        quote: Optional[str] = None
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if quote is not None:
                if quote == "'" and ch == "'":
                    quote = None
                elif quote == '"':
                    if ch == "\\" and i + 1 < n and line[i + 1] in ('"', "\\"):
                        i += 2
                        continue
                    if ch == '"':
                        quote = None
                i += 1
                continue
            if ch in ("'", '"'):
                quote = ch
                i += 1
                continue
            if ch == "#":
                break
            if ch == "<" and i + 1 < n and line[i + 1] == "<":
                if i + 2 < n and line[i + 2] == "<":
                    i += 3
                    continue
                m = _HEREDOC_OP_RE.match(line, i)
                if m:
                    delim = m.group(1) or m.group(2) or m.group(3)
                    if delim:
                        pending_delims.append(delim)
                    i = m.end()
                    continue
            i += 1
    return "".join(kept)


def split_segments(cmd: str) -> List[Tuple[List[Tuple[str, bool]], str, str]]:
    segments: List[Tuple[List[Tuple[str, bool]], str, str]] = []
    tokens: List[Tuple[str, bool]] = []
    buf: List[str] = []
    in_tok = False
    tok_quoted = False
    quote: Optional[str] = None
    n = len(cmd)
    i = 0
    seg_start = 0

    def _flush_tok() -> None:
        nonlocal in_tok, tok_quoted
        if in_tok:
            tokens.append(("".join(buf), tok_quoted))
            buf.clear()
            in_tok = False
            tok_quoted = False

    def _emit_seg(sep: str, sep_end: int) -> None:
        nonlocal tokens, seg_start
        _flush_tok()
        if tokens or sep in ("\n", ";;", ";&", ";;&"):
            segments.append((tokens, sep, cmd[seg_start:i]))
            tokens = []
        seg_start = sep_end

    while i < n:
        ch = cmd[i]
        if quote is not None:
            if quote == "'":
                if ch == "'":
                    quote = None
                else:
                    buf.append(ch)
                i += 1
                continue
            if ch == "\\" and i + 1 < n and cmd[i + 1] in ('"', "\\", "$", "`"):
                buf.append(cmd[i + 1])
                i += 2
                continue
            if ch == "\\" and i + 1 < n and cmd[i + 1] == "\n":
                i += 2
                continue
            if ch == '"':
                quote = None
            else:
                buf.append(ch)
            i += 1
            continue
        if ch in ("\\", "`") and i + 1 < n:
            if cmd[i + 1] == "\n":
                i += 2
                continue
            if cmd[i + 1] == "\r" and i + 2 < n and cmd[i + 2] == "\n":
                i += 3
                continue
        if ch == "#" and not in_tok:
            while i < n and cmd[i] not in ("\n", "\r"):
                i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            in_tok = True
            tok_quoted = True
            i += 1
            continue
        if ch == "&" and i + 1 < n and cmd[i + 1] == "&":
            _emit_seg("&&", i + 2)
            i += 2
            continue
        if ch == "|" and i + 1 < n and cmd[i + 1] == "|":
            _emit_seg("||", i + 2)
            i += 2
            continue
        if ch == "\r":
            sep_end = i + 2 if (i + 1 < n and cmd[i + 1] == "\n") else i + 1
            _emit_seg("\n", sep_end)
            i = sep_end
            continue
        if ch == ";" and i + 1 < n:
            if cmd[i + 1] == ";":
                if i + 2 < n and cmd[i + 2] == "&":
                    _emit_seg(";;&", i + 3)
                    i += 3
                    continue
                _emit_seg(";;", i + 2)
                i += 2
                continue
            if cmd[i + 1] == "&":
                _emit_seg(";&", i + 2)
                i += 2
                continue
        if ch in (";", "|", "&", "\n"):
            _emit_seg(ch, i + 1)
            i += 1
            continue
        if ch == ")" and in_tok and tok_quoted:
            _flush_tok()
            in_tok = True
            buf.append(ch)
            i += 1
            continue
        if ch.isspace():
            _flush_tok()
            i += 1
            continue
        in_tok = True
        buf.append(ch)
        i += 1
    _emit_seg("", n)
    return [seg for seg in segments if seg[0] or seg[1] in (";;", ";&", ";;&")]


def _extract_cmd_substitutions_non_sq(text: str) -> List[str]:
    out: List[str] = []
    n = len(text)
    i = 0
    quote: Optional[str] = None
    while i < n:
        ch = text[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if ch == "\\" and i + 1 < n and text[i + 1] in ('"', "\\", "$", "`"):
                i += 2
                continue
            if ch == '"':
                quote = None
                i += 1
                continue
        else:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "#" and (i == 0 or text[i - 1].isspace()):
                while i < n and text[i] not in ("\n", "\r"):
                    i += 1
                continue
            if ch in ("'", '"'):
                quote = ch
                i += 1
                continue
        if ch == "$" and i + 1 < n and text[i + 1] == "(":
            start = i + 2
            j = start
            p_depth = 1
            sub_q: Optional[str] = None
            while j < n and p_depth > 0:
                sch = text[j]
                if sub_q == "'":
                    if sch == "'":
                        sub_q = None
                    j += 1
                    continue
                if sub_q == '"':
                    if sch == "\\" and j + 1 < n and text[j + 1] in ('"', "\\", "$", "`"):
                        j += 2
                        continue
                    if sch == '"':
                        sub_q = None
                    j += 1
                    continue
                if sch == "\\" and j + 1 < n:
                    j += 2
                    continue
                if sch in ("'", '"'):
                    sub_q = sch
                    j += 1
                    continue
                if sch == "(":
                    p_depth += 1
                elif sch == ")":
                    p_depth -= 1
                    if p_depth == 0:
                        break
                j += 1
            if p_depth == 0:
                payload = text[start:j].strip()
                if payload:
                    out.append(payload)
                i = j + 1
                continue
            payload = text[start:].strip()
            if payload:
                out.append(payload)
            break
        if ch == "`":
            start = i + 1
            j = start
            buf_bt: List[str] = []
            closed = False
            while j < n:
                bch = text[j]
                if bch == "\\" and j + 1 < n and text[j + 1] in ("`", "\\", "$", '"'):
                    buf_bt.append(text[j + 1])
                    j += 2
                    continue
                if bch == "`":
                    closed = True
                    break
                buf_bt.append(bch)
                j += 1
            payload = "".join(buf_bt).strip()
            if payload:
                out.append(payload)
            if closed:
                i = j + 1
                continue
            break
        i += 1
    return out


def _extract_unquoted_brace_blocks(tokens: List[Tuple[str, bool]]) -> List[List[Tuple[str, bool]]]:
    blocks: List[List[Tuple[str, bool]]] = []
    cur_blk: List[Tuple[str, bool]] = []
    brace_d = 0
    param_d = 0
    for tt, tq in tokens:
        if tq:
            if brace_d > 0:
                cur_blk.append((tt, True))
            continue
        cur_buf: List[str] = []
        ci = 0
        tlen = len(tt)
        while ci < tlen:
            ch = tt[ci]
            if param_d > 0:
                if ch == "{":
                    param_d += 1
                elif ch == "}":
                    param_d -= 1
                ci += 1
                continue
            if brace_d == 0 and ch == "$" and ci + 1 < tlen and tt[ci + 1] == "{":
                param_d = 1
                ci += 2
                continue
            if ch == "{":
                if brace_d == 0:
                    cur_buf.clear()
                    brace_d = 1
                else:
                    cur_buf.append(ch)
                    brace_d += 1
            elif ch == "}":
                if brace_d > 1:
                    cur_buf.append(ch)
                    brace_d -= 1
                elif brace_d == 1:
                    if cur_buf:
                        cur_blk.append(("".join(cur_buf), False))
                        cur_buf.clear()
                    if cur_blk:
                        blocks.append(cur_blk)
                        cur_blk = []
                    brace_d = 0
            elif brace_d > 0:
                cur_buf.append(ch)
            ci += 1
        if brace_d > 0 and cur_buf:
            cur_blk.append(("".join(cur_buf), False))
    if brace_d > 0 and cur_blk:
        blocks.append(cur_blk)
    return blocks


def _extract_unquoted_paren_blocks(tokens: List[Tuple[str, bool]]) -> List[List[Tuple[str, bool]]]:
    blocks: List[List[Tuple[str, bool]]] = []
    cur_blk: List[Tuple[str, bool]] = []
    paren_d = 0
    brace_d = 0
    param_d = 0
    for tt, tq in tokens:
        if tq:
            if paren_d > 0 and brace_d == 0:
                cur_blk.append((tt, True))
            continue
        cur_buf: List[str] = []
        ci = 0
        tlen = len(tt)
        while ci < tlen:
            ch = tt[ci]
            if param_d > 0:
                if ch == "{":
                    param_d += 1
                elif ch == "}":
                    param_d -= 1
                ci += 1
                continue
            if brace_d > 0:
                if ch == "{":
                    brace_d += 1
                elif ch == "}":
                    brace_d -= 1
                if paren_d > 0:
                    cur_buf.append(ch)
                ci += 1
                continue
            if ch == "$" and ci + 1 < tlen and tt[ci + 1] == "{":
                if paren_d > 0:
                    cur_buf.append("${")
                    ci += 2
                    continue
                param_d = 1
                ci += 2
                continue
            if ch == "{":
                brace_d = 1
                if paren_d > 0:
                    cur_buf.append(ch)
                ci += 1
                continue
            if ch in ("$", "@") and ci + 1 < tlen and tt[ci + 1] == "(" and paren_d == 0:
                cur_buf.clear()
                paren_d = 1
                ci += 2
                continue
            if ch == "(":
                if paren_d == 0:
                    is_method_call = (
                        ci > 0
                        and "." in tt[:ci]
                        and tt[ci - 1] not in ("$", "@", "(", "!", "=", "&", "|", ";", "{")
                    )
                    if is_method_call:
                        ci += 1
                        continue
                    cur_buf.clear()
                    paren_d = 1
                else:
                    cur_buf.append(ch)
                    paren_d += 1
            elif ch == ")":
                if paren_d > 1:
                    cur_buf.append(ch)
                    paren_d -= 1
                elif paren_d == 1:
                    if cur_buf:
                        cur_blk.append(("".join(cur_buf), False))
                        cur_buf.clear()
                    if cur_blk:
                        blocks.append(cur_blk)
                        cur_blk = []
                    paren_d = 0
            elif paren_d > 0:
                cur_buf.append(ch)
            ci += 1
        if paren_d > 0 and cur_buf:
            cur_blk.append(("".join(cur_buf), False))
    if paren_d > 0 and cur_blk:
        blocks.append(cur_blk)
    return blocks


def _unwrap_case_pattern_tokens(tokens: List[Tuple[str, bool]]) -> Optional[List[Tuple[str, bool]]]:
    if not tokens:
        return None
    tok0_str, tok0_q = tokens[0]
    if (
        (not tok0_q)
        and tok0_str == "("
        and len(tokens) >= 3
        and not tokens[1][1]
        and not tokens[2][1]
        and tokens[2][0].startswith(")")
    ):
        tail = tokens[2][0][1:]
        spaced_out: List[Tuple[str, bool]] = []
        if tail:
            spaced_out.append((tail, False))
        spaced_out.extend(tokens[3:])
        return spaced_out
    starts_unclosed = (not tok0_q) and tok0_str.startswith("(") and (")" not in tok0_str)
    for k, (tt, tq) in enumerate(tokens):
        if tq:
            continue
        p_close = tt.find(")")
        if p_close == -1:
            continue
        p_open = tt.find("(")
        if p_open != -1 and 0 < p_open < p_close:
            continue
        if k > 0 and starts_unclosed:
            return None
        tail = tt[p_close + 1 :]
        out: List[Tuple[str, bool]] = []
        if tail:
            out.append((tail, False))
        out.extend(tokens[k + 1 :])
        return out
    return None


def _eval_segment_tokens(
    tokens: List[Tuple[str, bool]],
    *,
    depth: int,
    out: List[Dict[str, Any]],
    case_stack: Optional[List[bool]] = None,
    allow_case_pattern: bool = True,
    raw_seg: str = "",
) -> None:
    if not tokens or depth > 6:
        return
    if case_stack is None:
        case_stack = []
    work = list(tokens)
    if case_stack and case_stack[-1] and allow_case_pattern:
        while work:
            tok0, q0 = work[0]
            if q0:
                break
            stripped0 = tok0.lstrip("{&")
            if not stripped0:
                work.pop(0)
                continue
            if stripped0 != tok0:
                work[0] = (stripped0, False)
            break
        if not work:
            return
        if not work[0][1] and cmd_stem(work[0][0]) == "esac":
            case_stack.pop()
            if work[1:]:
                _eval_segment_tokens(
                    work[1:],
                    depth=depth + 1,
                    out=out,
                    case_stack=case_stack,
                    allow_case_pattern=False,
                    raw_seg=raw_seg,
                )
            return
        arm_toks = _unwrap_case_pattern_tokens(work)
        if arm_toks is not None:
            case_stack[-1] = False
            if arm_toks:
                _eval_segment_tokens(
                    arm_toks,
                    depth=depth + 1,
                    out=out,
                    case_stack=case_stack,
                    allow_case_pattern=False,
                    raw_seg=raw_seg,
                )
            return

    while work:
        tok0, q0 = work[0]
        if q0:
            break
        stripped0 = tok0.lstrip("({&")
        if not stripped0:
            work.pop(0)
            continue
        if stripped0 != tok0:
            work[0] = (stripped0, False)
        break
    if not work:
        return

    has_unquoted_case = any((not tq) and cmd_stem(tt) == "case" for tt, tq in work)
    if not has_unquoted_case:
        while work:
            tok_last, q_last = work[-1]
            if q_last:
                break
            stripped_last = tok_last.rstrip(")}")
            if not stripped_last:
                work.pop()
                continue
            if stripped_last != tok_last:
                work[-1] = (stripped_last, False)
            break
    if not work:
        return

    tokens = work
    idx = 0
    n = len(tokens)
    env_vars: List[Tuple[str, str]] = []
    while idx < n:
        tok_text, tok_quoted = tokens[idx]
        if not tok_quoted:
            stripped_lead = tok_text.lstrip("({&")
            if not stripped_lead:
                idx += 1
                continue
            if stripped_lead != tok_text:
                tokens[idx] = (stripped_lead, False)
                tok_text = stripped_lead
            m_env = _ENV_ASSIGN_RE.match(tok_text)
            if m_env:
                env_vars.append((m_env.group(1), m_env.group(2)))
                idx += 1
                continue
        stem = cmd_stem(tok_text)
        if stem in _GENERIC_WRAPPERS:
            idx += 1
            if stem == "env":
                while idx < n and not tokens[idx][1] and tokens[idx][0].startswith("-"):
                    flag = tokens[idx][0]
                    if flag == "--":
                        idx += 1
                        break
                    if flag in ("-S", "--split-string") and idx + 1 < n:
                        split_payload = tokens[idx + 1][0]
                        if depth + 1 <= 4:
                            out.extend(extract_invoked_commands(split_payload, _depth=depth + 1))
                        return
                    if flag.startswith("-S") and len(flag) > 2:
                        split_payload = flag[2:]
                        if depth + 1 <= 4:
                            out.extend(extract_invoked_commands(split_payload, _depth=depth + 1))
                        return
                    if flag.startswith("--split-string="):
                        split_payload = flag.split("=", 1)[1]
                        if depth + 1 <= 4:
                            out.extend(extract_invoked_commands(split_payload, _depth=depth + 1))
                        return
                    if flag in ("-u", "--unset", "-C", "--chdir") and idx + 1 < n:
                        idx += 2
                    else:
                        idx += 1
            elif stem == "sudo":
                while idx < n and not tokens[idx][1] and tokens[idx][0].startswith("-"):
                    flag = tokens[idx][0]
                    if flag == "--":
                        idx += 1
                        break
                    if flag.lower() in _SUDO_VALUE_FLAGS and idx + 1 < n:
                        idx += 2
                    else:
                        idx += 1
            elif stem == "nice":
                while idx < n and not tokens[idx][1] and tokens[idx][0].startswith("-"):
                    flag = tokens[idx][0]
                    if flag == "--":
                        idx += 1
                        break
                    if flag.lower() in _NICE_VALUE_FLAGS and idx + 1 < n:
                        idx += 2
                    else:
                        idx += 1
            elif stem == "time":
                while idx < n and not tokens[idx][1] and tokens[idx][0].startswith("-"):
                    flag = tokens[idx][0]
                    if flag == "--":
                        idx += 1
                        break
                    if flag.lower() in _TIME_VALUE_FLAGS and idx + 1 < n:
                        idx += 2
                    else:
                        idx += 1
            elif stem == "exec":
                while idx < n and not tokens[idx][1] and tokens[idx][0].startswith("-"):
                    flag = tokens[idx][0]
                    if flag == "--":
                        idx += 1
                        break
                    if flag.lower() in _EXEC_VALUE_FLAGS and idx + 1 < n:
                        idx += 2
                    else:
                        idx += 1
            elif stem == "command":
                while idx < n and not tokens[idx][1] and tokens[idx][0].startswith("-"):
                    flag = tokens[idx][0]
                    if flag == "--":
                        idx += 1
                        break
                    if flag in ("-v", "-V"):
                        return
                    idx += 1
            elif stem == "nohup":
                if idx < n and not tokens[idx][1] and tokens[idx][0] == "--":
                    idx += 1
            elif stem == "wsl":
                wsl_arg_start = idx
                while idx < n and not tokens[idx][1] and tokens[idx][0].startswith("-"):
                    flag = tokens[idx][0]
                    if flag == "--":
                        idx += 1
                        break
                    flow = flag.lower()
                    if flow in _WSL_LIFECYCLE_FLAGS:
                        out.append(
                            {
                                "command_name": "wsl",
                                "script_stem": "",
                                "args": [tt for tt, _tq in tokens[wsl_arg_start:]],
                                "env_vars": env_vars,
                                "raw_segment": raw_seg,
                            }
                        )
                        return
                    if flow in _WSL_INFO_FLAGS:
                        return
                    if flow in _WSL_VALUE_FLAGS and idx + 1 < n:
                        idx += 2
                    else:
                        idx += 1
                if idx >= n:
                    return
            elif stem == "timeout":
                while idx < n and not tokens[idx][1] and tokens[idx][0].startswith("-"):
                    flag = tokens[idx][0]
                    if flag == "--":
                        idx += 1
                        break
                    if flag.lower() in _TIMEOUT_VALUE_FLAGS and idx + 1 < n:
                        idx += 2
                    else:
                        idx += 1
                if idx < n:
                    idx += 1
                if idx >= n:
                    return
            continue
        if not tok_quoted and stem in ("uv", "poetry"):
            look = idx + 1
            while look < n and not tokens[look][1] and tokens[look][0].startswith("-"):
                gflag = tokens[look][0]
                if gflag == "--":
                    look += 1
                    break
                if gflag.lower() in _UV_POETRY_GLOBAL_VALUE_FLAGS and look + 1 < n:
                    look += 2
                else:
                    look += 1
            if look < n and not tokens[look][1] and tokens[look][0].lower() == "run":
                look += 1
                while look < n and not tokens[look][1] and tokens[look][0].startswith("-"):
                    rflag = tokens[look][0]
                    if rflag == "--":
                        look += 1
                        break
                    if rflag.lower() in _UV_POETRY_RUN_VALUE_FLAGS and look + 1 < n:
                        look += 2
                    else:
                        look += 1
                if look < n:
                    idx = look
                    continue
        if not tok_quoted and stem == "npx":
            look = idx + 1
            while look < n and not tokens[look][1] and tokens[look][0].startswith("-"):
                nflag = tokens[look][0]
                if nflag == "--":
                    look += 1
                    break
                nlow = nflag.lower()
                if nlow in ("-c", "--call") and look + 1 < n:
                    if depth + 1 <= 4:
                        out.extend(extract_invoked_commands(tokens[look + 1][0], _depth=depth + 1))
                    return
                if nlow.startswith("--call="):
                    if depth + 1 <= 4:
                        out.extend(extract_invoked_commands(nflag.split("=", 1)[1], _depth=depth + 1))
                    return
                if nlow in _NPX_VALUE_FLAGS and look + 1 < n:
                    look += 2
                else:
                    look += 1
            if look < n:
                idx = look
                continue
        if (
            not tok_quoted
            and stem in ("then", "do", "else")
            and not any((not tq) and ("{" in tt or "}" in tt) for tt, tq in tokens[idx:])
        ):
            idx += 1
            continue
        break
    if idx >= n:
        return
    if case_stack and n > idx + 1 and not tokens[-1][1] and cmd_stem(tokens[-1][0]) == "esac":
        case_stack.pop()
        tokens = tokens[:-1]
        n = len(tokens)

    head_tok, head_quoted = tokens[idx]
    head = cmd_stem(head_tok)
    rest = tokens[idx + 1 :]

    if not head_quoted and head == "esac":
        if case_stack:
            case_stack.pop()
        if rest:
            _eval_segment_tokens(
                rest,
                depth=depth + 1,
                out=out,
                case_stack=case_stack,
                allow_case_pattern=False,
                raw_seg=raw_seg,
            )
        return

    if not head_quoted and head == "case":
        case_stack.append(True)
        in_idx: Optional[int] = None
        for r_i, (rtok, rquoted) in enumerate(rest):
            if not rquoted and rtok.lower() == "in":
                in_idx = r_i
                break
        if in_idx is not None:
            after_in = rest[in_idx + 1 :]
            has_trailing_esac = False
            if after_in and not after_in[-1][1] and cmd_stem(after_in[-1][0].rstrip(")}")) == "esac":
                has_trailing_esac = True
                after_in = after_in[:-1]
            arm_tokens = _unwrap_case_pattern_tokens(after_in)
            if arm_tokens is not None:
                case_stack[-1] = False
                if arm_tokens:
                    _eval_segment_tokens(
                        arm_tokens,
                        depth=depth + 1,
                        out=out,
                        case_stack=case_stack,
                        allow_case_pattern=False,
                        raw_seg=raw_seg,
                    )
            if has_trailing_esac and case_stack:
                case_stack.pop()
        return

    if not head_quoted and (head in _CTRL_FLOW_HEADS or head_tok.lower().startswith(_CTRL_FLOW_PREFIXES)):
        blocks = _extract_unquoted_brace_blocks(tokens[idx:])
        p_blocks = _extract_unquoted_paren_blocks(tokens[idx:])
        if blocks or p_blocks:
            for blk in blocks:
                _eval_segment_tokens(blk, depth=depth + 1, out=out, case_stack=case_stack, allow_case_pattern=False)
            for pblk in p_blocks:
                _eval_segment_tokens(pblk, depth=depth + 1, out=out, case_stack=case_stack, allow_case_pattern=False)
            if raw_seg and depth + 1 <= 5:
                for sub_cmd in _extract_cmd_substitutions_non_sq(raw_seg):
                    out.extend(extract_invoked_commands(sub_cmd, _depth=depth + 1))
            return

    if not head_quoted and head in _NON_EXEC_DATA_HEADS:
        subst_src = raw_seg if raw_seg else " ".join(tt for tt, tq in rest if not tq)
        if subst_src and depth + 1 <= 5:
            for sub_cmd in _extract_cmd_substitutions_non_sq(subst_src):
                out.extend(extract_invoked_commands(sub_cmd, _depth=depth + 1))
        return

    if not head_quoted and head == "eval" and rest:
        eval_payload = " ".join(tok for tok, _is_q in rest).strip()
        if eval_payload and depth + 1 <= 4:
            out.extend(extract_invoked_commands(eval_payload, _depth=depth + 1))
        return

    if head in _SHELL_WRAPPER_FLAGS:
        trigger_flags = _SHELL_WRAPPER_FLAGS[head]
        r_idx = 0
        while r_idx < len(rest):
            rtok, rquoted = rest[r_idx]
            rlow = rtok.lower()
            is_combined_posix_c = (
                head in _POSIX_SHELLS
                and not rquoted
                and rlow.startswith("-")
                and not rlow.startswith("--")
                and len(rlow) >= 2
                and rlow[1:].isalpha()
                and "c" in rlow[1:]
            )
            if head == "cmd" and (rlow.startswith("/c") or rlow.startswith("/k")) and len(rtok) > 2:
                tail_str = rtok[2:]
                if r_idx + 1 < len(rest):
                    tail_str = tail_str + " " + " ".join(
                        ('"' + tok.replace('"', '\\"') + '"') if is_q else tok
                        for tok, is_q in rest[r_idx + 1 :]
                    )
                if depth + 1 <= 4:
                    out.extend(extract_invoked_commands(tail_str, _depth=depth + 1))
                return
            if (not rquoted) and (rlow in trigger_flags or is_combined_posix_c) and r_idx + 1 < len(rest):
                next_tok, next_quoted = rest[r_idx + 1]
                if next_quoted and head != "cmd":
                    payload_str = next_tok
                elif not next_quoted or (head == "cmd" and len(rest) - (r_idx + 1) > 1):
                    payload_str = " ".join(
                        ('"' + tok.replace('"', '\\"') + '"') if is_q else tok
                        for tok, is_q in rest[r_idx + 1 :]
                    )
                else:
                    payload_str = next_tok
                if depth + 1 <= 4:
                    out.extend(extract_invoked_commands(payload_str, _depth=depth + 1))
                return
            r_idx += 1

    detected_script_stem = ""
    if head in _PYTHON_CMDS or bool(_PYTHON_VERSIONED_RE.match(head)):
        r_idx = 0
        while r_idx < len(rest):
            rtok, rquoted = rest[r_idx]
            if rquoted:
                detected_script_stem = script_stem(rtok)
                break
            rlow = rtok.lower()
            if rlow == "-c" or (rlow.startswith("-c") and len(rlow) > 2):
                break
            if rlow == "-m" or (rlow.startswith("-m") and len(rlow) > 2):
                if rlow == "-m" and r_idx + 1 < len(rest):
                    mod_tok = rest[r_idx + 1][0]
                else:
                    mod_tok = rtok[2:]
                detected_script_stem = mod_tok.rsplit(".", 1)[-1].lower()
                break
            if rlow in _PYTHON_VALUE_FLAGS:
                r_idx += 2
                continue
            if rtok.startswith("-"):
                r_idx += 1
                continue
            detected_script_stem = script_stem(rtok)
            break

    args_list = [tt for tt, _tq in rest]
    out.append(
        {
            "command_name": head,
            "script_stem": detected_script_stem,
            "args": args_list,
            "env_vars": env_vars,
            "raw_segment": raw_seg,
        }
    )

    if not head_quoted and head == "git":
        if raw_seg and depth + 1 <= 5:
            for sub_cmd in _extract_cmd_substitutions_non_sq(raw_seg):
                out.extend(extract_invoked_commands(sub_cmd, _depth=depth + 1))
        return

    for blk in _extract_unquoted_brace_blocks(tokens[idx:]):
        _eval_segment_tokens(blk, depth=depth + 1, out=out, case_stack=case_stack, allow_case_pattern=False)
    for pblk in _extract_unquoted_paren_blocks(tokens[idx:]):
        _eval_segment_tokens(pblk, depth=depth + 1, out=out, case_stack=case_stack, allow_case_pattern=False)
    if raw_seg and depth + 1 <= 5:
        for sub_cmd in _extract_cmd_substitutions_non_sq(raw_seg):
            out.extend(extract_invoked_commands(sub_cmd, _depth=depth + 1))


def extract_invoked_commands(command_line: str, _depth: int = 0) -> List[Dict[str, Any]]:
    cmd = str(command_line or "").strip()
    if not cmd or _depth > 5:
        return []
    stripped = strip_heredocs(cmd)
    segments = split_segments(stripped)
    out: List[Dict[str, Any]] = []
    case_stack: List[bool] = []
    for tokens, sep, raw_seg in segments:
        _eval_segment_tokens(
            tokens,
            depth=_depth,
            out=out,
            case_stack=case_stack,
            allow_case_pattern=True,
            raw_seg=raw_seg,
        )
        if sep in (";;", ";&", ";;&") and case_stack:
            case_stack[-1] = True
    return out


def _rule_matches_invocation(rule: Any, inv: Dict[str, Any]) -> bool:
    cmd_names = tuple(str(x).strip().lower() for x in getattr(rule, "command_names", ()) if str(x).strip())
    stems = tuple(str(x).strip().lower() for x in getattr(rule, "script_stems", ()) if str(x).strip())
    globs = tuple(str(x).strip() for x in getattr(rule, "arg_globs", ()) if str(x).strip())
    if not cmd_names and not stems and not globs:
        return False

    inv_cmd = str(inv.get("command_name") or "").lower()
    inv_stem = str(inv.get("script_stem") or "").lower()
    args_list = [str(a) for a in (inv.get("args") or ())]
    args_joined_low = " ".join(args_list).lower()

    if cmd_names or stems:
        target_hit = (bool(cmd_names) and inv_cmd in cmd_names) or (bool(stems) and bool(inv_stem) and inv_stem in stems)
        if not target_hit:
            return False

    if globs:
        glob_hit = False
        for pat in globs:
            pat_low = pat.lower()
            if fnmatch.fnmatchcase(args_joined_low, pat_low):
                glob_hit = True
                break
            if any(fnmatch.fnmatchcase(a.lower(), pat_low) for a in args_list):
                glob_hit = True
                break
        if not glob_hit:
            return False

    return True


def match_command_rules(command_line: str, rules: Sequence[Any]) -> List[Any]:
    if not command_line or not rules:
        return []
    invocations = extract_invoked_commands(command_line)
    if not invocations:
        return []
    matched: List[Any] = []
    seen_slots: set[str] = set()
    for rule in rules:
        slot = str(getattr(rule, "slot", "") or "").strip().lower()
        if not slot:
            continue
        if any(_rule_matches_invocation(rule, inv) for inv in invocations):
            if slot not in seen_slots:
                seen_slots.add(slot)
                matched.append(rule)
    return matched


def detect_matched_rules(command_line: str, rules: Sequence[Any]) -> List[Any]:
    return match_command_rules(command_line, rules)


_PM_MUTATING_SUBCMDS: Dict[str, Tuple[frozenset[str], Tuple[str, ...]]] = {
    "cargo": (frozenset({"add", "remove", "update"}), ("Cargo.lock",)),
    "npm": (frozenset({"install", "i", "add", "remove", "update", "ci"}), ("package-lock.json",)),
    "pnpm": (frozenset({"install", "i", "add", "remove", "update", "ci"}), ("pnpm-lock.yaml",)),
    "yarn": (frozenset({"install", "add", "remove", "update", "ci"}), ("yarn.lock",)),
    "bun": (frozenset({"install", "i", "add", "remove", "update", "ci"}), ("bun.lockb", "bun.lock")),
    "uv": (frozenset({"add", "remove", "lock", "sync"}), ("uv.lock",)),
    "poetry": (frozenset({"add", "remove", "lock", "update"}), ("poetry.lock",)),
    "bundle": (frozenset({"install", "update"}), ("Gemfile.lock",)),
    "composer": (frozenset({"require", "remove", "update"}), ("composer.lock",)),
}
_PM_QUICK_TOKENS: Tuple[str, ...] = tuple(_PM_MUTATING_SUBCMDS.keys()) + ("go",)
_PM_DIR_FLAGS = frozenset({"--prefix", "--cwd", "--directory", "--project", "--working-dir"})
_PM_MANIFEST_FLAGS = frozenset({"--manifest-path"})
_PM_OTHER_VALUE_FLAGS = frozenset({"-p", "--package", "--config", "--filter", "-f", "--file", "--profile", "--target", "--color"})
_CD_CMDS = frozenset({"cd", "set-location", "sl", "push-location", "pushd"})


def _safe_rel_under_root(raw_rel: str, root_res: Path, *, must_exist: bool) -> Optional[str]:
    clean = str(raw_rel or "").strip().replace("\\", "/")
    if not clean or any(ord(ch) < 0x20 for ch in clean):
        return None
    while clean.startswith("./"):
        clean = clean[2:]
    cand = Path(clean)
    if cand.is_absolute() or ".." in cand.parts:
        return None
    target = root_res / cand
    try:
        cur = root_res
        for part in cand.parts:
            cur = cur / part
            if cur.is_symlink():
                return None
        resolved = target.resolve()
        if not resolved.is_relative_to(root_res):
            return None
        if must_exist and not resolved.is_file():
            return None
        rel = resolved.relative_to(root_res).as_posix()
        return rel if rel and rel != "." else None
    except OSError:
        return None


def _safe_dir_under_root(raw_path: str, root_res: Path, *, is_manifest_file: bool = False) -> Optional[Path]:
    clean = str(raw_path or "").strip().replace("\\", "/")
    if not clean or any(ord(ch) < 0x20 for ch in clean):
        return None
    p = Path(clean)
    if ".." in p.parts:
        return None
    try:
        if p.is_absolute():
            cand = p.resolve()
            if not cand.is_relative_to(root_res):
                return None
        else:
            cur = root_res
            for part in p.parts:
                if part in ("", "."):
                    continue
                cur = cur / part
                if cur.is_symlink():
                    return None
            cand = cur.resolve()
            if not cand.is_relative_to(root_res):
                return None
        if is_manifest_file and not cand.is_dir():
            cand = cand.parent
        return cand if cand.is_dir() and cand.is_relative_to(root_res) else None
    except OSError:
        return None


def _extract_pm_positionals_and_dirs(cmd_name: str, args: Sequence[str]) -> Tuple[List[str], List[Tuple[str, bool]]]:
    positionals: List[str] = []
    dir_specs: List[Tuple[str, bool]] = []
    i = 0
    n = len(args)
    while i < n:
        tok = str(args[i])
        low = tok.lower()
        if tok == "--":
            break
        if cmd_name == "cargo" and not positionals and tok.startswith("+") and len(tok) > 1:
            i += 1
            continue
        if "=" in tok and tok.startswith("-"):
            flag, val = tok.split("=", 1)
            flow = flag.lower()
            if flow in _PM_MANIFEST_FLAGS:
                dir_specs.append((val, True))
            elif flag == "-C" or flow in _PM_DIR_FLAGS or (cmd_name == "composer" and flow == "-d"):
                dir_specs.append((val, False))
            i += 1
            continue
        if low in _PM_MANIFEST_FLAGS and i + 1 < n:
            dir_specs.append((str(args[i + 1]), True))
            i += 2
            continue
        if (tok == "-C" or low in _PM_DIR_FLAGS or (cmd_name == "composer" and low == "-d")) and i + 1 < n:
            dir_specs.append((str(args[i + 1]), False))
            i += 2
            continue
        if low in _PM_OTHER_VALUE_FLAGS and i + 1 < n:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        positionals.append(low)
        i += 1
    return positionals, dir_specs


def infer_command_manifests(
    command_line: str,
    matched_rules: Sequence[Any],
    repo_root: Path,
) -> List[str]:
    """Map lockfile-mutating package-manager invocations and rule manifests to existing repo-relative paths."""
    try:
        root_res = Path(repo_root).expanduser().resolve()
    except OSError:
        return []

    found: set[str] = set()
    for rule in matched_rules or ():
        for raw_m in getattr(rule, "manifests", ()) or ():
            rel = _safe_rel_under_root(str(raw_m), root_res, must_exist=False)
            if rel:
                found.add(rel)

    cmd_str = str(command_line or "").strip()
    if not cmd_str:
        return sorted(found)
    cmd_low = cmd_str.lower()
    if not any(tok in cmd_low for tok in _PM_QUICK_TOKENS):
        return sorted(found)

    invocations = extract_invoked_commands(cmd_str)
    if not invocations:
        return sorted(found)

    one_level_dirs: Optional[List[Path]] = None

    def _get_one_level_dirs() -> List[Path]:
        nonlocal one_level_dirs
        if one_level_dirs is not None:
            return one_level_dirs
        dirs: List[Path] = []
        try:
            for entry in sorted(root_res.iterdir(), key=lambda p: p.name):
                if len(dirs) >= 64:
                    break
                if entry.name.startswith(".") or entry.is_symlink():
                    continue
                if entry.is_dir():
                    dirs.append(entry)
        except OSError:
            pass
        one_level_dirs = dirs
        return dirs

    def _collect_lockfiles(search_dirs: Sequence[Path], lockfiles: Tuple[str, ...]) -> bool:
        hit = False
        for d in search_dirs:
            for lf in lockfiles:
                cand = d / lf
                try:
                    if not cand.is_symlink() and cand.is_file():
                        rel = cand.resolve().relative_to(root_res).as_posix()
                        if rel and rel != ".":
                            found.add(rel)
                            hit = True
                except (OSError, ValueError):
                    continue
        return hit

    cd_dir: Optional[Path] = None
    for inv in invocations:
        cmd_name = str(inv.get("command_name") or "").lower()
        args = [str(a) for a in (inv.get("args") or ())]
        if cmd_name in _CD_CMDS:
            for a in args:
                if a and not a.startswith("-"):
                    cd_dir = _safe_dir_under_root(a, root_res, is_manifest_file=False)
                    break
            continue

        lockfiles: Optional[Tuple[str, ...]] = None
        positionals, dir_specs = _extract_pm_positionals_and_dirs(cmd_name, args)
        if cmd_name == "go":
            if positionals and (
                positionals[0] == "get"
                or (positionals[0] == "mod" and len(positionals) >= 2 and positionals[1] == "tidy")
            ):
                lockfiles = ("go.sum",)
        elif cmd_name in _PM_MUTATING_SUBCMDS:
            mut_subcmds, lf_names = _PM_MUTATING_SUBCMDS[cmd_name]
            if positionals and positionals[0] in mut_subcmds:
                lockfiles = lf_names

        if not lockfiles:
            continue

        if dir_specs:
            valid_dirs: List[Path] = []
            for raw_d, is_mf in dir_specs:
                safe_d = _safe_dir_under_root(raw_d, root_res, is_manifest_file=is_mf)
                if safe_d is not None and safe_d not in valid_dirs:
                    valid_dirs.append(safe_d)
            if valid_dirs:
                matched_explicit = _collect_lockfiles(valid_dirs, lockfiles)
                if not matched_explicit and cmd_name == "cargo":
                    _collect_lockfiles([root_res], lockfiles)
            continue

        if cd_dir is not None:
            matched_cd = _collect_lockfiles([cd_dir], lockfiles)
            if not matched_cd and cmd_name == "cargo":
                _collect_lockfiles([root_res], lockfiles)
            continue

        _collect_lockfiles([root_res] + _get_one_level_dirs(), lockfiles)

    return sorted(found)
