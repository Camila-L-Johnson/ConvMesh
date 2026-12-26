"""Lazy pure-stdlib AST and regex symbol-overlap advisories for conv-mesh.

Strictly opt-in via CONV_MESH_ENABLE_SYMBOL_ADVISORY=1 or [hooks] symbol_advisory = true.
Never imported on the default PreToolUse fast path when disabled.
"""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

_MAX_SOURCE_BYTES = 512 * 1024
_MAX_SYMS_RECORDED = 6
_SYMS_TAG_RE = re.compile(r"\[syms:([A-Za-z0-9_.,-]+)\]")

_RUST_DECL_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?"
    r"(?:fn|struct|enum|trait|type|mod)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_RUST_IMPL_RE = re.compile(
    r"^\s*(?:unsafe\s+)?impl(?:<[^>]*>)?\s+(?:[A-Za-z0-9_:<>]+\s+for\s+)?([A-Za-z_][A-Za-z0-9_]*)\b"
)
_TS_DECL_RE = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:declare\s+)?(?:async\s+)?"
    r"(?:function|class|interface|type|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b"
)
_TS_ARROW_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>"
)
_GO_DECL_RE = re.compile(
    r"^\s*(?:func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)|type\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?:struct|interface))\b"
)
_CPP_DECL_RE = re.compile(
    r"^\s*(?:template\s*<[^>]*>\s*)?(?:class|struct|namespace)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)

_PY_SNIPPET_DEF_RE = re.compile(r"^\s*(?:async\s+def|def|class)\s+([A-Za-z_][A-Za-z0-9_]*)\b", re.MULTILINE)


def _extract_python_spans(source: str) -> List[Tuple[str, int, int]]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    spans: List[Tuple[str, int, int]] = []

    def _visit(nodes: Sequence[ast.AST], prefix: str = "") -> None:
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                qual = f"{prefix}.{node.name}" if prefix else node.name
                start = int(getattr(node, "lineno", 1) or 1)
                end = int(getattr(node, "end_lineno", start) or start)
                spans.append((qual, start, max(start, end)))
                if isinstance(node, ast.ClassDef):
                    _visit(node.body, qual)

    _visit(tree.body)
    return spans


def _extract_brace_spans(source: str, patterns: Sequence[re.Pattern[str]]) -> List[Tuple[str, int, int]]:
    lines = source.splitlines()
    n = len(lines)
    spans: List[Tuple[str, int, int]] = []
    for idx, line in enumerate(lines):
        name = ""
        for pat in patterns:
            m = pat.match(line)
            if m:
                for grp in m.groups():
                    if grp:
                        name = str(grp)
                        break
            if name:
                break
        if not name:
            continue
        start_line = idx + 1
        end_line = start_line
        depth = 0
        opened = False
        for j in range(idx, min(n, idx + 400)):
            cur = lines[j]
            opens = cur.count("{")
            closes = cur.count("}")
            if opens > 0:
                opened = True
            depth += opens - closes
            end_line = j + 1
            if opened and depth <= 0:
                break
            if not opened and cur.rstrip().endswith(";"):
                break
        spans.append((name, start_line, end_line))
    return spans


def extract_symbol_spans(source: str, suffix: str) -> List[Tuple[str, int, int]]:
    """Return (symbol_name, start_line, end_line) spans using pure-stdlib AST or regex."""
    ext = str(suffix or "").strip().lower()
    if ext in (".py", ".pyi"):
        return _extract_python_spans(source)
    if ext == ".rs":
        return _extract_brace_spans(source, (_RUST_DECL_RE, _RUST_IMPL_RE))
    if ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
        return _extract_brace_spans(source, (_TS_DECL_RE, _TS_ARROW_RE))
    if ext == ".go":
        return _extract_brace_spans(source, (_GO_DECL_RE,))
    if ext in (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp"):
        return _extract_brace_spans(source, (_CPP_DECL_RE,))
    return []


def extract_file_symbols(file_path: Path | str, *, source_text: Optional[str] = None) -> List[str]:
    """Extract ordered top-level and class-method symbol names from a source file."""
    path = Path(file_path)
    text = source_text
    if text is None:
        try:
            if not path.is_file() or path.stat().st_size > _MAX_SOURCE_BYTES:
                return []
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []
    seen: set[str] = set()
    out: List[str] = []
    for name, _, _ in extract_symbol_spans(text, path.suffix):
        if name not in seen:
            seen.add(name)
            out.append(name)
    return out


def _collect_edit_line_ranges(tool_args: Mapping[str, Any]) -> List[Tuple[int, int]]:
    ranges: List[Tuple[int, int]] = []

    def _add_pair(obj: Mapping[str, Any]) -> None:
        s_raw = obj.get("StartLine") or obj.get("start_line") or obj.get("startLine")
        e_raw = obj.get("EndLine") or obj.get("end_line") or obj.get("endLine")
        try:
            if s_raw is not None:
                s_val = max(1, int(s_raw))
                e_val = max(s_val, int(e_raw)) if e_raw is not None else s_val
                ranges.append((s_val, e_val))
        except (TypeError, ValueError):
            pass

    _add_pair(tool_args)
    for list_key in ("ReplacementChunks", "Edits", "edits", "chunks"):
        items = tool_args.get(list_key)
        if isinstance(items, (list, tuple)):
            for item in items:
                if isinstance(item, Mapping):
                    _add_pair(item)
    return ranges


def _collect_edit_snippets(tool_args: Mapping[str, Any]) -> List[str]:
    snippets: List[str] = []

    def _add_from(obj: Mapping[str, Any]) -> None:
        for key in (
            "Target",
            "TargetContent",
            "old_string",
            "old_str",
            "Replacement",
            "ReplacementContent",
            "new_string",
            "new_str",
            "Content",
            "CodeContent",
            "content",
        ):
            val = obj.get(key)
            if isinstance(val, str) and val.strip():
                snippets.append(val)

    _add_from(tool_args)
    for list_key in ("ReplacementChunks", "Edits", "edits", "chunks"):
        items = tool_args.get(list_key)
        if isinstance(items, (list, tuple)):
            for item in items:
                if isinstance(item, Mapping):
                    _add_from(item)
    return snippets


def _offset_to_line(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def extract_edit_touched_symbols(
    file_path: Path | str,
    tool_args: Optional[Mapping[str, Any]] = None,
    *,
    source_text: Optional[str] = None,
) -> List[str]:
    """Identify specific symbols touched by an incoming edit tool payload."""
    path = Path(file_path)
    args = tool_args if isinstance(tool_args, Mapping) else {}
    ext = path.suffix.lower()
    text = source_text
    if text is None:
        try:
            if path.is_file() and path.stat().st_size <= _MAX_SOURCE_BYTES:
                text = path.read_text(encoding="utf-8", errors="ignore")
            else:
                text = ""
        except OSError:
            text = ""

    spans = extract_symbol_spans(text, ext) if text else []
    touched_ranges = _collect_edit_line_ranges(args)
    snippets = _collect_edit_snippets(args)

    for snip in snippets:
        if text:
            pos = text.find(snip)
            if pos >= 0:
                s_line = _offset_to_line(text, pos)
                e_line = s_line + snip.count("\n")
                touched_ranges.append((s_line, e_line))

    found: List[str] = []
    seen: set[str] = set()

    def _add_sym(sym: str) -> None:
        clean = str(sym or "").strip()
        if clean and clean not in seen:
            seen.add(clean)
            found.append(clean)

    # Prefer the narrowest enclosing symbol (e.g., Class.method over Class alone) when overlapping
    if spans and touched_ranges:
        for s_line, e_line in touched_ranges:
            overlaps = [
                (name, st, en)
                for name, st, en in spans
                if not (en < s_line or st > e_line)
            ]
            # Drop parent class span if a specific nested method of that class also overlaps
            method_parents = {name.split(".", 1)[0] for name, _, _ in overlaps if "." in name}
            for name, _, _ in overlaps:
                if name in method_parents:
                    continue
                _add_sym(name)

    # Also detect symbol declarations introduced directly in replacement snippets
    for snip in snippets:
        if ext in (".py", ".pyi"):
            for m in _PY_SNIPPET_DEF_RE.finditer(snip):
                _add_sym(m.group(1))
        elif ext == ".rs":
            for ln in snip.splitlines():
                for pat in (_RUST_DECL_RE, _RUST_IMPL_RE):
                    m = pat.match(ln)
                    if m:
                        _add_sym(m.group(1))
        elif ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
            for ln in snip.splitlines():
                for pat in (_TS_DECL_RE, _TS_ARROW_RE):
                    m = pat.match(ln)
                    if m:
                        _add_sym(m.group(1))

    return found[:_MAX_SYMS_RECORDED]


def parse_symbols_from_intent(intent_summary: str) -> List[str]:
    """Extract previously recorded [syms:a,b] tags from an advisory lease intent."""
    m = _SYMS_TAG_RE.search(str(intent_summary or ""))
    if not m:
        return []
    out: List[str] = []
    for raw in m.group(1).split(","):
        tok = raw.strip()
        if tok and tok not in out:
            out.append(tok)
    return out


def annotate_intent_with_symbols(
    intent_summary: str,
    file_path: Path | str,
    tool_args: Optional[Mapping[str, Any]] = None,
    *,
    source_text: Optional[str] = None,
) -> str:
    """Append compact [syms:...] tag to intent_summary when symbols can be resolved."""
    base = str(intent_summary or "").strip()
    if _SYMS_TAG_RE.search(base):
        return base[:160]
    syms = extract_edit_touched_symbols(file_path, tool_args, source_text=source_text)
    if not syms:
        return base[:160]
    tag = "[syms:" + ",".join(syms[:4]) + "]"
    if len(tag) >= 160:
        return tag[:160]
    avail = 160 - len(tag) - 1
    if not base:
        return tag
    return f"{base[:avail].rstrip()} {tag}".strip()


def build_symbol_overlap_advisory(
    file_path: Path | str,
    tool_args: Optional[Mapping[str, Any]],
    *,
    rel_path: str = "",
    peer_cid: str = "",
    peer_intent: str = "",
    peer_symbols: Optional[Iterable[str]] = None,
    source_text: Optional[str] = None,
) -> str:
    """Return a concise non-blocking symbol-overlap or symbol-disjoint advisory string."""
    own_syms = extract_edit_touched_symbols(file_path, tool_args, source_text=source_text)
    p_syms = list(peer_symbols) if peer_symbols is not None else parse_symbols_from_intent(peer_intent)
    if not own_syms or not p_syms:
        return ""
    label = str(rel_path or Path(file_path).name)
    peer_label = str(peer_cid or "peer")[:32]
    own_set = set(own_syms)
    peer_set = set(p_syms)
    overlap = sorted(own_set & peer_set)
    if overlap:
        joined = ", ".join(overlap[:6])
        return (
            f"[CONV_MESH_SYMBOL_OVERLAP] Overlapping symbol edit on '{label}' "
            f"with '{peer_label}': {joined}."
        )
    own_str = ", ".join(own_syms[:4])
    peer_str = ", ".join(p_syms[:4])
    return (
        f"[CONV_MESH_SYMBOL_DISJOINT] Shared file '{label}' with '{peer_label}' "
        f"touches disjoint symbols (yours={own_str}; peer={peer_str})."
    )
