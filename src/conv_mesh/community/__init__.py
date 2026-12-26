"""Pure-stdlib loader for bundled universal skills and compact IDE rule templates.

Provides a single source of truth packaged inside both Profile B wheels
(via setuptools package-data) and Profile A vendored plugin bundles.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Tuple

COMMUNITY_ROOT = Path(__file__).resolve().parent
SKILLS_DIR = COMMUNITY_ROOT / "skills"

# Ordered tuple of (skill_slug, directory_name)
SKILL_SPECS: Tuple[Tuple[str, str], ...] = (
    ("conv-mesh", "conv-mesh"),
    ("conv-mesh-worktree-flow", "conv-mesh-worktree-flow"),
    ("conv-mesh-workspace-audit", "conv-mesh-workspace-audit"),
    ("conv-mesh-perf-triage", "conv-mesh-perf-triage"),
    ("conv-mesh-context-hygiene", "conv-mesh-context-hygiene"),
    ("conv-mesh-safe-handoff", "conv-mesh-safe-handoff"),
)

SKILL_NAMES: Tuple[str, ...] = tuple(slug for slug, _ in SKILL_SPECS)
_SLUG_TO_DIR: Dict[str, str] = {slug: dname for slug, dname in SKILL_SPECS}
_DIR_TO_SLUG: Dict[str, str] = {dname: slug for slug, dname in SKILL_SPECS}

RULE_BLOCK_START = "<!-- conv-mesh:start -->"
RULE_BLOCK_END = "<!-- conv-mesh:end -->"

_COMPACT_RULE_BODY = (
    "## Conv Mesh Multi-Agent Workspace Rules\n"
    "\n"
    "1. Compute Slots: Claim shared slots (`mesh_claim_slot` / `mesh_wait_slot`) before heavy builds, tests, or GPU runs; never bypass `TAINTED_RECOVERY` or `PARENT_DRAIN_IN_PROGRESS`.\n"
    "2. Lockfiles & Worktrees: Lockfiles enforce hard-exclusive SHA-256 OCC (`mesh_claim_manifest`). Use linked Git worktrees (`mesh_worktree`) for parallel multi-file edits.\n"
    "3. Serialized Merges: Merge feature branches through `mesh_worktree(action=\"enqueue_merge\")` instead of racing on `main`.\n"
    "4. Peer Mailbox: Poll `mesh_poll_inbox` read-only and answer open asks via `mesh_answer_peer` without injecting per-turn gossip.\n"
    "5. Diagnostics: Run `conv-mesh-hook audit .` for workspace readiness and `conv-mesh-hook metrics` to inspect contention and KV-cache hygiene.\n"
)


def resolve_skill_dir_name(name: str) -> str:
    clean = str(name or "").strip().lower().replace("_", "-")
    if clean in _SLUG_TO_DIR:
        return _SLUG_TO_DIR[clean]
    if clean in _DIR_TO_SLUG:
        return clean
    raise ValueError(f"Unknown bundled skill {name!r}. Available: {list(SKILL_NAMES)}")


def load_skill_markdown(name: str) -> str:
    """Return strict LF-normalized SKILL.md contents for a bundled universal skill."""
    dir_name = resolve_skill_dir_name(name)
    skill_path = SKILLS_DIR / dir_name / "SKILL.md"
    if not skill_path.is_file():
        raise FileNotFoundError(f"Bundled skill missing: {skill_path}")
    return skill_path.read_text(encoding="utf-8").replace("\r\n", "\n")


def _parse_frontmatter(md_text: str) -> Tuple[str, str]:
    lines = md_text.splitlines()
    if not lines or lines[0].strip() != "---":
        return "", ""
    name = ""
    desc_parts: List[str] = []
    in_desc = False
    for line in lines[1:]:
        stripped = line.strip()
        if stripped == "---":
            break
        if line.startswith("name:"):
            in_desc = False
            name = line.split(":", 1)[1].strip().strip('"').strip("'")
        elif line.startswith("description:"):
            raw = line.split(":", 1)[1].strip()
            if raw in (">-", ">", "|", "|-"):
                in_desc = True
            else:
                in_desc = False
                desc_parts.append(raw.strip('"').strip("'"))
        elif in_desc and (line.startswith("  ") or line.startswith("\t")):
            desc_parts.append(stripped)
        else:
            in_desc = False
    return name, " ".join(p for p in desc_parts if p).strip()


def list_bundled_skills() -> List[Dict[str, str]]:
    """Return metadata for all 6 bundled universal skills."""
    out: List[Dict[str, str]] = []
    for slug, dir_name in SKILL_SPECS:
        text = load_skill_markdown(slug)
        parsed_name, parsed_desc = _parse_frontmatter(text)
        out.append(
            {
                "name": parsed_name or slug,
                "dir_name": dir_name,
                "description": parsed_desc,
                "bytes": str(len(text.encode("utf-8"))),
            }
        )
    return out


def render_compact_rule_block(ide: str = "generic") -> str:
    """Render an idempotent delimited rule block (<= 950 chars) for non-destructive file merges."""
    _ = ide
    return f"{RULE_BLOCK_START}\n{_COMPACT_RULE_BODY}{RULE_BLOCK_END}\n"


def render_cursor_mdc_rule() -> str:
    """Render a compact Cursor .mdc rule file (<= 1,000 chars)."""
    return (
        "---\n"
        "description: Conv Mesh multi-agent coordination, lockfile OCC, worktree merge queue, and KV-cache hygiene\n"
        "alwaysApply: true\n"
        "---\n"
        "\n"
        f"{_COMPACT_RULE_BODY}"
    )


def upsert_delimited_block(existing_text: str, block: str) -> str:
    """Insert or replace only the conv-mesh delimited block while preserving all user text."""
    clean_existing = str(existing_text or "").replace("\r\n", "\n")
    clean_block = str(block or "").replace("\r\n", "\n").strip() + "\n"
    start_idx = clean_existing.find(RULE_BLOCK_START)
    end_idx = clean_existing.find(RULE_BLOCK_END)
    if start_idx >= 0 and end_idx > start_idx:
        after_end = end_idx + len(RULE_BLOCK_END)
        if after_end < len(clean_existing) and clean_existing[after_end] == "\n":
            after_end += 1
        prefix = clean_existing[:start_idx]
        suffix = clean_existing[after_end:]
        merged = prefix + clean_block + suffix
        return merged if merged.endswith("\n") else merged + "\n"
    if not clean_existing.strip():
        return clean_block
    sep = "\n" if clean_existing.endswith("\n\n") else ("\n" if clean_existing.endswith("\n") else "\n\n")
    return clean_existing + sep + clean_block
