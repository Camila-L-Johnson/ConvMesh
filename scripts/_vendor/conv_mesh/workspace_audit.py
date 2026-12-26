"""Strictly read-only multi-agent workspace readiness auditor for conv-mesh.

Pure Python 3.11+ stdlib. Inspects a repository and computes a 0-100 readiness
score across 8 checks without creating or modifying any files on disk.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

_INSTRUCTION_CANDIDATES: Tuple[str, ...] = (
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".cursorrules",
    ".github/copilot-instructions.md",
    ".goosehints",
)

_COMMON_LOCKFILES: Tuple[str, ...] = (
    "Cargo.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "uv.lock",
    "poetry.lock",
    "go.sum",
    "Gemfile.lock",
    "composer.lock",
    "flake.lock",
)

_EXTRA_SCHEMA_CANDIDATES: Tuple[str, ...] = (
    "prisma/schema.prisma",
    "alembic.ini",
)

_HOOK_CONFIG_CANDIDATES: Tuple[str, ...] = (
    ".agents/hooks.json",
    ".claude/settings.local.json",
    ".claude/settings.json",
    ".gemini/settings.json",
    ".cursor/hooks.json",
)

_MCP_CONFIG_CANDIDATES: Tuple[str, ...] = (
    ".mcp.json",
    ".agents/plugins/conv-mesh/mcp_config.json",
    ".gemini/settings.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".codex/config.toml",
)

_GPU_PROBE_DISABLED_VALUES = frozenset({"off", "0", "false", "none", "no"})
_SKIP_AUDIT_DIRS = frozenset({".git", "node_modules", "target", ".venv", "dist", "build", "__pycache__"})
_HOOK_CAPABLE_IDES = frozenset({"antigravity", "claude-code", "gemini-cli", "cursor"})
_MCP_ONLY_IDES = frozenset({"vscode", "codex", "goose", "generic"})

_GRADE_SUMMARIES: Dict[str, str] = {
    "A": "Ready for parallel IDE agents",
    "B": "Mostly ready; minor optimizations available",
    "C": "Basic setup; key multi-agent guardrails missing",
    "D": "Needs setup before running parallel IDE agents",
}

_CHECK_META: Dict[str, Tuple[str, str]] = {
    "git_worktree_readiness": (
        "Git Worktrees",
        "Checks that Git >= 2.38 supports isolated branches (worktrees) and serialized merges.",
    ),
    "config_and_preset_alignment": (
        "Config & Rules",
        "Checks for .conv_mesh.toml command rules matching your detected languages and tools.",
    ),
    "lockfile_occ_coverage": (
        "Lockfile Guard",
        "Stops two AI tabs from overwriting Cargo.lock, package-lock.json, or other lockfiles at once.",
    ),
    "instruction_prompt_budget": (
        "Prompt Size Budget",
        "Keeps always-loaded IDE rule files <= 8 KB so AI chats stay fast without truncation.",
    ),
    "hook_startup_profile": (
        "Hook Speed Profile",
        "Checks IDE hook wiring and fast standalone startup flags (-I -S -O) vs. Profile B CLI hooks.",
    ),
    "hardware_gpu_guard": (
        "GPU Memory Safety",
        "Guards local GPU jobs so a VRAM leak pauses the slot instead of crashing the next agent.",
    ),
    "trust_boundary_posture": (
        "Trust & Slot Health",
        "Verifies no untrusted repo overrides were blocked and zero compute slots are stuck tainted.",
    ),
    "ide_and_skill_readiness": (
        "IDE & Agent Skills",
        "Confirms your IDE has conv-mesh hooks/MCP wired plus on-demand workflow skills installed.",
    ),
}

_HOST_TIER_MATRIX: Tuple[Tuple[str, str, str], ...] = (
    (
        "Tier 1: Hook + MCP IDE/CLI",
        "`antigravity`, `claude-code`, `gemini-cli`, `cursor`",
        "Automatic PreToolUse/PostToolUse guards + MCP. Check 5 scores 7/10 for Profile B CLI hooks or 10/10 for Profile A `-I -S -O` ZIP.",
    ),
    (
        "Tier 2: MCP-Only IDE/CLI",
        "`vscode`, `codex`, `goose`, `generic`",
        "Cooperative MCP + rules/skills. Check 5 scores 10/10 (N/A) once repo MCP is wired (Goose MCP is global in `~/.config/goose/config.yaml`).",
    ),
    (
        "Tier 3: Terminal CLI / Unwired",
        "Standalone shell (`conv-mesh-hook`)",
        "Operator CLI shares `.git/conv-mesh/mesh.db` for status, recovery, and worktrees; auto-guards activate once Tier 1 hooks or Tier 2 MCP is wired.",
    ),
)

_BEGINNER_GLOSSARY: Tuple[Tuple[str, str], ...] = (
    (
        "Git Worktrees",
        "Separate linked folders on different branches sharing one .git history so parallel agents do not overwrite each other's files.",
    ),
    (
        "Lockfile OCC (Optimistic Concurrency Control)",
        "A SHA-256 lock on files like Cargo.lock or package-lock.json so only one agent updates dependencies at a time.",
    ),
    (
        "Profile A vs. Profile B Hooks",
        "Profile B runs the standard `conv-mesh-hook` CLI (7/10); Profile A uses a standalone plugin ZIP with `python -I -S -O` for faster startup (10/10).",
    ),
    (
        "Health-Gated GPU Slot / TAINTED_RECOVERY",
        "If a GPU job crashes and leaks VRAM, conv-mesh locks that slot until memory recovers and `clear-taint` passes.",
    ),
    (
        "Prompt Size Budget & Zero-Gossip Hygiene",
        "Keeping root IDE rule files small (<= 8 KB) and injecting 0 idle hook bytes preserves AI prompt prefix caches.",
    ),
)
_ML_GPU_TOKENS = (
    "torch",
    "pytorch",
    "deepspeed",
    "accelerate",
    "cuda",
    "rocm",
    "triton",
    "jax",
    "tensorflow",
    "cupy",
    "vllm",
    "bitsandbytes",
    "onnxruntime-gpu",
    "nvidia-cuda",
)
_ML_GPU_MANIFEST_FILES: Tuple[str, ...] = (
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "requirements.txt",
    "requirements-dev.txt",
    "environment.yml",
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
)


_MONOREPO_CONTAINER_DIRS = frozenset({"packages", "crates", "apps", "services", "libs"})


def _iter_bounded_scan_dirs(root: Path) -> List[Path]:
    dirs = [root]
    try:
        children = sorted(root.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        return dirs
    for child in children:
        if child.is_symlink() or not child.is_dir():
            continue
        name = child.name
        if name in _SKIP_AUDIT_DIRS or name.lower().startswith("venv"):
            continue
        dirs.append(child)
        if name.lower() in _MONOREPO_CONTAINER_DIRS:
            try:
                grand = sorted(child.iterdir(), key=lambda p: p.name.lower())[:32]
            except OSError:
                grand = []
            for g in grand:
                if g.is_symlink() or not g.is_dir():
                    continue
                if g.name in _SKIP_AUDIT_DIRS or g.name.lower().startswith("venv"):
                    continue
                dirs.append(g)
    return dirs


def _repo_has_ml_gpu_manifest(repo_root: Path) -> bool:
    root = Path(repo_root).expanduser().resolve()
    for scan_dir in _iter_bounded_scan_dirs(root):
        for rel in _ML_GPU_MANIFEST_FILES:
            fp = scan_dir / rel
            if not fp.is_file():
                continue
            try:
                txt = fp.read_text(encoding="utf-8", errors="ignore").lower()
            except OSError:
                continue
            if any(tok in txt for tok in _ML_GPU_TOKENS):
                return True
    return False


def _is_gpu_probe_enabled_env() -> Optional[bool]:
    raw = os.environ.get("CONV_MESH_GPU_PROBE", "").strip().lower()
    if not raw:
        return None
    return raw not in _GPU_PROBE_DISABLED_VALUES


def detect_repo_stacks(repo_root: Path, *, has_gpu_cli: Optional[bool] = None) -> List[str]:
    """Auto-detect programming and infrastructure stacks across root and 1-level subdirs."""
    root = Path(repo_root).expanduser().resolve()
    scan_dirs = _iter_bounded_scan_dirs(root)
    stacks: List[str] = []

    if any((d / f).is_file() for d in scan_dirs for f in ("Cargo.toml", "Cargo.lock")):
        stacks.append("rust")
    if any((d / f).is_file() for d in scan_dirs for f in ("pyproject.toml", "setup.py", "requirements.txt", "uv.lock", "poetry.lock")):
        stacks.append("python")
    if any((d / f).is_file() for d in scan_dirs for f in ("package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock")):
        stacks.append("node")
    if any((d / f).is_file() for d in scan_dirs for f in ("go.mod", "go.sum")):
        stacks.append("go")
    if any((d / f).is_file() for d in scan_dirs for f in ("Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")):
        stacks.append("docker")

    gpu_flag = has_gpu_cli
    if gpu_flag is None:
        gpu_flag = _repo_has_ml_gpu_manifest(root)
    elif not gpu_flag and _repo_has_ml_gpu_manifest(root):
        gpu_flag = True
    if gpu_flag:
        stacks.append("gpu")
    return stacks


def recommend_preset(stacks: Sequence[str]) -> str:
    s = set(stacks)
    if "python" in s and "rust" in s:
        return "polyglot-ml"
    if "python" in s and "gpu" in s and len(s - {"python", "gpu", "docker"}) == 0:
        return "python-gpu"
    if "python" in s and "gpu" in s:
        return "polyglot-ml"
    langs = s & {"rust", "python", "node", "go"}
    if len(langs) >= 2:
        return "multi-agent"
    if "rust" in s:
        return "rust-cargo"
    if "node" in s:
        return "node-monorepo"
    if "go" in s:
        return "go-service"
    if "docker" in s:
        return "docker-compose"
    return "multi-agent"


def _grade_from_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    return "D"


def _classify_host_tier(
    detected_ides: Sequence[str],
    *,
    has_hook: bool,
    has_mcp: bool,
) -> Dict[str, str]:
    ides = list(detected_ides)
    has_t1 = any(ide in _HOOK_CAPABLE_IDES for ide in ides) or has_hook
    has_t2 = any(ide in _MCP_ONLY_IDES for ide in ides) or has_mcp
    if has_t1:
        return {
            "tier": "tier1_hook_mcp",
            "label": "Tier 1: Hook + MCP IDE/CLI",
            "summary": (
                "Automatic hook enforcement plus MCP (Check 5 scores 7/10 for Profile B CLI hooks "
                "or 10/10 for Profile A -I -S -O standalone ZIP)."
            ),
        }
    if has_t2:
        if ides == ["goose"] and not has_mcp:
            return {
                "tier": "tier2_mcp_global",
                "label": "Tier 2: MCP-Only IDE/CLI (Goose global config)",
                "summary": (
                    "Goose configures MCP globally in ~/.config/goose/config.yaml "
                    "(not verifiable from repo-only audit; add conv-mesh there for cooperative MCP)."
                ),
            }
        return {
            "tier": "tier2_mcp_only",
            "label": "Tier 2: MCP-Only IDE/CLI",
            "summary": (
                "Cooperative MCP enforcement without IDE lifecycle hooks "
                "(Check 5 scores 10/10 N/A once repo MCP is wired)."
            ),
        }
    return {
        "tier": "tier3_cli_unwired",
        "label": "Tier 3: Terminal CLI / No IDE Config Detected",
        "summary": (
            "Operator CLI shares .git/conv-mesh/mesh.db for status, recovery, and worktrees; "
            "automatic guards activate once Tier 1 hooks or Tier 2 MCP is wired."
        ),
    }


def _build_check_entry(
    check_id: str,
    *,
    score: int,
    max_score: int,
    status: str,
    detail: str,
    gap_hint: str = "",
    gap_kind: str = "none",
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    title, summary = _CHECK_META.get(check_id, (check_id, ""))
    eff_kind = "none" if score >= max_score else (gap_kind if gap_kind != "none" else "required")
    entry: Dict[str, Any] = {
        "id": check_id,
        "title": title,
        "summary": summary,
        "score": int(score),
        "max_score": int(max_score),
        "status": str(status),
        "detail": str(detail),
        "gap_hint": "" if score >= max_score else str(gap_hint),
        "gap_kind": eff_kind,
    }
    if extra:
        entry.update(extra)
    return entry


_PROFILE_A_HOOK_TOKENS: Tuple[str, ...] = (
    "./hooks/run_hook.py",
    "./scripts/run_hook.py",
    "./scripts/launch.mjs",
    "run_hook.py",
)


def _inspect_hook_configs(root: Path) -> Tuple[bool, bool, List[str]]:
    found_any = False
    found_fast = False
    sources: List[str] = []
    for rel in _HOOK_CONFIG_CANDIDATES:
        fp = root / rel
        if not fp.is_file():
            continue
        try:
            raw = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        raw_norm = raw.replace("\\", "/")
        has_profile_a = any(tok in raw_norm for tok in _PROFILE_A_HOOK_TOKENS)
        if "conv-mesh-hook" in raw_norm or has_profile_a:
            found_any = True
            sources.append(rel)
            if ("-S" in raw_norm and "-O" in raw_norm) or has_profile_a:
                found_fast = True
    return found_any, found_fast, sources


def _inspect_mcp_configs(root: Path) -> Tuple[bool, List[str]]:
    found = False
    sources: List[str] = []
    for rel in _MCP_CONFIG_CANDIDATES:
        fp = root / rel
        if not fp.is_file():
            continue
        try:
            raw = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if any(tok in raw for tok in ("conv-mesh", "conv_mesh", "conv-mesh-mcp", "run_server.py")):
            found = True
            sources.append(rel)
    return found, sources


def _inspect_installed_skills_and_rules(root: Path) -> Tuple[bool, List[str]]:
    found: List[str] = []
    for rel in (
        ".agents/skills/conv-mesh/SKILL.md",
        ".agents/skills/conv_mesh/SKILL.md",
        ".claude/skills/conv-mesh/SKILL.md",
        ".claude/skills/conv_mesh/SKILL.md",
        ".gemini/skills/conv-mesh/SKILL.md",
        ".gemini/skills/conv_mesh/SKILL.md",
        ".cursor/rules/conv-mesh.mdc",
    ):
        if (root / rel).is_file():
            found.append(rel)
    for rel in (".github/copilot-instructions.md", ".goosehints", "AGENTS.md"):
        fp = root / rel
        if fp.is_file():
            try:
                if "<!-- conv-mesh:start -->" in fp.read_text(encoding="utf-8", errors="ignore"):
                    found.append(rel)
            except OSError:
                pass
    return bool(found), found


def audit_workspace(
    project_root: Path | str = ".",
    *,
    data_dir: Optional[Path | str] = None,
    gpu_probe_tool_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Run all 8 read-only workspace readiness checks and return a 0-100 report."""
    from conv_mesh.config import load_config
    from conv_mesh.health import detect_gpu_probe_tool
    from conv_mesh.hooks.ide_installers import detect_present_ides
    from conv_mesh.paths import _is_hard_exclusive_manifest, resolve_db_path, resolve_git_common_dir
    from conv_mesh.worktree_queue import check_git_version

    root = Path(project_root).expanduser().resolve()
    git_info = resolve_git_common_dir(repo_root=root) if False else resolve_git_common_dir(root)
    git_ok, git_ver, git_msg = check_git_version(root)

    repo_has_ml_gpu = _repo_has_ml_gpu_manifest(root)
    if gpu_probe_tool_override is not None:
        gpu_tool = str(gpu_probe_tool_override).strip()
    else:
        gpu_tool = detect_gpu_probe_tool(include_os_native=True)

    cfg = load_config(root, data_dir=data_dir)
    db_path = resolve_db_path(root, config=cfg, ensure_exclude=False)
    detected_ides = detect_present_ides(root)
    detected_stacks = detect_repo_stacks(
        root,
        has_gpu_cli=(bool(gpu_tool) if gpu_probe_tool_override is not None else repo_has_ml_gpu),
    )
    rec_preset = recommend_preset(detected_stacks)
    has_hook, has_fast_hook, hook_sources = _inspect_hook_configs(root)
    has_mcp, mcp_sources = _inspect_mcp_configs(root)
    has_enforcement_wiring = has_hook or has_mcp
    host_tier = _classify_host_tier(detected_ides, has_hook=has_hook, has_mcp=has_mcp)
    goose_only_global = detected_ides == ["goose"] and not has_mcp and not has_hook

    checks: List[Dict[str, Any]] = []
    recommendations: List[str] = []
    init_reasons: List[str] = []

    # 1. Git worktree readiness (15 pts)
    if git_info.is_git_repo and git_ok:
        c1_pts, c1_status = 15, "pass"
        c1_detail = f"Git {'.'.join(str(x) for x in git_ver)} ready for merge-tree worktrees."
        c1_gap, c1_kind = "", "none"
    elif git_info.is_git_repo:
        c1_pts, c1_status = 6, "warn"
        c1_detail = f"Git repository detected, but version check reported: {git_msg}"
        c1_gap = "Upgrade Git to >= 2.38 to enable serialized git merge-tree worktree merges (+9 pts)."
        c1_kind = "required"
        recommendations.append("Upgrade Git to >= 2.38 to enable serialized git merge-tree worktree merges.")
    else:
        c1_pts, c1_status = 0, "fail"
        c1_detail = "Not inside a Git repository; linked worktree isolation is unavailable."
        c1_gap = "Run `git init` in this workspace to unlock linked worktrees and merge-queue safety (+15 pts)."
        c1_kind = "required"
        recommendations.append("Initialize Git (`git init`) to unlock linked worktrees and merge-queue safety.")
    checks.append(
        _build_check_entry(
            "git_worktree_readiness",
            score=c1_pts,
            max_score=15,
            status=c1_status,
            detail=c1_detail,
            gap_hint=c1_gap,
            gap_kind=c1_kind,
        )
    )

    # 2. Config & preset alignment (15 pts)
    has_toml = bool(cfg.config_path and Path(cfg.config_path).is_file())
    has_rules = len(cfg.command_rules) > 0
    if has_toml and has_rules:
        c2_pts, c2_status = 15, "pass"
        c2_detail = f".conv_mesh.toml loaded with {len(cfg.command_rules)} command rule(s)."
        c2_gap, c2_kind = "", "none"
    elif has_toml:
        c2_pts, c2_status = 8, "warn"
        c2_detail = ".conv_mesh.toml exists but defines no [[hooks.command_rules]] for heavy local commands."
        c2_gap = f"Add [[hooks.command_rules]] for {detected_stacks or ['your stack']} (or run init with --force) (+7 pts)."
        c2_kind = "required"
        recommendations.append(
            f"Add [[hooks.command_rules]] in `.conv_mesh.toml` for {detected_stacks or ['your stack']} (or pass `--force` to `conv-mesh-hook init`)."
        )
    else:
        c2_pts, c2_status = 0, "fail"
        c2_detail = f"No .conv_mesh.toml found; recommended preset for detected stacks ({', '.join(detected_stacks) or 'generic'}): {rec_preset}."
        c2_gap = f"Run `conv-mesh-hook init . --preset {rec_preset}` to write .conv_mesh.toml command rules (+15 pts)."
        c2_kind = "required"
        init_reasons.append("bootstrap `.conv_mesh.toml`")
    checks.append(
        _build_check_entry(
            "config_and_preset_alignment",
            score=c2_pts,
            max_score=15,
            status=c2_status,
            detail=c2_detail,
            gap_hint=c2_gap,
            gap_kind=c2_kind,
        )
    )

    # 3. Lockfile & manifest OCC coverage (15 pts)
    scan_dirs = _iter_bounded_scan_dirs(root)
    present_manifests: List[str] = []
    seen_manifests = set()
    for scan_dir in scan_dirs:
        for cand in _COMMON_LOCKFILES + _EXTRA_SCHEMA_CANDIDATES:
            fp = scan_dir / cand
            if fp.is_file():
                rel = fp.relative_to(root).as_posix()
                if rel not in seen_manifests:
                    seen_manifests.add(rel)
                    present_manifests.append(rel)
    uncovered = [p for p in present_manifests if not _is_hard_exclusive_manifest(p, cfg.effective_manifests)]
    if not has_enforcement_wiring:
        c3_pts, c3_status = 5, "warn"
        if uncovered:
            c3_detail = f"No active hook or MCP wiring protects manifests; uncovered: {', '.join(uncovered)}."
            c3_gap = f"Wire IDE hooks or MCP and add {uncovered} under `[manifests] extra_paths` (+10 pts)."
            recommendations.append(f"Add {uncovered} under `[manifests] extra_paths` in `.conv_mesh.toml`.")
        elif goose_only_global:
            c3_detail = (
                "Default lockfile OCC policy exists (+5), while Goose MCP is configured globally in "
                "~/.config/goose/config.yaml (unverifiable from repo-only audit)."
            )
            c3_gap = "Ensure conv-mesh MCP is enabled in ~/.config/goose/config.yaml (or wire a repo-local IDE config) (+10 pts)."
        elif present_manifests:
            shown = ", ".join(present_manifests[:4])
            c3_detail = (
                f"Detected {shown}: default lockfile guard policy exists (+5), "
                "but zero active IDE hooks or MCP configs are wired yet."
            )
            c3_gap = "Wire IDE hooks or MCP via `conv-mesh-hook init` to activate SHA-256 lockfile locking (+10 pts)."
        else:
            c3_detail = "Lockfile OCC policy exists, but zero active IDE hooks or MCP configs are wired."
            c3_gap = "Wire IDE hooks or MCP via `conv-mesh-hook init` to enforce lockfile protection (+10 pts)."
        c3_kind = "required"
        init_reasons.append("enforce lockfile OCC")
    elif not uncovered:
        c3_pts, c3_status = 15, "pass"
        c3_detail = (
            f"All {len(present_manifests)} detected lockfile/schema manifest(s) covered by SHA-256 OCC."
            if present_manifests
            else "Default lockfile OCC protection active (10 standard lockfile names)."
        )
        c3_gap, c3_kind = "", "none"
    else:
        c3_pts, c3_status = 8, "warn"
        c3_detail = f"Uncovered repo manifests detected: {', '.join(uncovered)}."
        c3_gap = f"Add {uncovered} under `[manifests] extra_paths` in `.conv_mesh.toml` (+7 pts)."
        c3_kind = "required"
        recommendations.append(f"Add {uncovered} under `[manifests] extra_paths` in `.conv_mesh.toml`.")
    checks.append(
        _build_check_entry(
            "lockfile_occ_coverage",
            score=c3_pts,
            max_score=15,
            status=c3_status,
            detail=c3_detail,
            gap_hint=c3_gap,
            gap_kind=c3_kind,
        )
    )

    # 4. Always-loaded instruction prompt budget (15 pts)
    instr_sizes: Dict[str, int] = {}
    for rel in _INSTRUCTION_CANDIDATES:
        fp = root / rel
        if fp.is_file():
            try:
                instr_sizes[rel] = int(fp.stat().st_size)
            except OSError:
                pass
    max_instr = max(instr_sizes.values()) if instr_sizes else 0
    if max_instr <= 8192:
        c4_pts, c4_status = 15, "pass"
        c4_detail = (
            f"All root instruction files fit <= 8 KB (max={max_instr} B), keeping prompt prefix caches lean."
            if instr_sizes
            else "No oversized root instruction files detected."
        )
        c4_gap, c4_kind = "", "none"
    elif max_instr <= 24576:
        c4_pts, c4_status = 9, "warn"
        biggest = max(instr_sizes.items(), key=lambda kv: kv[1])
        c4_detail = f"Instruction file '{biggest[0]}' is {biggest[1]} B (> 8 KB); consider progressive-disclosure skills."
        c4_gap = f"Trim '{biggest[0]}' below 8 KB by moving long procedures into on-demand SKILL.md files (+6 pts)."
        c4_kind = "required"
        recommendations.append(
            f"Trim '{biggest[0]}' below 8 KB by moving long reference procedures into on-demand SKILL.md files."
        )
    else:
        c4_pts, c4_status = 3, "fail"
        biggest = max(instr_sizes.items(), key=lambda kv: kv[1])
        c4_detail = f"Instruction file '{biggest[0]}' is {biggest[1]} B (> 24 KB truncation and KV-cache bloat risk)."
        c4_gap = f"Split '{biggest[0]}' ({biggest[1]} B) into compact root rules (< 4 KB) plus SKILL.md modules (+12 pts)."
        c4_kind = "required"
        recommendations.append(
            f"Split '{biggest[0]}' ({biggest[1]} B) into compact root rules (< 4 KB) plus progressive-disclosure SKILL.md modules."
        )
    checks.append(
        _build_check_entry(
            "instruction_prompt_budget",
            score=c4_pts,
            max_score=15,
            status=c4_status,
            detail=c4_detail,
            gap_hint=c4_gap,
            gap_kind=c4_kind,
            extra={"files": instr_sizes},
        )
    )

    # 5. Hook startup profile (10 pts)
    mcp_only_ides = (bool(detected_ides) and all(ide in _MCP_ONLY_IDES for ide in detected_ides)) or (
        not detected_ides and has_mcp and not has_hook
    )
    if has_fast_hook:
        c5_pts, c5_status = 10, "pass"
        c5_detail = f"Fast -S -O / direct hook invocation configured in {', '.join(hook_sources)}."
        c5_gap, c5_kind = "", "none"
    elif has_hook:
        c5_pts, c5_status = 7, "pass"
        c5_detail = (
            f"conv-mesh hooks configured in {', '.join(hook_sources)} "
            "(Profile B CLI entrypoint; Profile A -I -S -O plugin ZIP adds +3 pts)."
        )
        c5_gap = (
            "Install the Profile A standalone plugin ZIP "
            "(python -I -S -O ./hooks/run_hook.py) for faster hook startup (+3 pts)."
        )
        c5_kind = "optional"
    elif mcp_only_ides and has_mcp:
        c5_pts, c5_status = 10, "pass"
        tier_ides = ", ".join(detected_ides) if detected_ides else "generic"
        c5_detail = f"Lifecycle hooks N/A for MCP-only IDE(s) ({tier_ides}); cooperative MCP wired in {', '.join(mcp_sources)}."
        c5_gap, c5_kind = "", "none"
    elif goose_only_global:
        c5_pts, c5_status = 0, "warn"
        c5_detail = (
            "Goose configures MCP globally in ~/.config/goose/config.yaml "
            "(repo-only audit does not read home-directory configs)."
        )
        c5_gap = (
            "Register conv-mesh in ~/.config/goose/config.yaml for Goose MCP, "
            "or wire a repo-local IDE via `conv-mesh-hook init` (+10 pts)."
        )
        c5_kind = "required"
        init_reasons.append("wire IDE hooks")
    else:
        c5_pts, c5_status = 0, "warn"
        c5_detail = (
            "No workspace IDE lifecycle hooks or repo MCP configs wired yet "
            "(operator CLI works manually, but auto-guards need hooks or MCP)."
        )
        c5_gap = "Run `conv-mesh-hook init` to wire IDE hooks (Tier 1) or cooperative MCP (Tier 2) (+7 to +10 pts)."
        c5_kind = "required"
        init_reasons.append("wire IDE hooks")
    checks.append(
        _build_check_entry(
            "hook_startup_profile",
            score=c5_pts,
            max_score=10,
            status=c5_status,
            detail=c5_detail,
            gap_hint=c5_gap,
            gap_kind=c5_kind,
        )
    )

    # 6. Hardware GPU guard (10 pts)
    if not gpu_tool:
        c6_pts, c6_status = 10, "pass"
        c6_detail = "No local GPU CLI (nvidia-smi/amd-smi/rocm-smi) detected; CPU-only mode nominal."
        c6_gap, c6_kind = "", "none"
    else:
        has_hg = len(cfg.health_gated_slots) > 0
        probe_env_flag = _is_gpu_probe_enabled_env()
        has_probe_env = bool(probe_env_flag) if probe_env_flag is not None else False
        if has_hg and has_probe_env:
            c6_pts, c6_status = 10, "pass"
            c6_detail = f"GPU CLI '{gpu_tool}' guarded by health_gated slots and CONV_MESH_GPU_PROBE."
            c6_gap, c6_kind = "", "none"
        elif has_hg and not has_probe_env:
            c6_pts, c6_status = 6, "warn"
            c6_detail = (
                f"GPU CLI '{gpu_tool}' partially guarded: health_gated slots configured in .conv_mesh.toml, "
                "while CONV_MESH_GPU_PROBE is unset in this environment."
            )
            c6_gap = (
                "Set CONV_MESH_GPU_PROBE=auto in your shell or IDE env "
                "(PowerShell: $env:CONV_MESH_GPU_PROBE = \"auto\") for live VRAM leak checks (+4 pts)."
            )
            c6_kind = "optional"
            recommendations.append(
                "Set `CONV_MESH_GPU_PROBE=auto` in your shell or IDE environment (PowerShell: `$env:CONV_MESH_GPU_PROBE = \"auto\"`) to enable live GPU VRAM leak checks."
            )
        elif has_probe_env and not has_hg:
            c6_pts, c6_status = 6, "warn"
            c6_detail = (
                f"GPU CLI '{gpu_tool}' partially guarded: CONV_MESH_GPU_PROBE is enabled, "
                "but no [slots.health_gated] GPU slots are listed in .conv_mesh.toml."
            )
            c6_gap = "Add your GPU slot(s) under `[slots.health_gated]` in `.conv_mesh.toml` (+4 pts)."
            c6_kind = "required"
            recommendations.append("Configure `[slots.health_gated] slots = [\"gpu_train\"]` in `.conv_mesh.toml`.")
        else:
            c6_pts, c6_status = 2, "warn"
            c6_detail = f"GPU CLI '{gpu_tool}' detected with no health-gated GPU slots configured."
            c6_gap = "Configure `[slots.health_gated] slots = [\"gpu_train\"]` (+4 pts) and set `CONV_MESH_GPU_PROBE=auto` (+4 pts)."
            c6_kind = "required"
            recommendations.append("Configure `[slots.health_gated] slots = [\"gpu_train\"]` and set `CONV_MESH_GPU_PROBE=auto`.")
    checks.append(
        _build_check_entry(
            "hardware_gpu_guard",
            score=c6_pts,
            max_score=10,
            status=c6_status,
            detail=c6_detail,
            gap_hint=c6_gap,
            gap_kind=c6_kind,
        )
    )

    # 7. Trust boundary & health posture (10 pts)
    tainted_slots: List[str] = []
    if db_path.is_file():
        try:
            from conv_mesh.sqlite_backend import SqliteLocalBackend

            eff_prefix = str(getattr(cfg, "table_prefix", "mesh_") or "mesh_").strip() or "mesh_"
            snap = SqliteLocalBackend(
                db_path=db_path,
                project_root=root,
                config=cfg,
                table_prefix=eff_prefix,
            ).status_snapshot()
            tainted_slots = list(snap.get("tainted_slots") or [])
        except Exception:
            tainted_slots = []
    ignored_keys = list(cfg.untrusted_ignored_keys)
    c7_pts = 10
    issues_7: List[str] = []
    c7_gaps: List[str] = []
    if tainted_slots:
        c7_pts -= 5
        issues_7.append(f"active tainted slots: {', '.join(tainted_slots)}")
        c7_gaps.append("Clear tainted slots via `conv-mesh-hook clear-taint <slot> .` after GPU/RAM recovers (+5 pts).")
        recommendations.append("Inspect GPU/RAM health and clear TAINTED_RECOVERY slots before resuming jobs.")
    if ignored_keys:
        c7_pts -= 5
        issues_7.append(f"untrusted Tier-B keys ignored: {', '.join(ignored_keys)}")
        c7_gaps.append("Review `.conv_mesh.toml` and run `conv-mesh-hook trust add .` if overrides are intentional (+5 pts).")
        recommendations.append("Review `.conv_mesh.toml` and run `conv-mesh-hook trust add .` if Tier-B overrides are intentional.")
    c7_status = "pass" if c7_pts == 10 else ("warn" if c7_pts >= 5 else "fail")
    c7_detail = "Trust boundary clean and zero tainted slots." if not issues_7 else "; ".join(issues_7)
    checks.append(
        _build_check_entry(
            "trust_boundary_posture",
            score=max(0, c7_pts),
            max_score=10,
            status=c7_status,
            detail=c7_detail,
            gap_hint=" ".join(c7_gaps),
            gap_kind="none" if c7_pts == 10 else "required",
        )
    )

    # 8. IDE & universal skill readiness (10 pts)
    has_skills, skill_sources = _inspect_installed_skills_and_rules(root)
    mcp_only_wired = mcp_only_ides and has_mcp
    ide_wired = has_hook or mcp_only_wired or not detected_ides
    if has_skills and ide_wired:
        c8_pts, c8_status = 10, "pass"
        c8_detail = f"Universal conv-mesh skills/rules installed ({', '.join(skill_sources[:3])})."
        c8_gap, c8_kind = "", "none"
    elif has_skills or has_hook or mcp_only_wired:
        c8_pts, c8_status = 5, "warn"
        c8_detail = (
            f"Partial IDE setup (hooks={has_hook}, mcp={has_mcp}, skills={has_skills}, detected_ides={detected_ides or ['none']})."
        )
        c8_gap = (
            "Verify conv-mesh MCP in ~/.config/goose/config.yaml or wire repo IDE configs with `--with-skills` (+5 pts)."
            if goose_only_global
            else "Complete IDE hook/MCP wiring and install universal skills via `conv-mesh-hook init . --with-skills` (+5 pts)."
        )
        c8_kind = "required"
        init_reasons.append("complete IDE wiring and universal skills")
    else:
        c8_pts, c8_status = 0, "warn"
        c8_detail = f"Universal skills not yet installed (detected IDEs: {', '.join(detected_ides) or 'none'})."
        c8_gap = "Run `conv-mesh-hook init . --with-skills` to install the 6 universal agent skills and IDE rules (+10 pts)."
        c8_kind = "required"
        init_reasons.append("install universal skills")
    checks.append(
        _build_check_entry(
            "ide_and_skill_readiness",
            score=c8_pts,
            max_score=10,
            status=c8_status,
            detail=c8_detail,
            gap_hint=c8_gap,
            gap_kind=c8_kind,
        )
    )

    total_score = sum(int(c["score"]) for c in checks)
    max_score = sum(int(c["max_score"]) for c in checks)
    grade = _grade_from_score(total_score)
    ide_flag = "auto" if detected_ides else "claude-code,vscode"
    rec_cmd = f"conv-mesh-hook init . --preset {rec_preset} --ide {ide_flag} --with-skills --resolve-paths"
    setup_complete = not bool(init_reasons)

    if init_reasons:
        recommendations.insert(0, f"Run `{rec_cmd}` to {', '.join(init_reasons)}.")

    # Deduplicate recommendations while preserving order
    dedup_recs: List[str] = []
    for r in recommendations:
        if r not in dedup_recs:
            dedup_recs.append(r)

    return {
        "ok": True,
        "read_only": True,
        "score": total_score,
        "max_score": max_score,
        "grade": grade,
        "grade_summary": _GRADE_SUMMARIES.get(grade, ""),
        "setup_complete": setup_complete,
        "host_tier": host_tier,
        "detected_stacks": detected_stacks,
        "detected_ides": detected_ides,
        "recommended_preset": rec_preset,
        "recommended_command": rec_cmd,
        "checks": checks,
        "recommendations": dedup_recs,
    }


def _signed_int(val: int) -> str:
    return f"+{val}" if val >= 0 else str(val)


def _summarize_check_change(before_chk: Mapping[str, Any], after_chk: Mapping[str, Any], delta: int) -> str:
    cid = str(after_chk.get("id") or before_chk.get("id") or "")
    after_detail = str(after_chk.get("detail") or "").strip()
    if delta == 0:
        return after_detail
    if cid == "config_and_preset_alignment" and int(before_chk.get("score", 0)) == 0:
        return f"Missing .conv_mesh.toml -> {after_detail}"
    if cid == "lockfile_occ_coverage" and int(before_chk.get("score", 0)) <= 5:
        return f"Unwired lockfile policy -> {after_detail}"
    if cid == "hook_startup_profile" and int(before_chk.get("score", 0)) == 0:
        return f"No hooks wired -> {after_detail}"
    if cid == "hardware_gpu_guard" and int(before_chk.get("score", 0)) <= 2:
        return f"No GPU slot guard -> {after_detail}"
    if cid == "ide_and_skill_readiness" and int(before_chk.get("score", 0)) == 0:
        return f"Skills missing -> {after_detail}"
    before_detail = str(before_chk.get("detail") or "").strip()
    if before_detail and before_detail != after_detail:
        return f"{before_detail} -> {after_detail}"
    return after_detail


def compare_workspace_audits(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
) -> Dict[str, Any]:
    """Compute a structured Pre-Test vs. Post-Test comparison across all 8 checks."""
    before_checks = list(before.get("checks") or ())
    after_checks = list(after.get("checks") or ())
    before_by_id = {str(c.get("id") or ""): c for c in before_checks if isinstance(c, Mapping)}
    after_by_id = {str(c.get("id") or ""): c for c in after_checks if isinstance(c, Mapping)}

    ordered_ids: List[str] = []
    for chk in after_checks + before_checks:
        if not isinstance(chk, Mapping):
            continue
        cid = str(chk.get("id") or "")
        if cid and cid not in ordered_ids:
            ordered_ids.append(cid)

    check_deltas: List[Dict[str, Any]] = []
    remaining_gaps: List[Dict[str, Any]] = []
    for cid in ordered_ids:
        b_chk = before_by_id.get(cid, {})
        a_chk = after_by_id.get(cid, {})
        b_score = int(b_chk.get("score", 0))
        a_score = int(a_chk.get("score", 0))
        m_score = int(a_chk.get("max_score", b_chk.get("max_score", 0)))
        delta = a_score - b_score
        rem = max(0, m_score - a_score)
        title, summary = _CHECK_META.get(cid, (str(a_chk.get("title") or cid), str(a_chk.get("summary") or "")))
        title = str(a_chk.get("title") or title)
        summary = str(a_chk.get("summary") or summary)
        gap_hint = str(a_chk.get("gap_hint") or "")
        gap_kind = "none" if rem == 0 else str(a_chk.get("gap_kind") or "required")

        if delta > 0 and rem > 0 and gap_kind == "optional":
            tag = f"CHANGED +{delta}, OPT -{rem}"
        elif delta > 0 and rem > 0:
            tag = f"CHANGED +{delta}, GAP -{rem}"
        elif delta > 0:
            tag = f"CHANGED +{delta}"
        elif delta < 0:
            tag = f"REGRESSED {delta}"
        elif rem == 0:
            tag = "ALREADY PASS"
        elif gap_kind == "optional":
            tag = f"OPTIONAL -{rem}"
        else:
            tag = f"GAP -{rem}"

        change_summary = _summarize_check_change(b_chk, a_chk, delta)
        row = {
            "id": cid,
            "title": title,
            "summary": summary,
            "before_score": b_score,
            "after_score": a_score,
            "max_score": m_score,
            "delta": delta,
            "remaining_gap": rem,
            "before_status": str(b_chk.get("status") or ""),
            "after_status": str(a_chk.get("status") or ""),
            "before_detail": str(b_chk.get("detail") or ""),
            "after_detail": str(a_chk.get("detail") or ""),
            "change_summary": change_summary,
            "gap_hint": gap_hint,
            "gap_kind": gap_kind,
            "tag": tag,
        }
        check_deltas.append(row)
        if rem > 0:
            remaining_gaps.append(
                {
                    "id": cid,
                    "title": title,
                    "missing_points": rem,
                    "after_score": a_score,
                    "max_score": m_score,
                    "gap_kind": gap_kind,
                    "gap_hint": gap_hint or str(a_chk.get("detail") or ""),
                }
            )

    score_before = int(before.get("score", sum(r["before_score"] for r in check_deltas)))
    score_after = int(after.get("score", sum(r["after_score"] for r in check_deltas)))
    max_score = int(after.get("max_score", before.get("max_score", sum(r["max_score"] for r in check_deltas))))
    grade_before = str(before.get("grade") or _grade_from_score(score_before))
    grade_after = str(after.get("grade") or _grade_from_score(score_after))

    return {
        "ok": True,
        "read_only": True,
        "score_before": score_before,
        "score_after": score_after,
        "score_delta": score_after - score_before,
        "max_score": max_score,
        "grade_before": grade_before,
        "grade_after": grade_after,
        "grade_before_summary": str(before.get("grade_summary") or _GRADE_SUMMARIES.get(grade_before, "")),
        "grade_after_summary": str(after.get("grade_summary") or _GRADE_SUMMARIES.get(grade_after, "")),
        "host_tier_before": before.get("host_tier") or {},
        "host_tier_after": after.get("host_tier") or {},
        "detected_stacks": list(after.get("detected_stacks") or before.get("detected_stacks") or ()),
        "detected_ides_before": list(before.get("detected_ides") or ()),
        "detected_ides_after": list(after.get("detected_ides") or ()),
        "recommended_preset": str(after.get("recommended_preset") or before.get("recommended_preset") or ""),
        "check_deltas": check_deltas,
        "remaining_gaps": remaining_gaps,
    }


def _md_cell(text: Any) -> str:
    return " ".join(str(text or "").split()).replace("|", "\\|")


def _wrap_ascii(text: str, width: int, indent: str = "", subsequent_indent: Optional[str] = None) -> List[str]:
    words = " ".join(str(text or "").split()).split(" ")
    if not words or words == [""]:
        return []
    cont_indent = indent if subsequent_indent is None else subsequent_indent
    out: List[str] = []
    cur = indent
    for w in words:
        if cur in (indent, cont_indent):
            cur = cur + w
        elif len(cur) + 1 + len(w) <= width:
            cur = cur + " " + w
        else:
            out.append(cur)
            cur = cont_indent + w
    if cur not in (indent, cont_indent):
        out.append(cur)
    return out


def format_audit_comparison(
    comparison: Mapping[str, Any],
    *,
    fmt: str = "text",
    explain: bool = False,
    width: int = 86,
) -> str:
    """Format a Pre-Test vs. Post-Test audit comparison in 88-col text or Markdown."""
    s_before = int(comparison.get("score_before", 0))
    s_after = int(comparison.get("score_after", 0))
    s_delta = int(comparison.get("score_delta", s_after - s_before))
    m_score = int(comparison.get("max_score", 100))
    g_before = str(comparison.get("grade_before", _grade_from_score(s_before)))
    g_after = str(comparison.get("grade_after", _grade_from_score(s_after)))
    g_before_sum = str(comparison.get("grade_before_summary") or _GRADE_SUMMARIES.get(g_before, ""))
    g_after_sum = str(comparison.get("grade_after_summary") or _GRADE_SUMMARIES.get(g_after, ""))
    rows = list(comparison.get("check_deltas") or ())
    gaps = list(comparison.get("remaining_gaps") or ())
    tier_after = comparison.get("host_tier_after") or {}
    tier_label = str(tier_after.get("label") or "")

    mode = str(fmt or "text").strip().lower()
    if mode == "markdown":
        lines = [
            f"### conv-mesh Pre-Test vs. Post-Test Readiness: **{s_before}/{m_score} (Grade {g_before}) -> {s_after}/{m_score} (Grade {g_after}, {_signed_int(s_delta)} pts)**",
            "",
        ]
        if tier_label:
            lines.append(f"- Post-test host tier: **{tier_label}**")
        stacks = ", ".join(comparison.get("detected_stacks") or ()) or "generic"
        ides_after = ", ".join(comparison.get("detected_ides_after") or ()) or "none detected"
        lines.append(f"- Detected stacks: `{stacks}` | Post-test IDEs: `{ides_after}`")
        lines.append("")
        if explain:
            lines.extend(
                [
                    "| Check (Plain Name / ID) | Before | After | Delta | Tag | What It Protects | What Changed |",
                    "| :--- | ---: | ---: | ---: | :--- | :--- | :--- |",
                ]
            )
        else:
            lines.extend(
                [
                    "| Check (Plain Name / ID) | Before | After | Delta | Tag | What Changed |",
                    "| :--- | ---: | ---: | ---: | :--- | :--- |",
                ]
            )
        for r in rows:
            chk_cell = f"**{_md_cell(r['title'])}** (`{_md_cell(r['id'])}`)"
            b_cell = f"{r['before_score']}/{r['max_score']}"
            a_cell = f"{r['after_score']}/{r['max_score']}"
            d_cell = _signed_int(int(r["delta"]))
            tag_cell = f"`{_md_cell(r['tag'])}`"
            chg_cell = _md_cell(r["change_summary"])
            if explain:
                lines.append(
                    f"| {chk_cell} | {b_cell} | {a_cell} | {d_cell} | {tag_cell} | {_md_cell(r['summary'])} | {chg_cell} |"
                )
            else:
                lines.append(
                    f"| {chk_cell} | {b_cell} | {a_cell} | {d_cell} | {tag_cell} | {chg_cell} |"
                )
        if gaps:
            rem_total = sum(int(g.get("missing_points", 0)) for g in gaps)
            all_opt = all(str(g.get("gap_kind") or "") == "optional" for g in gaps)
            label_note = "optional upgrade points -- not errors" if all_opt else "remaining points"
            lines.extend(
                [
                    "",
                    f"#### Why {s_after}/{m_score} Instead of {m_score}/{m_score}? ({rem_total} {label_note})",
                    "",
                ]
            )
            for g in gaps:
                kind_tag = "Optional" if g.get("gap_kind") == "optional" else "Action"
                lines.append(
                    f"- **{g['title']}** (`{g['id']}`, -{g['missing_points']} pts, {kind_tag}): {g['gap_hint']}"
                )
        if explain:
            lines.extend(["", "#### Host Tier Scoring Reference", "", "| Host Tier | Targets | Score Behavior |", "| :--- | :--- | :--- |"])
            for t_name, t_targets, t_desc in _HOST_TIER_MATRIX:
                lines.append(f"| {t_name} | {t_targets} | {t_desc} |")
            lines.extend(["", "#### Key Terms (Beginner Guide)", ""])
            for term, desc in _BEGINNER_GLOSSARY:
                lines.append(f"- **{term}:** {desc}")
        return "\n".join(lines) + "\n"

    # Default: IDE-pane-safe 2-line aligned pure 7-bit ASCII rows (<= 88 cols)
    eff_w = max(72, min(88, int(width)))
    out_lines: List[str] = []
    for idx, r in enumerate(rows, start=1):
        left = f"  {idx}. {r['title']} ({r['id']})"
        scores = f"{r['before_score']:>2}/{r['max_score']:<2} -> {r['after_score']:>2}/{r['max_score']:<2}"
        tag_str = f"[{r['tag']}]"
        right = f"{scores}  {tag_str}"
        gap_sp = max(2, eff_w - len(left) - len(right))
        line1 = f"{left}{' ' * gap_sp}{right}"
        if len(line1) > eff_w:
            out_lines.append(left)
            out_lines.append(f"     {right.lstrip()}")
        else:
            out_lines.append(line1)
        out_lines.extend(_wrap_ascii(str(r.get("change_summary") or ""), eff_w, indent="     "))
        if explain and r.get("summary"):
            out_lines.extend(_wrap_ascii(f"Protects: {r['summary']}", eff_w, indent="     "))

    out_lines.append("")
    out_lines.extend(
        _wrap_ascii(
            f"TOTAL: {s_before}/{m_score} (Grade {g_before}: {g_before_sum}) -> "
            f"{s_after}/{m_score} (Grade {g_after}: {g_after_sum}) [{_signed_int(s_delta)} pts]",
            eff_w,
            indent="  ",
        )
    )
    if tier_label:
        out_lines.extend(_wrap_ascii(f"Host tier (post-test): {tier_label}", eff_w, indent="  "))

    if gaps:
        rem_total = sum(int(g.get("missing_points", 0)) for g in gaps)
        all_opt = all(str(g.get("gap_kind") or "") == "optional" for g in gaps)
        kind_desc = "optional upgrade points -- not errors" if all_opt else "remaining points"
        out_lines.append("")
        out_lines.extend(
            _wrap_ascii(
                f"Why {s_after}/{m_score} instead of {m_score}/{m_score}? ({rem_total} {kind_desc})",
                eff_w,
                indent="  ",
            )
        )
        for g in gaps:
            out_lines.extend(
                _wrap_ascii(
                    f"- {g['title']} (-{g['missing_points']} pts, {g['id']}): {g['gap_hint']}",
                    eff_w,
                    indent="    ",
                    subsequent_indent="      ",
                )
            )
    if explain:
        out_lines.append("")
        out_lines.append("  Host Tier Scoring Reference:")
        for t_name, t_targets, t_desc in _HOST_TIER_MATRIX:
            clean_t = t_targets.replace("`", "")
            clean_d = t_desc.replace("`", "")
            out_lines.extend(_wrap_ascii(f"- {t_name} ({clean_t}): {clean_d}", eff_w, indent="    ", subsequent_indent="      "))
        out_lines.append("")
        out_lines.append("  Key Terms (Beginner Guide):")
        for term, desc in _BEGINNER_GLOSSARY:
            out_lines.extend(_wrap_ascii(f"- {term}: {desc.replace('`', '')}", eff_w, indent="    ", subsequent_indent="      "))
    return "\n".join(out_lines) + "\n"


def format_audit_markdown(report: Mapping[str, Any], *, explain: bool = False) -> str:
    """Format a workspace audit report as a beginner- and expert-clear Markdown scorecard."""
    score = int(report.get("score", 0))
    max_score = int(report.get("max_score", 100))
    grade = str(report.get("grade", _grade_from_score(score)))
    grade_sum = str(report.get("grade_summary") or _GRADE_SUMMARIES.get(grade, ""))
    stacks = ", ".join(report.get("detected_stacks") or ()) or "generic"
    ides = ", ".join(report.get("detected_ides") or ()) or "none detected"
    host_tier = report.get("host_tier") or {}
    tier_label = str(host_tier.get("label") or "")
    rec_cmd = str(report.get("recommended_command") or "")
    setup_complete = bool(report.get("setup_complete", False))

    title_grade = f"Grade {grade} -- {grade_sum}" if grade_sum else f"Grade {grade}"
    lines = [
        f"### conv-mesh Workspace Readiness Audit: **{score}/{max_score} ({title_grade})**",
        "",
        "- Read-only scan: zero repository files were modified.",
    ]
    if tier_label:
        lines.append(f"- Host tier: **{tier_label}**")
    lines.append(f"- Detected stacks: `{stacks}` | Detected IDEs: `{ides}`")
    if setup_complete:
        lines.append(
            f"- Setup status: Initialized (no required setup steps remaining; re-run `{rec_cmd} --force` only to reset config)"
        )
    else:
        lines.append(f"- Recommended setup command: `{rec_cmd}`")

    lines.append("")
    if explain:
        lines.extend(
            [
                "| Check (Plain Name / ID) | Score | Status | What It Protects | What Was Found |",
                "| :--- | ---: | :--- | :--- | :--- |",
            ]
        )
    else:
        lines.extend(
            [
                "| Check (Plain Name / ID) | Score | Status | What Was Found |",
                "| :--- | ---: | :--- | :--- |",
            ]
        )

    optional_gaps: List[Mapping[str, Any]] = []
    for chk in report.get("checks") or ():
        cid = str(chk.get("id") or "")
        meta_title, meta_sum = _CHECK_META.get(cid, (cid, ""))
        c_title = str(chk.get("title") or meta_title)
        c_sum = str(chk.get("summary") or meta_sum)
        chk_cell = f"**{_md_cell(c_title)}** (`{_md_cell(cid)}`)"
        if explain:
            lines.append(
                f"| {chk_cell} | {chk['score']}/{chk['max_score']} | {str(chk['status']).upper()} | {_md_cell(c_sum)} | {_md_cell(chk['detail'])} |"
            )
        else:
            lines.append(
                f"| {chk_cell} | {chk['score']}/{chk['max_score']} | {str(chk['status']).upper()} | {_md_cell(chk['detail'])} |"
            )
        if int(chk.get("score", 0)) < int(chk.get("max_score", 0)) and chk.get("gap_kind") == "optional":
            optional_gaps.append(chk)

    if optional_gaps:
        rem_opt = sum(int(c["max_score"]) - int(c["score"]) for c in optional_gaps)
        lines.extend(["", f"#### Optional Upgrades ({rem_opt} pts remaining -- Not Errors)", ""])
        for chk in optional_gaps:
            cid = str(chk.get("id") or "")
            c_title = str(chk.get("title") or _CHECK_META.get(cid, (cid, ""))[0])
            miss = int(chk["max_score"]) - int(chk["score"])
            hint = str(chk.get("gap_hint") or chk.get("detail") or "")
            lines.append(f"- **{c_title}** (`{cid}`, -{miss} pts): {hint}")

    recs = report.get("recommendations") or ()
    if recs:
        lines.extend(["", "#### Recommended Next Steps", ""])
        for idx, rec in enumerate(recs, start=1):
            lines.append(f"{idx}. {rec}")

    if explain:
        lines.extend(["", "#### Host Tier Scoring Reference", "", "| Host Tier | Targets | Score Behavior |", "| :--- | :--- | :--- |"])
        for t_name, t_targets, t_desc in _HOST_TIER_MATRIX:
            lines.append(f"| {t_name} | {t_targets} | {t_desc} |")
        lines.extend(["", "#### Key Terms (Beginner Guide)", ""])
        for term, desc in _BEGINNER_GLOSSARY:
            lines.append(f"- **{term}:** {desc}")

    return "\n".join(lines) + "\n"
