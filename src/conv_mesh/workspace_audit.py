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
_MCP_ONLY_IDES = frozenset({"vscode", "codex", "goose"})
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
        if "conv-mesh-hook" in raw or "run_hook.py" in raw:
            found_any = True
            sources.append(rel)
            if ("-S" in raw and "-O" in raw) or "run_hook.py" in raw:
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
        ".agents/skills/conv_mesh/SKILL.md",
        ".claude/skills/conv_mesh/SKILL.md",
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

    checks: List[Dict[str, Any]] = []
    recommendations: List[str] = []

    # 1. Git worktree readiness (15 pts)
    if git_info.is_git_repo and git_ok:
        c1_pts, c1_status = 15, "pass"
        c1_detail = f"Git {'.'.join(str(x) for x in git_ver)} ready for merge-tree worktrees."
    elif git_info.is_git_repo:
        c1_pts, c1_status = 6, "warn"
        c1_detail = f"Git repository detected, but version check reported: {git_msg}"
        recommendations.append("Upgrade Git to >= 2.38 to enable serialized git merge-tree worktree merges.")
    else:
        c1_pts, c1_status = 0, "fail"
        c1_detail = "Not inside a Git repository; linked worktree isolation is unavailable."
        recommendations.append("Initialize Git (`git init`) to unlock linked worktrees and merge-queue safety.")
    checks.append(
        {
            "id": "git_worktree_readiness",
            "score": c1_pts,
            "max_score": 15,
            "status": c1_status,
            "detail": c1_detail,
        }
    )

    # 2. Config & preset alignment (15 pts)
    has_toml = bool(cfg.config_path and Path(cfg.config_path).is_file())
    has_rules = len(cfg.command_rules) > 0
    if has_toml and has_rules:
        c2_pts, c2_status = 15, "pass"
        c2_detail = f".conv_mesh.toml loaded with {len(cfg.command_rules)} command rule(s)."
    elif has_toml:
        c2_pts, c2_status = 8, "warn"
        c2_detail = ".conv_mesh.toml exists but defines no [[hooks.command_rules]] for heavy local commands."
        recommendations.append(
            f"Run `conv-mesh-hook init . --preset {rec_preset} --force` or add [[hooks.command_rules]] for {detected_stacks or ['your stack']}."
        )
    else:
        c2_pts, c2_status = 0, "fail"
        c2_detail = f"No .conv_mesh.toml found; recommended preset for detected stacks ({', '.join(detected_stacks) or 'generic'}): {rec_preset}."
        recommendations.append(f"Bootstrap `.conv_mesh.toml` via `conv-mesh-hook init . --preset {rec_preset}`.")
    checks.append(
        {
            "id": "config_and_preset_alignment",
            "score": c2_pts,
            "max_score": 15,
            "status": c2_status,
            "detail": c2_detail,
        }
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
            recommendations.append(f"Add {uncovered} under `[manifests] extra_paths` in `.conv_mesh.toml`.")
        else:
            c3_detail = "Lockfile OCC policy exists, but zero active IDE hooks or MCP configs are wired."
        recommendations.append("Wire IDE hooks or MCP via `conv-mesh-hook init . --ide auto --with-skills` to enforce OCC locks.")
    elif not uncovered:
        c3_pts, c3_status = 15, "pass"
        c3_detail = (
            f"All {len(present_manifests)} detected lockfile/schema manifest(s) covered by SHA-256 OCC."
            if present_manifests
            else "Default lockfile OCC protection active (10 standard lockfile names)."
        )
    else:
        c3_pts, c3_status = 8, "warn"
        c3_detail = f"Uncovered repo manifests detected: {', '.join(uncovered)}."
        recommendations.append(f"Add {uncovered} under `[manifests] extra_paths` in `.conv_mesh.toml`.")
    checks.append(
        {
            "id": "lockfile_occ_coverage",
            "score": c3_pts,
            "max_score": 15,
            "status": c3_status,
            "detail": c3_detail,
        }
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
    elif max_instr <= 24576:
        c4_pts, c4_status = 9, "warn"
        biggest = max(instr_sizes.items(), key=lambda kv: kv[1])
        c4_detail = f"Instruction file '{biggest[0]}' is {biggest[1]} B (> 8 KB); consider progressive-disclosure skills."
        recommendations.append(
            f"Trim '{biggest[0]}' below 8 KB by moving long reference procedures into on-demand SKILL.md files."
        )
    else:
        c4_pts, c4_status = 3, "fail"
        biggest = max(instr_sizes.items(), key=lambda kv: kv[1])
        c4_detail = f"Instruction file '{biggest[0]}' is {biggest[1]} B (> 24 KB truncation and KV-cache bloat risk)."
        recommendations.append(
            f"Split '{biggest[0]}' ({biggest[1]} B) into compact root rules (< 4 KB) plus progressive-disclosure SKILL.md modules."
        )
    checks.append(
        {
            "id": "instruction_prompt_budget",
            "score": c4_pts,
            "max_score": 15,
            "status": c4_status,
            "detail": c4_detail,
            "files": instr_sizes,
        }
    )

    # 5. Hook startup profile (10 pts)
    mcp_only_ides = bool(detected_ides) and all(ide in _MCP_ONLY_IDES for ide in detected_ides)
    if has_fast_hook:
        c5_pts, c5_status = 10, "pass"
        c5_detail = f"Fast -S -O / direct hook invocation configured in {', '.join(hook_sources)}."
    elif has_hook:
        c5_pts, c5_status = 7, "pass"
        c5_detail = f"conv-mesh hooks configured in {', '.join(hook_sources)} (Profile B CLI entrypoint)."
    elif mcp_only_ides and has_mcp:
        c5_pts, c5_status = 10, "pass"
        c5_detail = f"Lifecycle hooks N/A for MCP-only IDE(s) ({', '.join(detected_ides)}); cooperative MCP wired in {', '.join(mcp_sources)}."
    else:
        c5_pts, c5_status = 0, "warn"
        c5_detail = "No workspace IDE lifecycle hooks wired for conv-mesh yet."
        recommendations.append("Wire non-destructive IDE hooks via `conv-mesh-hook init . --ide auto --with-skills`.")
    checks.append(
        {
            "id": "hook_startup_profile",
            "score": c5_pts,
            "max_score": 10,
            "status": c5_status,
            "detail": c5_detail,
        }
    )

    # 6. Hardware GPU guard (10 pts)
    if not gpu_tool:
        c6_pts, c6_status = 10, "pass"
        c6_detail = "No local GPU CLI (nvidia-smi/amd-smi/rocm-smi) detected; CPU-only mode nominal."
    else:
        has_hg = len(cfg.health_gated_slots) > 0
        probe_env_flag = _is_gpu_probe_enabled_env()
        has_probe_env = bool(probe_env_flag) if probe_env_flag is not None else False
        if has_hg and has_probe_env:
            c6_pts, c6_status = 10, "pass"
            c6_detail = f"GPU CLI '{gpu_tool}' guarded by health_gated slots and CONV_MESH_GPU_PROBE."
        elif has_hg or has_probe_env:
            c6_pts, c6_status = 6, "warn"
            c6_detail = f"GPU CLI '{gpu_tool}' partially guarded (health_gated={has_hg}, CONV_MESH_GPU_PROBE={has_probe_env})."
            recommendations.append("Enable both `[slots.health_gated]` GPU slots and `CONV_MESH_GPU_PROBE=auto` to block cascading VRAM leaks.")
        else:
            c6_pts, c6_status = 2, "warn"
            c6_detail = f"GPU CLI '{gpu_tool}' detected with no health-gated GPU slots configured."
            recommendations.append("Configure `[slots.health_gated] slots = [\"gpu_train\"]` and set `CONV_MESH_GPU_PROBE=auto`.")
    checks.append(
        {
            "id": "hardware_gpu_guard",
            "score": c6_pts,
            "max_score": 10,
            "status": c6_status,
            "detail": c6_detail,
        }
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
    if tainted_slots:
        c7_pts -= 5
        issues_7.append(f"active tainted slots: {', '.join(tainted_slots)}")
        recommendations.append("Inspect GPU/RAM health and clear TAINTED_RECOVERY slots before resuming jobs.")
    if ignored_keys:
        c7_pts -= 5
        issues_7.append(f"untrusted Tier-B keys ignored: {', '.join(ignored_keys)}")
        recommendations.append("Review `.conv_mesh.toml` and run `conv-mesh-hook trust add .` if Tier-B overrides are intentional.")
    c7_status = "pass" if c7_pts == 10 else ("warn" if c7_pts >= 5 else "fail")
    c7_detail = "Trust boundary clean and zero tainted slots." if not issues_7 else "; ".join(issues_7)
    checks.append(
        {
            "id": "trust_boundary_posture",
            "score": max(0, c7_pts),
            "max_score": 10,
            "status": c7_status,
            "detail": c7_detail,
        }
    )

    # 8. IDE & universal skill readiness (10 pts)
    has_skills, skill_sources = _inspect_installed_skills_and_rules(root)
    mcp_only_wired = mcp_only_ides and has_mcp
    ide_wired = has_hook or mcp_only_wired or not detected_ides
    if has_skills and ide_wired:
        c8_pts, c8_status = 10, "pass"
        c8_detail = f"Universal conv-mesh skills/rules installed ({', '.join(skill_sources[:3])})."
    elif has_skills or has_hook or mcp_only_wired:
        c8_pts, c8_status = 5, "warn"
        c8_detail = (
            f"Partial IDE setup (hooks={has_hook}, mcp={has_mcp}, skills={has_skills}, detected_ides={detected_ides or ['none']})."
        )
        recommendations.append("Run `conv-mesh-hook init . --ide auto --with-skills` to install both hooks and universal skills.")
    else:
        c8_pts, c8_status = 0, "warn"
        c8_detail = f"Universal skills not yet installed (detected IDEs: {', '.join(detected_ides) or 'none'})."
        recommendations.append("Run `conv-mesh-hook init . --ide auto --with-skills` to install universal skills and IDE configs.")
    checks.append(
        {
            "id": "ide_and_skill_readiness",
            "score": c8_pts,
            "max_score": 10,
            "status": c8_status,
            "detail": c8_detail,
        }
    )

    total_score = sum(int(c["score"]) for c in checks)
    max_score = sum(int(c["max_score"]) for c in checks)
    ide_flag = "auto" if detected_ides else "claude-code,vscode"
    rec_cmd = f"conv-mesh-hook init . --preset {rec_preset} --ide {ide_flag} --with-skills"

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
        "grade": _grade_from_score(total_score),
        "detected_stacks": detected_stacks,
        "detected_ides": detected_ides,
        "recommended_preset": rec_preset,
        "recommended_command": rec_cmd,
        "checks": checks,
        "recommendations": dedup_recs,
    }


def format_audit_markdown(report: Mapping[str, Any]) -> str:
    """Format a workspace audit report as a concise Markdown scorecard."""
    score = int(report.get("score", 0))
    max_score = int(report.get("max_score", 100))
    grade = str(report.get("grade", "D"))
    stacks = ", ".join(report.get("detected_stacks") or ()) or "generic"
    ides = ", ".join(report.get("detected_ides") or ()) or "none detected"
    lines = [
        f"### conv-mesh Workspace Readiness Audit: **{score}/{max_score} (Grade {grade})**",
        "",
        f"- Detected stacks: `{stacks}` | Detected IDEs: `{ides}`",
        f"- Recommended setup command: `{report.get('recommended_command', '')}`",
        "",
        "| Check | Score | Status | Detail |",
        "| :--- | ---: | :--- | :--- |",
    ]
    for chk in report.get("checks") or ():
        lines.append(
            f"| `{chk['id']}` | {chk['score']}/{chk['max_score']} | {str(chk['status']).upper()} | {chk['detail']} |"
        )
    recs = report.get("recommendations") or ()
    if recs:
        lines.extend(["", "#### Recommended Next Steps", ""])
        for idx, rec in enumerate(recs, start=1):
            lines.append(f"{idx}. {rec}")
    return "\n".join(lines) + "\n"
