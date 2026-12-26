#!/usr/bin/env python3
"""Build and verify deterministic Marketplace and OS-targeted Profile A plugin ZIPs."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import stat
import sys
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence, Tuple

FIXED_ZIP_DATETIME: Tuple[int, int, int, int, int, int] = (2026, 1, 1, 0, 0, 0)
ZIP_CREATE_SYSTEM_UNIX = 3
ZIP_REGULAR_ATTR = 0o100644 << 16
ZIP_EXEC_ATTR = 0o100755 << 16

_SKIP_DIR_NAMES = frozenset({"__pycache__", ".git", ".pytest_cache", ".mypy_cache", ".ruff_cache"})
_SKIP_FILE_SUFFIXES = (".pyc", ".pyo", ".tmp", ".bak")

_REQUIRED_COMMON_FILES = (
    "LICENSE",
    "README.md",
    "SECURITY.md",
    "CHANGELOG.md",
    "SUPPORT.md",
    "plugin.json",
    "assets/logo.svg",
    "hooks.json",
    "mcp_config.json",
    "scripts/run_hook.py",
    "scripts/run_server.py",
    "rules/AGENTS.md",
)

_EXPECTED_SKILL_FILES = (
    "skills/conv-mesh/SKILL.md",
    "skills/conv-mesh-context-hygiene/SKILL.md",
    "skills/conv-mesh-perf-triage/SKILL.md",
    "skills/conv-mesh-safe-handoff/SKILL.md",
    "skills/conv-mesh-workspace-audit/SKILL.md",
    "skills/conv-mesh-worktree-flow/SKILL.md",
)


def _is_unix_exec(rel_posix: str) -> bool:
    rel = rel_posix.lstrip("/")
    return rel.endswith(".sh") or rel in (
        "scripts/launch.mjs",
        "scripts/run_hook.py",
        "scripts/run_server.py",
    )


def _iter_clean_files(root_dir: Path) -> List[Tuple[str, bytes]]:
    rows: List[Tuple[str, bytes]] = []
    for path in sorted(root_dir.rglob("*"), key=lambda p: p.relative_to(root_dir).as_posix()):
        if not path.is_file():
            continue
        rel = path.relative_to(root_dir)
        if any(part in _SKIP_DIR_NAMES for part in rel.parts):
            continue
        if path.name.endswith(_SKIP_FILE_SUFFIXES):
            continue
        data = path.read_bytes().replace(b"\r\n", b"\n")
        rows.append((rel.as_posix(), data))
    return rows


def collect_profile_a_map(repo_root: Path, target_os: str) -> Dict[str, bytes]:
    if target_os not in ("marketplace", "win", "unix"):
        raise ValueError(f"Unsupported target_os: {target_os}")
    bundle_dir = repo_root / "plugin_bundle"
    src_pkg_dir = repo_root / "src" / "conv_mesh"
    bundle_files = dict(_iter_clean_files(bundle_dir))
    is_marketplace = target_os == "marketplace"
    fmap: Dict[str, bytes] = {
        "hooks.json": bundle_files["hooks.json" if is_marketplace else f"hooks.{target_os}.json"],
        "mcp_config.json": bundle_files["mcp_config.json" if is_marketplace else f"mcp_config.{target_os}.json"],
        "scripts/run_hook.py": bundle_files["scripts/run_hook.py"],
        "scripts/run_server.py": bundle_files["scripts/run_server.py"],
        "rules/AGENTS.md": bundle_files["rules/AGENTS.md"],
        "plugin.json": bundle_files["plugin.json"],
        "assets/logo.svg": bundle_files["assets/logo.svg"],
    }
    if is_marketplace:
        fmap["scripts/launch.mjs"] = bundle_files["scripts/launch.mjs"]
        fmap["README.md"] = bundle_files["README.md"]
        root_docs: Tuple[str, ...] = ("LICENSE", "SECURITY.md", "CHANGELOG.md", "SUPPORT.md")
    else:
        root_docs = ("LICENSE", "README.md", "SECURITY.md", "CHANGELOG.md", "SUPPORT.md")
    for doc_name in root_docs:
        doc_path = repo_root / doc_name
        if not doc_path.is_file():
            raise FileNotFoundError(f"Missing required root file for plugin bundle: {doc_path}")
        fmap[doc_name] = doc_path.read_bytes().replace(b"\r\n", b"\n")
    for rel, data in sorted(bundle_files.items()):
        if rel.startswith("skills/") and rel.endswith(".md"):
            fmap[rel] = data
    vendor_prefix = "scripts/_vendor/conv_mesh" if is_marketplace else "vendor/conv_mesh"
    for rel, data in _iter_clean_files(src_pkg_dir):
        fmap[f"{vendor_prefix}/{rel}"] = data
    return fmap


def write_deterministic_zip(out_zip: Path, file_map: Mapping[str, bytes], *, unix_exec_bits: bool) -> Tuple[str, int]:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.comment = b""
        for arcname in sorted(file_map.keys()):
            zi = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DATETIME)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = ZIP_CREATE_SYSTEM_UNIX
            zi.external_attr = ZIP_EXEC_ATTR if (unix_exec_bits and _is_unix_exec(arcname)) else ZIP_REGULAR_ATTR
            zi.internal_attr = 0
            zi.extra = b""
            zi.comment = b""
            zf.writestr(zi, file_map[arcname])
    raw = buf.getvalue()
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    out_zip.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest(), len(raw)


def write_sha256sums(out_dir: Path, files: Sequence[Path]) -> Path:
    """Write deterministic sorted SHA256SUMS.txt for release artifacts."""
    lines: List[str] = []
    for fp in sorted((Path(f) for f in files), key=lambda p: p.name):
        digest = hashlib.sha256(fp.read_bytes()).hexdigest()
        lines.append(f"{digest}  {fp.name}")
    checksum_path = out_dir / "SHA256SUMS.txt"
    checksum_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return checksum_path


def _rmtree_safe(path: Path) -> None:
    if not path.exists():
        return

    def _on_err(func: Any, p: str, _exc: Any) -> None:
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            func(p)
        except OSError:
            pass

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_on_err)
    else:
        shutil.rmtree(path, onerror=_on_err)


_RAW_MESH_TOOL_RE = re.compile(r"\bmesh_[a-z_]+\b")


def _verify_plugin_json(pjson: Dict[str, Any], label: str) -> List[str]:
    errors: List[str] = []
    if not pjson.get("$schema"):
        errors.append(f"PLUGIN_JSON_MISSING_SCHEMA:{label}")
    if pjson.get("license") != "Apache-2.0":
        errors.append(f"PLUGIN_JSON_BAD_LICENSE:{label}")
    if not isinstance(pjson.get("keywords"), list) or not pjson.get("keywords"):
        errors.append(f"PLUGIN_JSON_MISSING_KEYWORDS:{label}")
    if pjson.get("logo") != "assets/logo.svg":
        errors.append(f"PLUGIN_JSON_BAD_LOGO:{label}")
    if not pjson.get("homepage") or not pjson.get("repository"):
        errors.append(f"PLUGIN_JSON_MISSING_URLS:{label}")
    prompts = pjson.get("suggestedPrompts")
    if (
        not isinstance(prompts, list)
        or not prompts
        or not all(isinstance(item, str) and item.strip() for item in prompts)
    ):
        errors.append(f"PLUGIN_JSON_MISSING_SUGGESTED_PROMPTS:{label}")
    elif any(_RAW_MESH_TOOL_RE.search(item) for item in prompts):
        errors.append(f"PLUGIN_JSON_RAW_TOOL_IN_SUGGESTED_PROMPTS:{label}")
    return errors


def _verify_hooks_and_mcp(
    hooks_obj: Dict[str, Any],
    mcp_obj: Dict[str, Any],
    label: str,
    *,
    is_marketplace: bool,
) -> List[str]:
    errors: List[str] = []
    expected_hook_substr = "node ./scripts/launch.mjs" if is_marketplace else "./scripts/run_hook.py"
    for key in ("conv-mesh-pretool", "conv-mesh-posttool", "conv-mesh-wakeup", "conv-mesh-cleanup"):
        blob = json.dumps(hooks_obj.get(key, {}), allow_nan=False)
        if expected_hook_substr not in blob or "${PLUGIN_ROOT}" in blob:
            errors.append(f"INVALID_HOOK_CMD:{label}:{key}")
    srv = (mcp_obj.get("mcpServers") or {}).get("conv-mesh") or {}
    cmd = str(srv.get("command") or "")
    args = list(srv.get("args") or [])
    if is_marketplace:
        if cmd != "node" or "${PLUGIN_ROOT}/scripts/launch.mjs" not in args or "mcp" not in args:
            errors.append(f"MCP_CONFIG_INVALID_MARKETPLACE:{label}:{cmd}:{args}")
    else:
        for flag in ("-I", "-S", "-O", "-X", "utf8", "-u", "${PLUGIN_ROOT}/scripts/run_server.py"):
            if flag not in args:
                errors.append(f"MCP_CONFIG_MISSING_FLAG:{label}:{flag}:{args}")
    return errors


def stage_marketplace_tree(
    repo_root: Path,
    stage_dir: Path,
    *,
    verify: bool = True,
) -> Dict[str, Any]:
    """Write the deterministic self-contained Marketplace plugin directory."""
    fmap = collect_profile_a_map(repo_root, "marketplace")
    target = stage_dir.resolve()
    _rmtree_safe(target)
    target.mkdir(parents=True, exist_ok=True)
    exec_scripts: List[str] = []
    for rel_posix in sorted(fmap.keys()):
        dest = target / Path(rel_posix)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(fmap[rel_posix])
        if _is_unix_exec(rel_posix):
            exec_scripts.append(rel_posix)
            if os.name != "nt":
                os.chmod(dest, 0o755)
    errors: List[str] = []
    if verify:
        required = (
            list(_REQUIRED_COMMON_FILES)
            + ["scripts/launch.mjs"]
            + list(_EXPECTED_SKILL_FILES)
            + ["scripts/_vendor/conv_mesh/__init__.py"]
        )
        for req in required:
            if not (target / Path(req)).is_file():
                errors.append(f"STAGED_MISSING:{req}")
        pjson_path = target / "plugin.json"
        if pjson_path.is_file():
            errors.extend(_verify_plugin_json(json.loads(pjson_path.read_text(encoding="utf-8")), target.name))
        hooks_path = target / "hooks.json"
        mcp_path = target / "mcp_config.json"
        if hooks_path.is_file() and mcp_path.is_file():
            errors.extend(
                _verify_hooks_and_mcp(
                    json.loads(hooks_path.read_text(encoding="utf-8")),
                    json.loads(mcp_path.read_text(encoding="utf-8")),
                    target.name,
                    is_marketplace=True,
                )
            )
    return {
        "ok": len(errors) == 0,
        "stage_dir": str(target),
        "file_count": len(fmap),
        "exec_scripts": exec_scripts,
        "errors": errors,
    }


def verify_profile_a_zip(zip_path: Path, *, expect_unix_exec: bool, is_marketplace: bool = False) -> List[str]:
    errors: List[str] = []
    if not zip_path.is_file():
        return [f"ZIP_MISSING:{zip_path}"]
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = set(zf.namelist())
        required = list(_REQUIRED_COMMON_FILES) + (["scripts/launch.mjs"] if is_marketplace else [])
        for req in required:
            if req not in names:
                errors.append(f"MISSING_MEMBER:{zip_path.name}:{req}")
        for skill_rel in _EXPECTED_SKILL_FILES:
            if skill_rel not in names:
                errors.append(f"MISSING_SKILL:{zip_path.name}:{skill_rel}")
        vendor_init = "scripts/_vendor/conv_mesh/__init__.py" if is_marketplace else "vendor/conv_mesh/__init__.py"
        if vendor_init not in names:
            errors.append(f"MISSING_VENDOR_PKG:{zip_path.name}:{vendor_init}")
        if "hooks.json" in names and "mcp_config.json" in names:
            errors.extend(
                _verify_hooks_and_mcp(
                    json.loads(zf.read("hooks.json").decode("utf-8")),
                    json.loads(zf.read("mcp_config.json").decode("utf-8")),
                    zip_path.name,
                    is_marketplace=is_marketplace,
                )
            )
        if "plugin.json" in names:
            pjson = json.loads(zf.read("plugin.json").decode("utf-8"))
            errors.extend(_verify_plugin_json(pjson, zip_path.name))
        for info in zf.infolist():
            if info.date_time != FIXED_ZIP_DATETIME:
                errors.append(f"BAD_TIMESTAMP:{zip_path.name}:{info.filename}")
            if expect_unix_exec and _is_unix_exec(info.filename):
                mode = (info.external_attr >> 16) & 0o777
                if mode != 0o755:
                    errors.append(f"BAD_UNIX_EXEC_MODE:{zip_path.name}:{info.filename}:{oct(mode)}")
    return errors


def build_plugin_zips(
    repo_root: Path,
    out_dir: Path,
    *,
    verify: bool = True,
    write_checksums: bool = False,
) -> Dict[str, Any]:
    mkt_zip = out_dir / "conv-mesh-plugin-marketplace.zip"
    win_zip = out_dir / "conv-mesh-plugin-win.zip"
    unix_zip = out_dir / "conv-mesh-plugin-unix.zip"
    mkt_sha, mkt_bytes = write_deterministic_zip(
        mkt_zip, collect_profile_a_map(repo_root, "marketplace"), unix_exec_bits=True
    )
    win_sha, win_bytes = write_deterministic_zip(
        win_zip, collect_profile_a_map(repo_root, "win"), unix_exec_bits=False
    )
    unix_sha, unix_bytes = write_deterministic_zip(
        unix_zip, collect_profile_a_map(repo_root, "unix"), unix_exec_bits=True
    )
    errors: List[str] = []
    if verify:
        errors.extend(verify_profile_a_zip(mkt_zip, expect_unix_exec=True, is_marketplace=True))
        errors.extend(verify_profile_a_zip(win_zip, expect_unix_exec=False, is_marketplace=False))
        errors.extend(verify_profile_a_zip(unix_zip, expect_unix_exec=True, is_marketplace=False))
    checksums_path = ""
    if write_checksums:
        cs_p = write_sha256sums(out_dir, [mkt_zip, win_zip, unix_zip])
        checksums_path = str(cs_p)
        if verify:
            expected = {mkt_zip.name: mkt_sha, win_zip.name: win_sha, unix_zip.name: unix_sha}
            parsed: Dict[str, str] = {}
            for line in cs_p.read_text(encoding="utf-8").splitlines():
                parts = line.split("  ", 1)
                if len(parts) == 2:
                    parsed[parts[1]] = parts[0]
            if parsed != expected:
                errors.append(f"CHECKSUM_MISMATCH:{cs_p}")
    out: Dict[str, Any] = {
        "ok": len(errors) == 0,
        "marketplace_zip": {"path": str(mkt_zip), "sha256": mkt_sha, "bytes": mkt_bytes},
        "win_zip": {"path": str(win_zip), "sha256": win_sha, "bytes": win_bytes},
        "unix_zip": {"path": str(unix_zip), "sha256": unix_sha, "bytes": unix_bytes},
        "errors": errors,
    }
    if checksums_path:
        out["checksums_path"] = checksums_path
    return out


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build and verify conv-mesh plugin ZIPs.")
    parser.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[1]), help="Repository root.")
    parser.add_argument("--out-dir", default="dist", help="Output directory for plugin ZIPs.")
    parser.add_argument(
        "--stage-marketplace-dir",
        default=None,
        help="Optional directory to stage the self-contained Marketplace plugin tree.",
    )
    parser.add_argument("--verify", action="store_true", help="Verify built ZIP contents and metadata.")
    parser.add_argument("--write-checksums", action="store_true", help="Write deterministic SHA256SUMS.txt.")
    parser.add_argument("--json", action="store_true", help="Print JSON summary.")
    ns = parser.parse_args(list(argv) if argv is not None else None)

    repo_root = Path(ns.repo_root).resolve()
    out_dir = Path(ns.out_dir).resolve()
    res = build_plugin_zips(
        repo_root,
        out_dir,
        verify=bool(ns.verify),
        write_checksums=bool(ns.write_checksums),
    )
    if ns.stage_marketplace_dir:
        stage_res = stage_marketplace_tree(
            repo_root,
            Path(ns.stage_marketplace_dir).resolve(),
            verify=bool(ns.verify),
        )
        res["marketplace_stage"] = stage_res
        if not stage_res["ok"]:
            res["errors"].extend(stage_res["errors"])
            res["ok"] = False
    if ns.json:
        print(json.dumps(res, indent=2, ensure_ascii=True, allow_nan=False))
    else:
        print(f"profile_a_zips ok={res['ok']} errors={len(res['errors'])}")
        if res["errors"]:
            for err in res["errors"]:
                print(err, file=sys.stderr)
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
