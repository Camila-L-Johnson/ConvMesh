"""Portable CLI entrypoint for conv-mesh-hook and operator subcommands."""

from __future__ import annotations

import json
import os
import sys

TYPE_CHECKING = False
if TYPE_CHECKING:
    from pathlib import Path
    from typing import Any, Dict, List, Optional, Sequence

from conv_mesh.hooks.wire_adapter import adapt_hook_output, should_emit_empty_stdout

_STARTER_TOML = """# Passive repository coordination settings for conv-mesh
schema_version = 1

[slots]
policy = "open"
default_ttl_sec = 20.0
hook_default_ttl_sec = 180.0

[slots.hierarchies]
# Depth-1 disjoint parent trees, e.g.:
# docker = ["gpu_train", "integration_db"]

[slots.health_gated]
slots = []

[manifests]
replace_defaults = false
ttl_sec = 120.0
extra_paths = []

[hooks]
strict = true
advisory_file_ttl_sec = 45.0
release_prior_advisory_on_next_edit = true
auto_release_advisory_on_posttool = false

[worktree]
base_branch = "main"
merge_timeout_sec = 120.0
verify_timeout_sec = 300.0
"""

_PRESET_PYTHON_GPU = """# Passive repository coordination settings for conv-mesh (preset: python-gpu)
schema_version = 1

[slots]
policy = "declared"
declared = ["gpu_train", "pytest_suite", "build_ext", "merge_queue"]
default_ttl_sec = 30.0
hook_default_ttl_sec = 180.0

[slots.hierarchies]

[slots.health_gated]
slots = ["gpu_train"]

[manifests]
replace_defaults = false
ttl_sec = 120.0
extra_paths = ["pyproject.toml"]

[hooks]
strict = true
advisory_file_ttl_sec = 45.0
release_prior_advisory_on_next_edit = true
auto_release_advisory_on_posttool = false

[[hooks.command_rules]]
slot = "gpu_train"
ttl_sec = 300.0
mode = "EXCLUSIVE"
command_names = ["torchrun", "accelerate", "deepspeed"]
script_stems = []
arg_globs = []

[[hooks.command_rules]]
slot = "gpu_train"
ttl_sec = 300.0
mode = "EXCLUSIVE"
command_names = []
script_stems = ["train", "finetune", "benchmark_gpu"]
arg_globs = []

[[hooks.command_rules]]
slot = "gpu_train"
ttl_sec = 300.0
mode = "EXCLUSIVE"
command_names = ["python", "python3", "py"]
script_stems = []
arg_globs = ["*--gpu*", "*--cuda*", "*--rocm*"]

[[hooks.command_rules]]
slot = "pytest_suite"
ttl_sec = 180.0
mode = "EXCLUSIVE"
command_names = ["pytest"]
script_stems = ["pytest"]
arg_globs = []

[[hooks.command_rules]]
slot = "pytest_suite"
ttl_sec = 180.0
mode = "EXCLUSIVE"
command_names = ["python", "python3", "py"]
script_stems = []
arg_globs = ["*-m pytest*"]

[[hooks.command_rules]]
slot = "build_ext"
ttl_sec = 180.0
mode = "EXCLUSIVE"
command_names = ["maturin", "cmake", "make"]
script_stems = []
arg_globs = []

[worktree]
base_branch = "main"
merge_timeout_sec = 120.0
verify_timeout_sec = 300.0
"""

_PRESET_RUST_CARGO = """# Passive repository coordination settings for conv-mesh (preset: rust-cargo)
schema_version = 1

[slots]
policy = "declared"
declared = ["cargo_build", "cargo_test", "merge_queue"]
default_ttl_sec = 30.0
hook_default_ttl_sec = 180.0

[slots.hierarchies]

[slots.health_gated]
slots = []

[manifests]
replace_defaults = false
ttl_sec = 120.0
extra_paths = ["Cargo.toml"]

[hooks]
strict = true
advisory_file_ttl_sec = 45.0
release_prior_advisory_on_next_edit = true
auto_release_advisory_on_posttool = false

[[hooks.command_rules]]
slot = "cargo_build"
ttl_sec = 180.0
mode = "EXCLUSIVE"
command_names = ["cargo"]
script_stems = []
arg_globs = ["build", "build *", "check", "check *", "clippy", "clippy *", "doc", "doc *", "update", "update *", "run", "run *", "add", "add *", "remove", "remove *"]

[[hooks.command_rules]]
slot = "cargo_test"
ttl_sec = 180.0
mode = "EXCLUSIVE"
command_names = ["cargo"]
script_stems = []
arg_globs = ["test", "test *", "bench", "bench *"]

[worktree]
base_branch = "main"
merge_timeout_sec = 120.0
verify_timeout_sec = 300.0
"""

_PRESET_NODE_MONOREPO = """# Passive repository coordination settings for conv-mesh (preset: node-monorepo)
schema_version = 1

[slots]
policy = "declared"
declared = ["pkg_install", "monorepo_build", "e2e_test", "merge_queue"]
default_ttl_sec = 30.0
hook_default_ttl_sec = 180.0

[slots.hierarchies]

[slots.health_gated]
slots = []

[manifests]
replace_defaults = false
ttl_sec = 120.0
extra_paths = ["package.json", "pnpm-workspace.yaml"]

[hooks]
strict = true
advisory_file_ttl_sec = 45.0
release_prior_advisory_on_next_edit = true
auto_release_advisory_on_posttool = false

[[hooks.command_rules]]
slot = "pkg_install"
ttl_sec = 180.0
mode = "EXCLUSIVE"
command_names = ["npm", "pnpm", "yarn", "bun"]
script_stems = []
arg_globs = ["install", "install *", "add", "add *", "remove *", "update", "update *", "ci", "ci *"]

[[hooks.command_rules]]
slot = "monorepo_build"
ttl_sec = 180.0
mode = "EXCLUSIVE"
command_names = ["turbo", "nx", "vite", "tsc"]
script_stems = []
arg_globs = []

[[hooks.command_rules]]
slot = "e2e_test"
ttl_sec = 180.0
mode = "EXCLUSIVE"
command_names = ["playwright", "cypress"]
script_stems = []
arg_globs = []

[worktree]
base_branch = "main"
merge_timeout_sec = 120.0
verify_timeout_sec = 300.0
"""

_PRESET_DOCKER_COMPOSE = """# Passive repository coordination settings for conv-mesh (preset: docker-compose)
schema_version = 1

[slots]
policy = "declared"
declared = ["docker", "integration_db", "container_build", "merge_queue"]
default_ttl_sec = 30.0
hook_default_ttl_sec = 180.0

[slots.hierarchies]
docker = ["integration_db", "container_build"]

[slots.health_gated]
slots = ["docker"]

[manifests]
replace_defaults = false
ttl_sec = 120.0
extra_paths = ["docker-compose.yml", "compose.yaml"]

[hooks]
strict = true
advisory_file_ttl_sec = 45.0
release_prior_advisory_on_next_edit = true
auto_release_advisory_on_posttool = false

[[hooks.command_rules]]
slot = "docker"
ttl_sec = 300.0
mode = "EXCLUSIVE_DRAIN"
command_names = ["docker", "podman"]
script_stems = []
arg_globs = ["compose down*", "compose *down*", "down", "down *", "system prune*", "prune*", "restart *", "stop *"]

[[hooks.command_rules]]
slot = "container_build"
ttl_sec = 180.0
mode = "EXCLUSIVE"
command_names = ["docker", "podman"]
script_stems = []
arg_globs = ["build", "build *", "compose build*", "compose *build*", "compose up*", "compose *up*"]

[worktree]
base_branch = "main"
merge_timeout_sec = 120.0
verify_timeout_sec = 300.0
"""

_PRESET_MULTI_AGENT = """# Passive repository coordination settings for conv-mesh (preset: multi-agent)
schema_version = 1

[slots]
policy = "open"
declared = ["docker", "gpu", "db", "build", "test_suite", "merge_queue"]
default_ttl_sec = 30.0
hook_default_ttl_sec = 180.0

[slots.hierarchies]
docker = ["gpu", "db"]

[slots.health_gated]
slots = ["gpu"]

[manifests]
replace_defaults = false
ttl_sec = 120.0
extra_paths = []

[hooks]
strict = true
advisory_file_ttl_sec = 45.0
release_prior_advisory_on_next_edit = true
auto_release_advisory_on_posttool = false

[[hooks.command_rules]]
slot = "docker"
ttl_sec = 300.0
mode = "EXCLUSIVE_DRAIN"
command_names = ["docker"]
script_stems = []
arg_globs = ["*down*", "*prune*"]

[[hooks.command_rules]]
slot = "gpu"
ttl_sec = 300.0
mode = "EXCLUSIVE"
command_names = ["torchrun", "accelerate", "deepspeed"]
script_stems = []
arg_globs = []

[[hooks.command_rules]]
slot = "build"
ttl_sec = 180.0
mode = "EXCLUSIVE"
command_names = ["cargo", "turbo", "nx", "cmake", "go"]
script_stems = []
arg_globs = ["*build*", "*check*", "*clippy*"]

[[hooks.command_rules]]
slot = "build"
ttl_sec = 180.0
mode = "EXCLUSIVE"
command_names = ["cargo"]
script_stems = []
arg_globs = ["add", "add *", "remove", "remove *"]

[[hooks.command_rules]]
slot = "test_suite"
ttl_sec = 180.0
mode = "EXCLUSIVE"
command_names = ["pytest", "playwright"]
script_stems = ["pytest"]
arg_globs = []

[[hooks.command_rules]]
slot = "test_suite"
ttl_sec = 180.0
mode = "EXCLUSIVE"
command_names = ["python", "python3", "py"]
script_stems = []
arg_globs = ["*-m pytest*"]

[[hooks.command_rules]]
slot = "test_suite"
ttl_sec = 180.0
mode = "EXCLUSIVE"
command_names = ["cargo", "go"]
script_stems = []
arg_globs = ["*test*", "*bench*"]

[worktree]
base_branch = "main"
merge_timeout_sec = 120.0
verify_timeout_sec = 300.0
"""

_PRESET_GO_SERVICE = """# Passive repository coordination settings for conv-mesh (preset: go-service)
schema_version = 1

[slots]
policy = "declared"
declared = ["go_test", "go_build", "merge_queue"]
default_ttl_sec = 25.0
hook_default_ttl_sec = 180.0

[slots.hierarchies]

[slots.health_gated]
slots = []

[manifests]
replace_defaults = false
ttl_sec = 120.0
extra_paths = ["go.mod"]

[hooks]
strict = true
advisory_file_ttl_sec = 45.0
release_prior_advisory_on_next_edit = true
auto_release_advisory_on_posttool = false

[[hooks.command_rules]]
slot = "go_test"
ttl_sec = 180.0
mode = "EXCLUSIVE"
command_names = ["go"]
script_stems = []
arg_globs = ["test", "test *", "*test*"]

[[hooks.command_rules]]
slot = "go_build"
ttl_sec = 180.0
mode = "EXCLUSIVE"
command_names = ["go"]
script_stems = []
arg_globs = ["build", "build *", "vet", "vet *", "generate", "generate *"]

[worktree]
base_branch = "main"
merge_timeout_sec = 120.0
verify_timeout_sec = 300.0
"""

_PRESET_POLYGLOT_ML = """# Passive repository coordination settings for conv-mesh (preset: polyglot-ml)
schema_version = 1

[slots]
policy = "open"
declared = ["compute_host", "gpu_train", "native_build", "pytest_suite", "merge_queue"]
default_ttl_sec = 30.0
hook_default_ttl_sec = 240.0

[slots.hierarchies]
compute_host = ["gpu_train", "native_build"]

[slots.health_gated]
slots = ["gpu_train"]

[manifests]
replace_defaults = false
ttl_sec = 120.0
extra_paths = ["pyproject.toml", "Cargo.toml"]

[hooks]
strict = true
advisory_file_ttl_sec = 45.0
release_prior_advisory_on_next_edit = true
auto_release_advisory_on_posttool = false
symbol_advisory = true

[[hooks.command_rules]]
slot = "gpu_train"
ttl_sec = 300.0
mode = "EXCLUSIVE"
command_names = ["torchrun", "accelerate", "deepspeed"]
script_stems = []
arg_globs = []

[[hooks.command_rules]]
slot = "native_build"
ttl_sec = 240.0
mode = "EXCLUSIVE"
command_names = ["cargo", "maturin", "cmake", "make"]
script_stems = []
arg_globs = ["*build*", "*check*", "*test*", "*develop*"]

[[hooks.command_rules]]
slot = "pytest_suite"
ttl_sec = 180.0
mode = "EXCLUSIVE"
command_names = ["pytest"]
script_stems = ["pytest"]
arg_globs = []

[worktree]
base_branch = "main"
merge_timeout_sec = 120.0
verify_timeout_sec = 300.0
"""

INIT_PRESETS: Dict[str, str] = {
    "default": _STARTER_TOML,
    "python-gpu": _PRESET_PYTHON_GPU,
    "rust-cargo": _PRESET_RUST_CARGO,
    "node-monorepo": _PRESET_NODE_MONOREPO,
    "docker-compose": _PRESET_DOCKER_COMPOSE,
    "go-service": _PRESET_GO_SERVICE,
    "polyglot-ml": _PRESET_POLYGLOT_ML,
    "multi-agent": _PRESET_MULTI_AGENT,
}

INIT_PRESET_DESCRIPTIONS: Dict[str, str] = {
    "default": "Minimal open-policy starter configuration.",
    "python-gpu": "Python ML/GPU serialization (gpu_train, pytest_suite, build_ext).",
    "rust-cargo": "Rust Cargo workspace build/test serialization and Cargo.lock OCC.",
    "node-monorepo": "Node/pnpm/yarn/turbo/playwright monorepo serialization.",
    "docker-compose": "Depth-1 docker parent drain hierarchy (integration_db, container_build).",
    "go-service": "Go service go.mod/go.sum OCC and go test/build slot serialization.",
    "polyglot-ml": "Polyglot Python + Rust/C++ + GPU coordination with depth-1 drain and AST symbol advisories.",
    "multi-agent": "General-purpose multi-agent starter covering Docker, GPU, build, and test slots.",
}


def _read_stdin_json() -> Optional[Any]:
    raw = sys.stdin.read()
    if not raw.strip():
        return None
    return json.loads(raw)


def _cmd_pretool(argv: Sequence[str]) -> int:
    from conv_mesh.hooks.pretool import evaluate_payload

    if "--test" in argv:
        idx = list(argv).index("--test")
        cmd_str = argv[idx + 1] if idx + 1 < len(argv) else "pytest --help"
        test_payload = {
            "toolCall": {
                "name": "run_command",
                "args": {"CommandLine": cmd_str},
            }
        }
        res = evaluate_payload(test_payload)
        print(json.dumps(res, indent=2, allow_nan=False))
        return 0

    payload: Any = None
    try:
        payload = _read_stdin_json()
        if payload is None:
            print(json.dumps({"decision": "allow"}, allow_nan=False))
            return 0
        raw_res = evaluate_payload(payload)
        out = adapt_hook_output(payload, raw_res, hook_event="PreToolUse")
        print(json.dumps(out, allow_nan=False))
        return 0
    except Exception as exc:
        sys.stderr.write(f"[CONV_MESH PRETOOL ERROR] {exc}\n")
        err_mode = os.environ.get("CONV_MESH_HOOK_ERROR_MODE", "").strip().lower()
        raw_err: Dict[str, Any] = (
            {"decision": "ask", "reason": f"Hook error: {exc}"}
            if err_mode == "ask"
            else {"decision": "allow"}
        )
        err_out = adapt_hook_output(
            payload if isinstance(payload, dict) else {},
            raw_err,
            hook_event="PreToolUse",
        )
        print(json.dumps(err_out, allow_nan=False))
        return 0


def _cmd_posttool(argv: Sequence[str]) -> int:
    from conv_mesh.hooks.posttool import handle_post_tool_use

    if "--test" in argv:
        target = argv[list(argv).index("--test") + 1] if len(argv) > list(argv).index("--test") + 1 else __file__
        payload = {"toolCall": {"name": "edit_file", "args": {"TargetFile": target}}}
        res = handle_post_tool_use(payload)
        print(json.dumps(res, indent=2, allow_nan=False))
        return 0

    payload: Any = None
    try:
        payload = _read_stdin_json()
        if payload is None:
            if not should_emit_empty_stdout({}, {}, hook_event="PostToolUse"):
                print(json.dumps({}, allow_nan=False))
            return 0
        raw_res = handle_post_tool_use(payload)
        out = adapt_hook_output(payload, raw_res, hook_event="PostToolUse")
        if not should_emit_empty_stdout(payload, out, hook_event="PostToolUse"):
            print(json.dumps(out, allow_nan=False))
        return 0
    except Exception as exc:
        sys.stderr.write(f"[CONV_MESH POSTTOOL ERROR] {exc}\n")
        if not should_emit_empty_stdout(payload if isinstance(payload, dict) else {}, {}, hook_event="PostToolUse"):
            print(json.dumps({}, allow_nan=False))
        return 0


def _cmd_preinvocation(argv: Sequence[str]) -> int:
    from conv_mesh.hooks.pretool import handle_pre_invocation

    if "--test" in argv:
        res = handle_pre_invocation({"hookEventName": "PreInvocation"})
        print(json.dumps(res, indent=2, allow_nan=False))
        return 0

    payload: Any = None
    try:
        payload = _read_stdin_json()
        if payload is None:
            if not should_emit_empty_stdout({}, {}, hook_event="PreInvocation"):
                print(json.dumps({}, allow_nan=False))
            return 0
        raw_res = handle_pre_invocation(payload)
        out = adapt_hook_output(payload, raw_res, hook_event="PreInvocation")
        if not should_emit_empty_stdout(payload, out, hook_event="PreInvocation"):
            print(json.dumps(out, allow_nan=False))
        return 0
    except Exception as exc:
        sys.stderr.write(f"[CONV_MESH PREINVOCATION ERROR] {exc}\n")
        if not should_emit_empty_stdout(payload if isinstance(payload, dict) else {}, {}, hook_event="PreInvocation"):
            print(json.dumps({}, allow_nan=False))
        return 0


def _cmd_stop(argv: Sequence[str]) -> int:
    from conv_mesh.hooks.posttool import handle_stop

    if "--test" in argv:
        res = handle_stop({"hookEventName": "Stop"})
        print(json.dumps(res, indent=2, allow_nan=False))
        return 0

    payload: Any = None
    try:
        payload = _read_stdin_json()
        if payload is None:
            if not should_emit_empty_stdout({}, {}, hook_event="Stop"):
                print(json.dumps({}, allow_nan=False))
            return 0
        raw_res = handle_stop(payload)
        out = adapt_hook_output(payload, raw_res, hook_event="Stop")
        if not should_emit_empty_stdout(payload, out, hook_event="Stop"):
            print(json.dumps(out, allow_nan=False))
        return 0
    except Exception as exc:
        sys.stderr.write(f"[CONV_MESH STOP ERROR] {exc}\n")
        if not should_emit_empty_stdout(payload if isinstance(payload, dict) else {}, {}, hook_event="Stop"):
            print(json.dumps({}, allow_nan=False))
        return 0


def _cmd_trust(argv: Sequence[str]) -> int:
    import argparse
    import shlex
    from pathlib import Path
    from conv_mesh.config import add_trusted_repo, load_trusted_repos, remove_trusted_repo

    parser = argparse.ArgumentParser(prog="conv-mesh-hook trust")
    sub = parser.add_subparsers(dest="trust_action", required=True)

    p_add = sub.add_parser("add", help="Trust a repository config SHA-256 and optional Tier-B settings")
    p_add.add_argument("repo", nargs="?", default=".")
    p_add.add_argument("--data-dir", default=None)
    p_add.add_argument("--db-path", default="")
    p_add.add_argument("--worktree-root", default="")
    p_add.add_argument("--transport", default="", choices=["", "sqlite", "nats"])
    p_add.add_argument("--nats-url", default="")
    p_add.add_argument("--verify-cmd", action="append", default=[], help="Verification command string (split on whitespace)")
    p_add.add_argument("--health-provider", default="")
    p_add.add_argument("--policy-provider", default="")
    p_add.add_argument("--posttool-provider", default="")
    p_add.add_argument("--verifier-provider", default="")

    p_rm = sub.add_parser("remove", help="Remove a repository from trusted_repos.toml")
    p_rm.add_argument("repo", nargs="?", default=".")
    p_rm.add_argument("--data-dir", default=None)

    p_ls = sub.add_parser("list", help="List trusted repositories")
    p_ls.add_argument("--data-dir", default=None)

    ns = parser.parse_args(list(argv))
    if ns.trust_action == "add":
        cmds: List[List[str]] = []
        for raw_cmd in ns.verify_cmd:
            if not str(raw_cmd or "").strip():
                continue
            try:
                parts = shlex.split(str(raw_cmd), posix=(sys.platform != "win32"))
                if sys.platform == "win32":
                    parts = [p.strip('"') for p in parts if p.strip('"')]
            except ValueError as exc:
                print(json.dumps({"ok": False, "error": f"Invalid --verify-cmd syntax: {exc}"}, indent=2, allow_nan=False))
                return 2
            if parts:
                cmds.append(parts)
        rec = add_trusted_repo(
            Path(ns.repo),
            data_dir=ns.data_dir,
            db_path=ns.db_path,
            worktree_root=ns.worktree_root,
            transport_backend=ns.transport,
            nats_url=ns.nats_url,
            verify_commands=cmds,
            health_provider=ns.health_provider,
            policy_provider=ns.policy_provider,
            posttool_provider=ns.posttool_provider,
            verifier_provider=ns.verifier_provider,
        )
        print(
            json.dumps(
                {
                    "ok": True,
                    "action": "added",
                    "repo_path": rec.repo_path,
                    "config_sha256": rec.config_sha256,
                    "trusted_at_utc": rec.trusted_at_utc,
                },
                indent=2,
                allow_nan=False,
            )
        )
        return 0
    if ns.trust_action == "remove":
        removed = remove_trusted_repo(Path(ns.repo), data_dir=ns.data_dir)
        print(json.dumps({"ok": True, "action": "removed", "removed": removed}, indent=2, allow_nan=False))
        return 0

    records = load_trusted_repos(ns.data_dir)
    out = {
        "ok": True,
        "count": len(records),
        "repos": [
            {
                "repo_path": rec.repo_path,
                "config_sha256": rec.config_sha256,
                "trusted_at_utc": rec.trusted_at_utc,
                "transport_backend": rec.transport_backend or "sqlite",
            }
            for rec in records.values()
        ],
    }
    print(json.dumps(out, indent=2, allow_nan=False))
    return 0


def _cmd_doctor(argv: Sequence[str]) -> int:
    import argparse
    from pathlib import Path
    from conv_mesh.config import load_config
    from conv_mesh.health import (
        detect_host_hardware_profile,
        get_local_node_id,
        load_hardware_profile,
        resolve_hardware_profile_path,
        sync_node_hardware_to_mesh,
    )
    from conv_mesh.paths import plugin_data_dir, resolve_db_path, resolve_git_common_dir
    from conv_mesh.worktree_queue import check_git_version

    parser = argparse.ArgumentParser(prog="conv-mesh-hook doctor")
    parser.add_argument("repo", nargs="?", default=".")
    parser.add_argument("--data-dir", default=None)
    parser.add_argument("--sync-hw", action="store_true", help="Opt-in hardware profile sync (doctor is read-only by default)")
    parser.add_argument("--no-hw-sync", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    ns = parser.parse_args(list(argv))

    repo_root = Path(ns.repo).expanduser().resolve()
    git_info = resolve_git_common_dir(repo_root)
    git_ok, git_ver, git_msg = check_git_version(repo_root)
    py_ok = sys.version_info >= (3, 11)

    config_error = ""
    cfg_dict: Dict[str, Any] = {}
    db_path: Optional[Path] = None
    try:
        cfg = load_config(repo_root, data_dir=ns.data_dir)
        db_path = resolve_db_path(repo_root, config=cfg, ensure_exclude=False)
        cfg_dict = {
            "trusted": cfg.trusted,
            "config_path": cfg.config_path,
            "config_sha256": cfg.config_sha256,
            "slot_policy": cfg.slot_policy,
            "transport_backend": cfg.transport_backend,
            "untrusted_ignored_keys": list(cfg.untrusted_ignored_keys),
            "node_id": get_local_node_id(cfg),
            "db_path": str(db_path).replace("\\", "/"),
            "db_exists": db_path.is_file(),
        }
    except Exception as exc:
        config_error = str(exc)

    import os
    import shutil
    import time

    def _probe_dir_writable(target_dir: Path) -> bool:
        if not target_dir.is_dir():
            return False
        if sys.platform != "win32":
            if not os.access(str(target_dir), os.W_OK):
                return False
        probe_file = target_dir / f".conv_mesh_write_probe_{os.getpid()}_{time.time_ns()}.tmp"
        fd: Optional[int] = None
        try:
            fd = os.open(str(probe_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            fd = None
            return True
        except OSError:
            return False
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                if probe_file.exists():
                    probe_file.unlink()
            except OSError:
                pass

    db_dir_writable = False
    db_read_ok = True
    tainted_slots: List[str] = []
    active_slots_count = 0
    active_file_leases_count = 0
    if db_path is not None:
        probe_dir = db_path.parent
        while not probe_dir.exists() and probe_dir != probe_dir.parent:
            probe_dir = probe_dir.parent
        db_dir_writable = _probe_dir_writable(probe_dir)
        if db_path.is_file():
            try:
                from conv_mesh.sqlite_backend import SqliteLocalBackend

                eff_prefix = str(getattr(cfg, "table_prefix", "mesh_") or "mesh_").strip() or "mesh_"
                ro_snap = SqliteLocalBackend(
                    db_path=db_path,
                    project_root=repo_root,
                    config=cfg,
                    table_prefix=eff_prefix,
                ).status_snapshot()
                db_read_ok = bool(ro_snap.get("ok", True))
                tainted_slots = list(ro_snap.get("tainted_slots") or [])
                active_slots_count = sum(
                    1
                    for s in (ro_snap.get("slots") or [])
                    if str(s.get("health_state") or "") == "HELD" and str(s.get("mode") or "") != "SHARED_PARENT"
                )
                active_file_leases_count = len(ro_snap.get("manifests") or []) + len(ro_snap.get("advisory_files") or [])
            except Exception:
                db_read_ok = False

    hw_prof = detect_host_hardware_profile(
        config=cfg if not config_error else None,
        use_cache=False,
    )
    gpu_probe_tool = hw_prof.gpu_probe_tool
    hw_profile_path = resolve_hardware_profile_path(db_path) if db_path is not None else None
    hw_profile_synced = bool(hw_profile_path is not None and load_hardware_profile(hw_profile_path) is not None)

    gui_path_warning = ""
    if not shutil.which("conv-mesh-hook"):
        gui_path_warning = (
            "conv-mesh-hook not found on PATH; GUI hosts launched outside a login shell should use "
            "Profile A plugin bundles or `init --resolve-paths`."
        )

    import conv_mesh.health as _health_mod

    shared_physical_gpu_warning = ""
    _shared_gpu_fn = getattr(_health_mod, "detect_shared_physical_host_warning", None)
    if callable(_shared_gpu_fn):
        try:
            shared_physical_gpu_warning = str(
                _shared_gpu_fn(repo_root, config=cfg if not config_error else None) or ""
            )
        except TypeError:
            try:
                shared_physical_gpu_warning = str(_shared_gpu_fn() or "")
            except Exception:
                shared_physical_gpu_warning = ""
        except Exception:
            shared_physical_gpu_warning = ""

    vram_telemetry_warning = ""
    if sys.platform == "darwin" and not gpu_probe_tool:
        vram_telemetry_warning = (
            "UNSUPPORTED_VRAM_TELEMETRY: macOS IOKit IOAccelerator counter unavailable; "
            "GPU VRAM leak containment requires physical Apple Silicon IOKit or a custom Tier-B health_provider."
        )

    hardware_synced = hw_profile_synced
    if (
        ns.sync_hw
        and not ns.no_hw_sync
        and not config_error
        and db_path is not None
        and db_path.is_file()
        and db_dir_writable
        and db_read_ok
    ):
        try:
            sync_res = sync_node_hardware_to_mesh(
                repo_root,
                config=cfg,
                db_path=db_path,
                profile=hw_prof,
                ttl_sec=3600.0,
                persist_file=True,
                register_db=True,
            )
            hardware_synced = bool(
                isinstance(sync_res, dict) and (sync_res.get("profile_written") or sync_res.get("db_registered"))
            )
        except Exception:
            pass

    from conv_mesh.hooks.ide_installers import SUPPORTED_IDES, detect_present_ides

    report = {
        "ok": bool(
            py_ok
            and git_ok
            and not config_error
            and db_dir_writable
            and db_read_ok
            and not tainted_slots
        ),
        "read_only": not bool(ns.sync_hw and not ns.no_hw_sync),
        "python_version": ".".join(str(x) for x in sys.version_info[:3]),
        "python_ok": py_ok,
        "git_ok": git_ok,
        "git_version": ".".join(str(x) for x in git_ver) if git_ver else "",
        "git_detail": git_msg,
        "plugin_data_dir": str(plugin_data_dir()).replace("\\", "/"),
        "workspace": {
            "repo_root": str(git_info.repo_root).replace("\\", "/"),
            "is_git_repo": git_info.is_git_repo,
            "git_common_dir": str(git_info.git_common_dir).replace("\\", "/") if git_info.git_common_dir else "",
            "worktree_id": git_info.worktree_id,
            "repo_hash": git_info.repo_hash[:16],
            "validation_error": git_info.validation_error,
        },
        "config": cfg_dict,
        "config_error": config_error,
        "hardware": {
            **hw_prof.to_dict(),
            "profile_path": str(hw_profile_path).replace("\\", "/") if hw_profile_path is not None else "",
            "profile_synced": hardware_synced,
        },
        "diagnostics": {
            "db_dir_writable": db_dir_writable,
            "db_read_ok": db_read_ok,
            "tainted_slots": tainted_slots,
            "active_slots_count": active_slots_count,
            "active_file_leases_count": active_file_leases_count,
            "gpu_probe_tool": gpu_probe_tool,
            "hardware_synced": hardware_synced,
            "gui_path_warning": gui_path_warning,
            "shared_physical_gpu_warning": shared_physical_gpu_warning,
            "vram_telemetry_warning": vram_telemetry_warning,
            "available_presets": sorted(INIT_PRESETS.keys()),
            "supported_ides": list(SUPPORTED_IDES),
            "detected_ides": detect_present_ides(repo_root),
        },
    }
    print(json.dumps(report, indent=2, allow_nan=False))
    return 0 if report["ok"] else 1


def _cmd_init(argv: Sequence[str]) -> int:
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser(prog="conv-mesh-hook init")
    parser.add_argument("repo", nargs="?", default=".")
    parser.add_argument(
        "--preset",
        default="default",
        choices=["auto"] + sorted(INIT_PRESETS.keys()),
        help="Stack preset (auto detects repo stacks + ML/GPU manifests; default keeps minimal open preset)",
    )
    parser.add_argument("--list-presets", action="store_true")
    parser.add_argument("--list-ides", action="store_true")
    parser.add_argument(
        "--ide",
        default="",
        help="Generate non-destructive IDE hook/MCP config (auto|all|<ide>; run --list-ides for choices)",
    )
    parser.add_argument(
        "--with-skills",
        action="store_true",
        help="Install the 6 universal progressive-disclosure conv-mesh skills and compact IDE rules",
    )
    parser.add_argument(
        "--metrics",
        default="",
        choices=["", "off", "minimal", "finops", "hardware", "full"],
        help="Optional [metrics] profile written to .conv_mesh.toml (minimal|finops|hardware|full|off)",
    )
    parser.add_argument(
        "--no-hw-sync",
        action="store_true",
        help="Skip install-time hardware detection and untracked mesh_nodes sync",
    )
    parser.add_argument(
        "--resolve-paths",
        action="store_true",
        help="Resolve conv-mesh-hook/conv-mesh-mcp via PATH or sys.executable -I -S -O fallback",
    )
    parser.add_argument("--hook-entrypoint", default="conv-mesh-hook", help="Override hook entrypoint command")
    parser.add_argument("--mcp-entrypoint", default="conv-mesh-mcp", help="Override MCP server entrypoint command")
    parser.add_argument(
        "--claude-shared",
        action="store_true",
        help="Write committed .claude/settings.json instead of .claude/settings.local.json",
    )
    parser.add_argument("--dry-run", action="store_true", help="Preview IDE config changes without writing files")
    parser.add_argument("--force", action="store_true")
    ns = parser.parse_args(list(argv))

    if ns.list_presets:
        print(
            json.dumps(
                {
                    "ok": True,
                    "presets": [
                        {"name": name, "description": INIT_PRESET_DESCRIPTIONS[name]}
                        for name in sorted(INIT_PRESETS.keys())
                    ],
                },
                indent=2,
                allow_nan=False,
            )
        )
        return 0

    if ns.list_ides:
        from conv_mesh.hooks.ide_installers import IDE_DESCRIPTIONS, SUPPORTED_IDES

        print(
            json.dumps(
                {
                    "ok": True,
                    "ides": [
                        {"name": name, "description": IDE_DESCRIPTIONS[name]}
                        for name in SUPPORTED_IDES
                    ],
                },
                indent=2,
                allow_nan=False,
            )
        )
        return 0

    repo_root = Path(ns.repo).expanduser().resolve()
    target = repo_root / ".conv_mesh.toml"
    ide_target = str(ns.ide or "").strip()
    if ns.with_skills and not ide_target:
        ide_target = "auto"
    metrics_choice = str(ns.metrics or "").strip().lower()

    hw_prof = None
    if not ns.no_hw_sync:
        try:
            from conv_mesh.health import detect_host_hardware_profile

            hw_prof = detect_host_hardware_profile(use_cache=False)
        except Exception:
            hw_prof = None

    requested_preset = str(ns.preset or "default")
    preset_name = requested_preset
    if requested_preset == "auto":
        from conv_mesh.workspace_audit import _repo_has_ml_gpu_manifest, detect_repo_stacks, recommend_preset

        has_gpu = bool(_repo_has_ml_gpu_manifest(repo_root) and hw_prof is not None and hw_prof.gpu_present)
        rec = recommend_preset(detect_repo_stacks(repo_root, has_gpu_cli=has_gpu))
        preset_name = rec if rec in INIT_PRESETS else "multi-agent"

    toml_status = "created"
    if target.exists() and not ns.force:
        if not ide_target:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "reason": "ALREADY_EXISTS",
                        "path": str(target).replace("\\", "/"),
                    },
                    indent=2,
                    allow_nan=False,
                )
            )
            return 1
        toml_status = "kept_existing"
    else:
        if not ns.dry_run:
            repo_root.mkdir(parents=True, exist_ok=True)
            toml_text = INIT_PRESETS[preset_name]
            if metrics_choice:
                toml_text = (
                    toml_text.rstrip()
                    + "\n\n[metrics]\n"
                    + f'profile = "{metrics_choice}"\n'
                    + "latency_ring_size = 256\n"
                    + "top_hotspots = 10\n"
                )
            target.write_text(toml_text, encoding="utf-8", newline="\n")
        else:
            toml_status = "dry_run"

    out: Dict[str, Any] = {
        "ok": True,
        "preset": preset_name,
        "path": str(target).replace("\\", "/"),
        "config_status": toml_status,
    }
    if requested_preset == "auto":
        out["preset_mode"] = "auto"
    if metrics_choice:
        out["metrics_profile"] = metrics_choice

    if ns.no_hw_sync:
        out["hardware_sync"] = {"synced": False, "skipped": True, "reason": "NO_HW_SYNC_FLAG"}
    elif hw_prof is not None:
        if ns.dry_run:
            out["hardware_sync"] = {
                "synced": False,
                "dry_run": True,
                "gpu_probe_wired": False,
                "hardware": hw_prof.to_dict(),
            }
        else:
            try:
                from conv_mesh.health import sync_node_hardware_to_mesh

                sync_res = sync_node_hardware_to_mesh(
                    repo_root,
                    profile=hw_prof,
                    ttl_sec=86400.0,
                    persist_file=True,
                    register_db=True,
                )
                out["hardware_sync"] = {
                    "synced": bool(sync_res.get("profile_written") or sync_res.get("db_registered")),
                    "profile_path": str(sync_res.get("profile_path") or ""),
                    "profile_written": bool(sync_res.get("profile_written")),
                    "db_registered": bool(sync_res.get("db_registered")),
                    "gpu_probe_wired": False,
                    "hardware": sync_res.get("hardware") or hw_prof.to_dict(),
                }
            except Exception as exc:
                out["hardware_sync"] = {"synced": False, "error": f"{type(exc).__name__}: {exc}"}

    if ide_target:
        import shutil
        from conv_mesh.hooks.ide_installers import apply_ide_configs

        hook_ep = str(ns.hook_entrypoint or "conv-mesh-hook").strip() or "conv-mesh-hook"
        mcp_ep = str(ns.mcp_entrypoint or "conv-mesh-mcp").strip() or "conv-mesh-mcp"
        if ns.resolve_paths:
            if hook_ep == "conv-mesh-hook":
                hook_ep = shutil.which("conv-mesh-hook") or f'"{sys.executable}" -I -S -O -m conv_mesh.hooks.cli'
            if mcp_ep == "conv-mesh-mcp":
                mcp_ep = shutil.which("conv-mesh-mcp") or f'"{sys.executable}" -I -S -O -m conv_mesh.mcp.server'

        try:
            out["ide_setup"] = apply_ide_configs(
                repo_root,
                ide_target,
                dry_run=bool(ns.dry_run),
                hook_entrypoint=hook_ep,
                mcp_entrypoint=mcp_ep,
                with_skills=bool(ns.with_skills),
                enable_gpu_probe=False,
                claude_shared=bool(ns.claude_shared),
            )
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2, allow_nan=False))
            return 2

    print(json.dumps(out, indent=2, allow_nan=False))
    return 0


def _cmd_a2a_card(argv: Sequence[str]) -> int:
    import argparse
    from pathlib import Path
    from conv_mesh.a2a_bridge import export_live_agent_card, is_a2a_bridge_enabled

    parser = argparse.ArgumentParser(prog="conv-mesh-hook a2a-card")
    parser.add_argument("repo", nargs="?", default=".")
    parser.add_argument("--db-path", default="")
    parser.add_argument("--data-dir", default="")
    parser.add_argument("--force", action="store_true", help="Emit Agent Card even when CONV_MESH_ENABLE_A2A_BRIDGE=0")
    ns = parser.parse_args(list(argv))

    if not is_a2a_bridge_enabled() and not ns.force:
        print(
            json.dumps(
                {
                    "ok": False,
                    "reason": "A2A_BRIDGE_DISABLED",
                    "hint": "Set CONV_MESH_ENABLE_A2A_BRIDGE=1 or pass --force to emit the local A2A Agent Card.",
                },
                indent=2,
                allow_nan=False,
            )
        )
        return 1

    card = export_live_agent_card(
        project_root=Path(ns.repo).expanduser().resolve(),
        db_path=ns.db_path or None,
        data_dir=ns.data_dir or None,
    )
    print(json.dumps(card, indent=2, allow_nan=False))
    return 0


def _reject_nonfinite_json(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant not allowed: {token}")


def _read_json_file_bom_safe(path: Path) -> Any:
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16")
    else:
        text = raw.decode("utf-8-sig")
    return json.loads(text, parse_constant=_reject_nonfinite_json)


def _cmd_audit(argv: Sequence[str]) -> int:
    import argparse
    from pathlib import Path
    from conv_mesh.workspace_audit import (
        audit_workspace,
        compare_workspace_audits,
        format_audit_comparison,
        format_audit_markdown,
    )

    parser = argparse.ArgumentParser(prog="conv-mesh-hook audit")
    parser.add_argument("repo", nargs="?", default=".")
    parser.add_argument("--data-dir", default="")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Print JSON readiness scorecard")
    parser.add_argument("--markdown", action="store_true", help="Print Markdown readiness scorecard")
    parser.add_argument(
        "--explain",
        action="store_true",
        help="Include plain-English check explanations, Host Tier table, and beginner glossary",
    )
    parser.add_argument(
        "--compare",
        default="",
        help="Compare current audit against a saved pre-test audit JSON file (supports UTF-8 and PowerShell UTF-16 BOM)",
    )
    parser.add_argument(
        "--out",
        default="",
        help="Optional path to save the current audit report as UTF-8 JSON for later --compare use",
    )
    parser.add_argument("--min-score", type=int, default=0, help="CI gate: fail with exit code 1 if score < N")
    ns = parser.parse_args(list(argv))

    report = audit_workspace(Path(ns.repo).expanduser().resolve(), data_dir=ns.data_dir or None)
    cmp_report: Optional[Dict[str, Any]] = None
    if ns.compare:
        cmp_path = Path(ns.compare).expanduser().resolve()
        try:
            before_report = _read_json_file_bom_safe(cmp_path)
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            print(
                json.dumps(
                    {"ok": False, "error": f"Failed to read --compare baseline '{cmp_path.name}': {exc}"},
                    indent=2,
                    ensure_ascii=True,
                    allow_nan=False,
                )
            )
            return 2
        if not isinstance(before_report, dict) or not isinstance(before_report.get("checks"), list):
            print(
                json.dumps(
                    {"ok": False, "error": f"Invalid audit baseline JSON in '{cmp_path.name}': missing 'checks' list"},
                    indent=2,
                    ensure_ascii=True,
                    allow_nan=False,
                )
            )
            return 2
        try:
            cmp_report = compare_workspace_audits(before_report, report)
        except (ValueError, TypeError) as exc:
            print(
                json.dumps(
                    {"ok": False, "error": f"Invalid audit baseline values in '{cmp_path.name}': {exc}"},
                    indent=2,
                    ensure_ascii=True,
                    allow_nan=False,
                )
            )
            return 2

    if ns.out:
        out_path = Path(ns.out).expanduser().resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    if cmp_report is not None:
        if ns.as_json:
            print(json.dumps(cmp_report, indent=2, ensure_ascii=True, allow_nan=False))
        elif ns.markdown:
            sys.stdout.write(format_audit_comparison(cmp_report, fmt="markdown", explain=bool(ns.explain)))
        else:
            sys.stdout.write(format_audit_comparison(cmp_report, fmt="text", explain=bool(ns.explain)))
    elif ns.markdown and not ns.as_json:
        sys.stdout.write(format_audit_markdown(report, explain=bool(ns.explain)))
    else:
        print(json.dumps(report, indent=2, allow_nan=False))
    if ns.min_score > 0 and int(report.get("score", 0)) < int(ns.min_score):
        return 1
    return 0


def _cmd_metrics(argv: Sequence[str]) -> int:
    import argparse
    from pathlib import Path
    from conv_mesh.config import load_config
    from conv_mesh.metrics import (
        compute_optimization_metrics,
        format_metrics_markdown,
        format_metrics_otel_json,
        format_metrics_prometheus,
        reset_metrics,
        resolve_metrics_profile,
    )
    from conv_mesh.paths import resolve_db_path

    parser = argparse.ArgumentParser(prog="conv-mesh-hook metrics")
    parser.add_argument("repo", nargs="?", default=".")
    parser.add_argument("--db-path", default="")
    parser.add_argument("--data-dir", default="")
    parser.add_argument(
        "--format",
        default="json",
        choices=["json", "markdown", "prometheus", "otel"],
        help="Output format (json|markdown|prometheus|otel)",
    )
    parser.add_argument("--reset", action="store_true", help="Clear recorded metric counters, hotspots, and samples")
    ns = parser.parse_args(list(argv))

    repo_root = Path(ns.repo).expanduser().resolve()
    cfg = load_config(repo_root, data_dir=ns.data_dir or None)
    eff_db = Path(ns.db_path).expanduser().resolve() if ns.db_path else resolve_db_path(repo_root, config=cfg, ensure_exclude=False)

    if ns.reset:
        res = reset_metrics(eff_db)
        print(json.dumps(res, indent=2, allow_nan=False))
        return 0 if res.get("ok") else 1

    report = compute_optimization_metrics(
        eff_db,
        top_n=int(getattr(cfg, "metrics_top_hotspots", 10) or 10),
        profile=resolve_metrics_profile(cfg),
        untrusted_ignored_keys=len(getattr(cfg, "untrusted_ignored_keys", ()) or ()),
        table_prefix=str(getattr(cfg, "table_prefix", "mesh_") or "mesh_"),
    )
    fmt = str(ns.format or "json").strip().lower()
    if fmt == "markdown":
        sys.stdout.write(format_metrics_markdown(report))
    elif fmt == "prometheus":
        sys.stdout.write(format_metrics_prometheus(report))
    elif fmt == "otel":
        print(json.dumps(format_metrics_otel_json(report), indent=2, allow_nan=False))
    else:
        print(json.dumps(report, indent=2, allow_nan=False))
    return 0


def _cmd_support_bundle(argv: Sequence[str]) -> int:
    import argparse
    from pathlib import Path
    from conv_mesh.diag import VALID_REDACT_MODES, export_support_bundle

    parser = argparse.ArgumentParser(prog="conv-mesh-hook support-bundle")
    parser.add_argument("repo", nargs="?", default=".")
    parser.add_argument("--redact", default="strict", choices=list(VALID_REDACT_MODES))
    parser.add_argument("--out", default="", help="Optional destination path for the JSON diagnostic bundle")
    parser.add_argument("--db-path", default="")
    parser.add_argument("--data-dir", default="")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Print JSON export metadata instead of Markdown summary")
    ns = parser.parse_args(list(argv))

    res = export_support_bundle(
        Path(ns.repo).expanduser().resolve(),
        db_path=ns.db_path or None,
        data_dir=ns.data_dir or None,
        redact_mode=ns.redact,
        out_path=ns.out or None,
    )
    if ns.as_json or not res.get("ok"):
        out_summary = {k: v for k, v in res.items() if k != "bundle"}
        print(json.dumps(out_summary, indent=2, ensure_ascii=True, allow_nan=False))
    else:
        sys.stdout.write(str(res.get("markdown_header") or ""))
        if res.get("path"):
            sys.stderr.write(f"Saved diagnostic bundle to: {res['path']}\n")
    return 0 if res.get("ok") else 1


def _resolve_cli_cid(explicit_cid: str = "") -> str:
    import os

    cid = str(explicit_cid or "").strip()
    if cid:
        return cid
    for k in ("CONV_MESH_HOLDER_ID", "ANTIGRAVITY_CONVERSATION_ID"):
        val = os.environ.get(k, "").strip()
        if val:
            return val
    return f"cli_{os.getpid()}"


def _resolve_repo_and_db(repo_arg: str, db_arg: str = "") -> Tuple[Path, Any, Path]:
    from pathlib import Path
    from conv_mesh.config import load_config
    from conv_mesh.paths import resolve_db_path

    repo_root = Path(repo_arg).expanduser().resolve()
    cfg = load_config(repo_root)
    eff_db = Path(db_arg).expanduser().resolve() if db_arg else resolve_db_path(repo_root, config=cfg, ensure_exclude=False)
    return repo_root, cfg, eff_db


def _read_status_snapshot(repo_root: Path, cfg: Any, db_path: Path) -> Dict[str, Any]:
    from conv_mesh.sqlite_backend import SqliteLocalBackend

    eff_prefix = str(getattr(cfg, "table_prefix", "mesh_") or "mesh_").strip() or "mesh_"
    return SqliteLocalBackend(
        db_path=db_path,
        project_root=repo_root,
        config=cfg,
        table_prefix=eff_prefix,
    ).status_snapshot()


def _cmd_status(argv: Sequence[str]) -> int:
    import argparse
    from conv_mesh.worktree_queue import list_worktrees

    parser = argparse.ArgumentParser(prog="conv-mesh-hook status")
    parser.add_argument("repo", nargs="?", default=".")
    parser.add_argument("--db-path", default="")
    parser.add_argument("--json", action="store_true", dest="as_json")
    ns = parser.parse_args(list(argv))

    repo_root, cfg, eff_db = _resolve_repo_and_db(ns.repo, ns.db_path)
    snap = _read_status_snapshot(repo_root, cfg, eff_db)
    try:
        worktrees = [w.to_dict() for w in list_worktrees(repo_root)]
    except Exception:
        worktrees = []

    slots = list(snap.get("slots") or [])
    active_slots = [s for s in slots if str(s.get("health_state") or "") == "HELD"]
    tainted_slots = list(snap.get("tainted_slots") or [])
    file_leases = list(snap.get("manifests") or []) + list(snap.get("advisory_files") or [])
    open_mailbox = int(snap.get("mailbox_open_count") or 0)
    out = {
        "ok": bool(snap.get("ok", True)),
        "status": str(snap.get("status") or "NOMINAL"),
        "db_path": str(eff_db).replace("\\", "/"),
        "active_slots": active_slots,
        "tainted_slots": tainted_slots,
        "file_leases": file_leases,
        "worktrees": worktrees,
        "mailbox_open_count": open_mailbox,
    }
    if ns.as_json:
        print(json.dumps(out, indent=2, allow_nan=False))
    else:
        print(
            f"status={out['status']} active_slots={len(active_slots)} "
            f"tainted={len(tainted_slots)} file_leases={len(file_leases)} "
            f"worktrees={len(worktrees)} mailbox_open={open_mailbox}"
        )
        for s in active_slots:
            print(f"  slot {s.get('slot_key')} owner={s.get('owner_cid')} mode={s.get('mode')} tok={s.get('fencing_token')}")
        for ts in tainted_slots:
            print(f"  tainted {ts}")
        for fl in file_leases:
            print(f"  lease {fl.get('canonical_rel_path')} wt={fl.get('worktree_id', 'main')} owner={fl.get('owner_cid')}")
    return 0 if out["ok"] else 1


def _cmd_slots(argv: Sequence[str]) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="conv-mesh-hook slots")
    parser.add_argument("repo", nargs="?", default=".")
    parser.add_argument("--db-path", default="")
    parser.add_argument("--json", action="store_true", dest="as_json")
    ns = parser.parse_args(list(argv))

    repo_root, cfg, eff_db = _resolve_repo_and_db(ns.repo, ns.db_path)
    snap = _read_status_snapshot(repo_root, cfg, eff_db)
    out = {
        "ok": bool(snap.get("ok", True)),
        "slots": list(snap.get("slots") or []),
        "slot_holders": list(snap.get("slot_holders") or []),
        "waiters": list(snap.get("waiters") or []),
        "tainted_slots": list(snap.get("tainted_slots") or []),
    }
    if ns.as_json:
        print(json.dumps(out, indent=2, allow_nan=False))
    else:
        print(f"slots={len(out['slots'])} holders={len(out['slot_holders'])} waiters={len(out['waiters'])} tainted={len(out['tainted_slots'])}")
        for s in out["slots"]:
            print(f"  {s.get('slot_key')}: state={s.get('health_state')} mode={s.get('mode')} owner={s.get('owner_cid')} tok={s.get('fencing_token')}")
    return 0 if out["ok"] else 1


def _cmd_clear_taint(argv: Sequence[str]) -> int:
    import argparse
    from conv_mesh.backend import create_mesh_backend

    parser = argparse.ArgumentParser(prog="conv-mesh-hook clear-taint")
    parser.add_argument("slot")
    parser.add_argument("repo", nargs="?", default=".")
    parser.add_argument("--cid", default="")
    parser.add_argument("--db-path", default="")
    parser.add_argument("--json", action="store_true", dest="as_json")
    ns = parser.parse_args(list(argv))

    repo_root, cfg, eff_db = _resolve_repo_and_db(ns.repo, ns.db_path)
    cid = _resolve_cli_cid(ns.cid)
    backend = create_mesh_backend(project_root=repo_root, db_path=eff_db, config=cfg)
    res = backend.clear_tainted_slot(ns.slot, cid)
    if ns.as_json:
        print(json.dumps(res, indent=2, allow_nan=False))
    else:
        print(f"clear-taint slot={ns.slot} ok={res.get('ok')} reason={res.get('reason', '')}")
    return 0 if res.get("ok") else 1


def _cmd_release(argv: Sequence[str]) -> int:
    import argparse
    from conv_mesh.backend import create_mesh_backend

    parser = argparse.ArgumentParser(prog="conv-mesh-hook release")
    parser.add_argument("resource")
    parser.add_argument("repo", nargs="?", default=".")
    parser.add_argument("--kind", default="slot", choices=["slot", "manifest"])
    parser.add_argument("--worktree-id", default="")
    parser.add_argument("--fencing-token", type=int, default=None)
    parser.add_argument("--cid", default="")
    parser.add_argument("--force-live-pid", action="store_true")
    parser.add_argument("--db-path", default="")
    parser.add_argument("--json", action="store_true", dest="as_json")
    ns = parser.parse_args(list(argv))

    repo_root, cfg, eff_db = _resolve_repo_and_db(ns.repo, ns.db_path)
    cid = _resolve_cli_cid(ns.cid)
    backend = create_mesh_backend(project_root=repo_root, db_path=eff_db, config=cfg)
    if ns.kind == "manifest":
        kwargs: Dict[str, Any] = {}
        if ns.worktree_id:
            kwargs["worktree_id"] = ns.worktree_id
        if ns.fencing_token is not None:
            kwargs["fencing_token"] = int(ns.fencing_token)
            kwargs["require_fencing_token"] = True
        try:
            res = backend.release_manifest(ns.resource, cid, **kwargs)
        except TypeError:
            try:
                res = backend.release_manifest(ns.resource, cid, worktree_id=ns.worktree_id) if ns.worktree_id else backend.release_manifest(ns.resource, cid)
            except TypeError:
                res = backend.release_manifest(ns.resource, cid)
    else:
        rel_kwargs: Dict[str, Any] = {
            "fencing_token": int(ns.fencing_token) if ns.fencing_token is not None else 0,
            "force_live_pid": bool(ns.force_live_pid),
        }
        if ns.fencing_token is not None:
            rel_kwargs["require_fencing_token"] = True
        try:
            res = backend.release_slot(ns.resource, cid, **rel_kwargs)
        except TypeError:
            rel_kwargs.pop("require_fencing_token", None)
            res = backend.release_slot(ns.resource, cid, **rel_kwargs)
    if ns.as_json:
        print(json.dumps(res, indent=2, allow_nan=False))
    else:
        print(f"release kind={ns.kind} resource={ns.resource} ok={res.get('ok')} reason={res.get('reason', '')}")
    return 0 if res.get("ok") else 1


def _cmd_worktree(argv: Sequence[str]) -> int:
    import argparse
    from pathlib import Path
    from conv_mesh.worktree_queue import cleanup_worktree, create_worktree, enqueue_and_merge, list_worktrees

    parser = argparse.ArgumentParser(prog="conv-mesh-hook worktree")
    parser.add_argument("action", choices=["list", "create", "merge", "cleanup"])
    parser.add_argument("repo", nargs="?", default=".")
    parser.add_argument("--branch", default="")
    parser.add_argument("--base", default="")
    parser.add_argument("--run-id", default="manual")
    parser.add_argument("--path", default="")
    parser.add_argument("--cid", default="")
    parser.add_argument("--json", action="store_true", dest="as_json")
    ns = parser.parse_args(list(argv))

    repo_root = Path(ns.repo).expanduser().resolve()
    cid = _resolve_cli_cid(ns.cid)
    if ns.action == "list":
        wts = [w.to_dict() for w in list_worktrees(repo_root)]
        out = {"ok": True, "count": len(wts), "worktrees": wts}
        if ns.as_json:
            print(json.dumps(out, indent=2, allow_nan=False))
        else:
            for w in wts:
                print(f"{w.get('branch_name') or '(detached)'} -> {w.get('worktree_path')}")
        return 0
    if ns.action == "create":
        if not ns.branch:
            print(json.dumps({"ok": False, "error": "--branch is required for worktree create"}, allow_nan=False))
            return 2
        spec = create_worktree(
            ns.run_id,
            ns.branch,
            base_ref=ns.base or "HEAD",
            project_root=repo_root,
            path=ns.path or None,
        )
        out = {"ok": True, "worktree": spec.to_dict()}
        if ns.as_json:
            print(json.dumps(out, indent=2, allow_nan=False))
        else:
            print(f"created {spec.branch_name} at {spec.worktree_path}")
        return 0
    if ns.action == "merge":
        if not ns.branch:
            print(json.dumps({"ok": False, "error": "--branch is required for worktree merge"}, allow_nan=False))
            return 2
        res = enqueue_and_merge(
            ns.branch,
            base_branch=ns.base or None,
            owner_cid=cid,
            project_root=repo_root,
        )
        out = {"ok": bool(res.ok), "merge": res.to_dict()}
        if ns.as_json:
            print(json.dumps(out, indent=2, allow_nan=False))
        else:
            print(f"merge ok={res.ok} status={res.status} branch={res.branch_name} base={res.base_branch}")
        return 0 if res.ok else 1

    target_path = ns.path
    if not target_path and ns.branch:
        for w in list_worktrees(repo_root):
            if w.branch_name == ns.branch:
                target_path = w.worktree_path
                break
    if not target_path:
        print(json.dumps({"ok": False, "error": "--path (or matching --branch) is required for worktree cleanup"}, allow_nan=False))
        return 2
    removed = cleanup_worktree(target_path, branch_name=ns.branch or "", project_root=repo_root)
    out = {"ok": bool(removed), "worktree_path": target_path, "removed": bool(removed)}
    if ns.as_json:
        print(json.dumps(out, indent=2, allow_nan=False))
    else:
        print(f"cleanup ok={removed} path={target_path}")
    return 0 if removed else 1


def _cmd_mailbox(argv: Sequence[str]) -> int:
    import argparse
    from conv_mesh.mailbox import answer_peer, ask_peer, poll_inbox

    parser = argparse.ArgumentParser(prog="conv-mesh-hook mailbox")
    parser.add_argument("action", choices=["poll", "ask", "answer"])
    parser.add_argument("repo", nargs="?", default=".")
    parser.add_argument("--cid", default="")
    parser.add_argument("--to", default="*")
    parser.add_argument("--question", default="")
    parser.add_argument("--msg-id", default="")
    parser.add_argument("--answer", default="")
    parser.add_argument("--db-path", default="")
    parser.add_argument("--json", action="store_true", dest="as_json")
    ns = parser.parse_args(list(argv))

    repo_root, _cfg, eff_db = _resolve_repo_and_db(ns.repo, ns.db_path)
    cid = _resolve_cli_cid(ns.cid)
    if ns.action == "poll":
        res = poll_inbox(cid, db_path=eff_db, project_root=repo_root)
    elif ns.action == "ask":
        if not ns.question:
            print(json.dumps({"ok": False, "error": "--question is required for mailbox ask"}, allow_nan=False))
            return 2
        res = ask_peer(cid, ns.to, ns.question, force=(ns.to == "*"), db_path=eff_db, project_root=repo_root)
    else:
        if not ns.msg_id or not ns.answer:
            print(json.dumps({"ok": False, "error": "--msg-id and --answer are required for mailbox answer"}, allow_nan=False))
            return 2
        res = answer_peer(ns.msg_id, cid, ns.answer, db_path=eff_db, project_root=repo_root)

    if ns.as_json:
        print(json.dumps(res, indent=2, allow_nan=False))
    else:
        if ns.action == "poll":
            print(f"mailbox ok={res.get('ok')} count={res.get('count', 0)} open={res.get('open_count', 0)}")
            for m in res.get("messages") or []:
                print(f"  [{m.get('status')}] {m.get('msg_id')} from={m.get('from_cid')} to={m.get('to_cid')}: {m.get('body')}")
        else:
            print(f"mailbox {ns.action} ok={res.get('ok')} msg_id={res.get('msg_id', '')} reason={res.get('reason', '')}")
    return 0 if res.get("ok") else 1


_CLI_USAGE_LINE = (
    "Usage: conv-mesh-hook <pretool|posttool|preinvocation|stop|trust|doctor|init|audit|metrics|"
    "support-bundle|a2a-card|status|slots|clear-taint|release|worktree|mailbox> [args]\n"
)

_CLI_HELP_TEXT = (
    _CLI_USAGE_LINE
    + "\n"
    + "Core & Setup Subcommands:\n"
    + "  audit           Read-only 0-100 workspace readiness score and setup command\n"
    + "  init            Non-destructive repo config, IDE hooks, and universal skills\n"
    + "  doctor          Verify SQLite WAL DB, Git version, trust boundary, and IDE wiring\n"
    + "  trust           Manage Tier-B trusted repo pins (add|remove|list)\n"
    + "  metrics         Inspect local 6-family metrics (json|markdown|prometheus|otel)\n"
    + "\n"
    + "Operator & Coordination Subcommands:\n"
    + "  status          Show active compute slots, taints, leases, worktrees, and mailbox\n"
    + "  slots           Inspect slot holders, waiters, and health state\n"
    + "  clear-taint     Clear TAINTED_RECOVERY after health recovers\n"
    + "  release         Release a held slot, manifest, or advisory file lease\n"
    + "  worktree        Manage isolated linked Git worktrees and CAS merge queue\n"
    + "  mailbox         Poll, ask, or answer unread-once peer mailbox messages\n"
    + "  support-bundle  Generate zero-code scrubbed conv-mesh-diag/v1 bundle\n"
    + "  a2a-card        Emit read-only local A2A agent card JSON\n"
    + "\n"
    + "Hook Wire Subcommands:\n"
    + "  pretool         Evaluate PreToolUse hook payload from stdin\n"
    + "  posttool        Evaluate PostToolUse hook payload from stdin\n"
    + "  preinvocation   Evaluate PreInvocation mailbox wakeup hook payload from stdin\n"
    + "  stop            Evaluate Stop hook payload to clean up hook-owned leases\n"
    + "\n"
    + "Options:\n"
    + "  -h, --help      Show this help message and exit\n"
    + "  -V, --version   Show conv-mesh version and exit\n"
)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        sys.stderr.write(_CLI_USAGE_LINE)
        return 2
    subcmd = args[0].strip().lower()
    rest = args[1:]
    if subcmd in ("-h", "--help", "help"):
        sys.stdout.write(_CLI_HELP_TEXT)
        return 0
    if subcmd in ("-v", "--version"):
        from conv_mesh import __version__

        sys.stdout.write(f"conv-mesh-hook {__version__}\n")
        return 0
    if subcmd == "pretool":
        return _cmd_pretool(rest)
    if subcmd == "posttool":
        return _cmd_posttool(rest)
    if subcmd == "preinvocation":
        return _cmd_preinvocation(rest)
    if subcmd == "stop":
        return _cmd_stop(rest)
    if subcmd == "trust":
        return _cmd_trust(rest)
    if subcmd == "doctor":
        return _cmd_doctor(rest)
    if subcmd == "init":
        return _cmd_init(rest)
    if subcmd == "audit":
        return _cmd_audit(rest)
    if subcmd == "metrics":
        return _cmd_metrics(rest)
    if subcmd == "support-bundle":
        return _cmd_support_bundle(rest)
    if subcmd == "a2a-card":
        return _cmd_a2a_card(rest)
    if subcmd == "status":
        return _cmd_status(rest)
    if subcmd == "slots":
        return _cmd_slots(rest)
    if subcmd == "clear-taint":
        return _cmd_clear_taint(rest)
    if subcmd == "release":
        return _cmd_release(rest)
    if subcmd == "worktree":
        return _cmd_worktree(rest)
    if subcmd == "mailbox":
        return _cmd_mailbox(rest)
    sys.stderr.write(f"Unknown subcommand: {subcmd!r}\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
