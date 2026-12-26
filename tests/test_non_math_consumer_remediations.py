"""Standalone consumer, UX, CLI, health, worktree, UI, and multi-process regressions."""

from __future__ import annotations

import hashlib
import io
import json
import multiprocessing
import os
import random
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

PKG_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PKG_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 1 << 27) if sys.platform == "win32" else 0


def _rmtree_force(path: Path) -> None:
    if not path.exists():
        return

    def _onerror(func, p, _exc_info) -> None:
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            func(p)
        except OSError:
            pass

    shutil.rmtree(path, onerror=_onerror)


def _make_isolated_dir(prefix: str) -> Path:
    repo_root = PKG_ROOT.parents[1] if len(PKG_ROOT.parents) >= 2 else PKG_ROOT
    shm_root = repo_root / "scratch" / "shm"
    if shm_root.is_dir():
        d = Path(tempfile.mkdtemp(prefix=f"cm_unit_test_{prefix}_", dir=str(shm_root)))
        return d
    return Path(tempfile.mkdtemp(prefix=f"cm_test_{prefix}_"))


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess:
    kw = {"cwd": str(cwd), "capture_output": True, "text": True, "check": False}
    if _CREATE_NO_WINDOW:
        kw["creationflags"] = _CREATE_NO_WINDOW
    return subprocess.run(["git", *args], **kw)


def _init_git_repo(repo: Path) -> Path:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "ci@localhost")
    _git(repo, "config", "user.name", "Test User")
    (repo / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
    (repo / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    return repo


def _mp_merge_worker(repo_str: str, db_str: str, branch: str, cid: str, out_q) -> None:
    src = str(Path(__file__).resolve().parents[1] / "src")
    if src not in sys.path:
        sys.path.insert(0, src)
    from conv_mesh.config import ConvMeshConfig
    from conv_mesh.sqlite_backend import SqliteLocalBackend
    from conv_mesh.worktree_queue import enqueue_and_merge

    repo = Path(repo_str)
    cfg = ConvMeshConfig(node_id="mp", base_branch="main")
    backend = SqliteLocalBackend(db_path=Path(db_str), project_root=repo, config=cfg)
    res = enqueue_and_merge(
        branch,
        base_branch="main",
        owner_cid=cid,
        project_root=repo,
        backend=backend,
        config=cfg,
        run_referee=False,
        timeout_sec=30.0,
    )
    out_q.put((branch, bool(res.ok), str(res.status), str(res.detail)))


class TestNonMathConsumerRemediations(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_root = _make_isolated_dir("nonmath")
        self.addCleanup(_rmtree_force, self.tmp_root)

    def test_01_mcp_to_hook_cid_alignment_and_shared_mcp_isolation(self) -> None:
        from conv_mesh.hooks.pretool import evaluate_payload
        from conv_mesh.hooks.wire_adapter import SESSION_ENV_VARS, extract_conversation_id
        from conv_mesh.mcp.server import McpSession, _handle_claim_manifest, _resolve_cid

        for k in ("CLAUDE_SESSION_ID", "CURSOR_COMPOSER_ID", "GEMINI_CLI_SESSION_ID", "CODEX_SESSION_ID"):
            self.assertIn(k, SESSION_ENV_VARS)

        repo = _init_git_repo(self.tmp_root / "repo_cid_align")
        db_path = repo / ".git" / "conv-mesh" / "mesh.db"
        clean_env = {k: "" for k in SESSION_ENV_VARS}
        clean_env["CLAUDE_SESSION_ID"] = "sess-claude-777"
        with mock.patch.dict(os.environ, clean_env, clear=False):
            sess = McpSession()
            sess.declared_roots = [repo]
            sess.active_workspace = repo
            mcp_cid = _resolve_cid({}, "owner_cid", "cid", session=sess)
            hook_cid = extract_conversation_id({"session_id": "sess-claude-777", "tool_name": "Edit"})
            self.assertEqual(mcp_cid, "sess-claude-777")
            self.assertEqual(hook_cid, "sess-claude-777")

            claim_res, claim_err = _handle_claim_manifest(
                sess,
                {"manifest_path": "Cargo.lock", "project_root": str(repo), "db_path": str(db_path)},
            )
            self.assertFalse(claim_err, claim_res)
            self.assertEqual(claim_res["owner_cid"], "sess-claude-777")

            same_tab = evaluate_payload(
                {
                    "session_id": "sess-claude-777",
                    "tool_name": "Edit",
                    "tool_input": {"file_path": str(repo / "Cargo.lock")},
                },
                project_root=repo,
                db_path=db_path,
            )
            self.assertEqual(same_tab.get("decision"), "allow")

            other_tab = evaluate_payload(
                {
                    "session_id": "sess-claude-999",
                    "tool_name": "Edit",
                    "tool_input": {"file_path": str(repo / "Cargo.lock")},
                },
                project_root=repo,
                db_path=db_path,
            )
            self.assertEqual(other_tab.get("decision"), "deny")

        blank_env = {k: "" for k in SESSION_ENV_VARS}
        blank_env["CONV_MESH_LEGACY_PPID_CID"] = "0"
        with mock.patch.dict(os.environ, blank_env, clear=False):
            s1, s2 = McpSession(), McpSession()
            s1.declared_roots = [repo]
            s1.active_workspace = repo
            c1 = _resolve_cid({}, "owner_cid", session=s1)
            c2 = _resolve_cid({}, "owner_cid", session=s2)
            self.assertTrue(c1.startswith("mcp_"))
            self.assertNotEqual(c1, c2)
            res_fb, _ = _handle_claim_manifest(
                s1,
                {"manifest_path": "Cargo.lock", "project_root": str(repo), "db_path": str(repo / ".git" / "conv-mesh" / "cid_fb.db")},
            )
            self.assertTrue(bool(res_fb.get("identity_hint")))

    def test_02_tier_b_health_provider_in_default_and_posttool(self) -> None:
        from conv_mesh.config import CommandRule, ConvMeshConfig
        from conv_mesh.health import AutoGpuHealthProvider, create_default_health_provider
        from conv_mesh.hooks.posttool import handle_post_tool_use
        from conv_mesh.sqlite_backend import SqliteLocalBackend

        repo = _init_git_repo(self.tmp_root / "repo_gpu_health")
        db_path = self.tmp_root / "gpu_health.db"
        cfg_auto = ConvMeshConfig(
            node_id="gpu0",
            trusted=True,
            health_provider="conv_mesh.health:AutoGpuHealthProvider",
            health_gated_slots=frozenset({"gpu_train"}),
            command_rules=(CommandRule(slot="gpu_train", command_names=("train_gpu",), ttl_sec=120.0),),
        )
        with mock.patch.dict(os.environ, {"CONV_MESH_GPU_PROBE": ""}, clear=False):
            hp = create_default_health_provider(config=cfg_auto)
            self.assertIsInstance(hp, AutoGpuHealthProvider)

        # Verify handle_post_tool_use resolves Tier-B trusted health_provider and transitions leaking slot to TAINTED_RECOVERY
        backend = SqliteLocalBackend(db_path=db_path, project_root=repo, config=cfg_auto)
        with (
            mock.patch.dict(os.environ, {"CONV_MESH_GPU_PROBE": ""}, clear=False),
            mock.patch("conv_mesh.health.sample_generic_gpu_vram_mb", return_value={"backend": "mock", "used_mb": 1000.0, "total_mb": 16384.0}),
        ):
            dec = backend.try_claim_slot("gpu0:gpu_train", "cid-gpu-1", mode="EXCLUSIVE", pid=0, intent_summary="[hook] train_gpu", ttl_sec=60.0)
            self.assertTrue(dec.allowed)

        with (
            mock.patch.dict(os.environ, {"CONV_MESH_GPU_PROBE": ""}, clear=False),
            mock.patch("conv_mesh.health.sample_generic_gpu_vram_mb", return_value={"backend": "mock", "used_mb": 3400.0, "total_mb": 16384.0}),
        ):
            handle_post_tool_use(
                {
                    "conversationId": "cid-gpu-1",
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "train_gpu --epochs 1"}},
                },
                project_root=repo,
                db_path=db_path,
                config=cfg_auto,
            )
        st = backend.get_slot_status("gpu0:gpu_train")
        self.assertEqual(st["slot"]["health_state"], "TAINTED_RECOVERY")

    def test_03_nested_lockfiles_darwin_fold_cargo_add_shell_occ_and_fuzz(self) -> None:
        from conv_mesh.config import load_config
        from conv_mesh.hooks.cli import INIT_PRESETS
        from conv_mesh.hooks.pretool import evaluate_payload
        from conv_mesh.hooks.shell_parser import infer_command_manifests, match_command_rules
        from conv_mesh.paths import DEFAULT_MANIFEST_NAMES, _is_hard_exclusive_manifest

        self.assertTrue(_is_hard_exclusive_manifest("packages/web/package-lock.json", DEFAULT_MANIFEST_NAMES))
        self.assertTrue(_is_hard_exclusive_manifest("crates/core/Cargo.lock", DEFAULT_MANIFEST_NAMES))
        self.assertTrue(_is_hard_exclusive_manifest("packages/app/custom.lock", frozenset({"packages/*/custom.lock"})))
        with mock.patch.object(sys, "platform", "darwin"):
            self.assertTrue(_is_hard_exclusive_manifest("cargo.lock", DEFAULT_MANIFEST_NAMES))
            self.assertTrue(_is_hard_exclusive_manifest("crates/a/cargo.lock", DEFAULT_MANIFEST_NAMES))

        repo = _init_git_repo(self.tmp_root / "repo_nested_lock")
        (repo / ".conv_mesh.toml").write_text(INIT_PRESETS["rust-cargo"], encoding="utf-8")
        cfg_rust = load_config(repo, data_dir=self.tmp_root / "data_nested_lock")
        matched = match_command_rules("cargo add serde", cfg_rust.command_rules)
        self.assertTrue(len(matched) >= 1)
        self.assertEqual(infer_command_manifests("cargo add serde", matched, repo), ["Cargo.lock"])

        # Shell-vs-file manifest interlocking: Tab A edits Cargo.lock -> Tab B running `cargo add serde` is DENIED
        db_path = self.tmp_root / "nested_lock.db"
        res_a = evaluate_payload(
            {"conversationId": "tab-a", "toolCall": {"name": "edit_file", "args": {"Path": str(repo / "Cargo.lock")}}},
            project_root=repo,
            db_path=db_path,
            config=cfg_rust,
        )
        self.assertEqual(res_a.get("decision"), "allow")
        res_b = evaluate_payload(
            {"conversationId": "tab-b", "toolCall": {"name": "run_command", "args": {"CommandLine": "cargo add serde"}}},
            project_root=repo,
            db_path=db_path,
            config=cfg_rust,
        )
        self.assertEqual(res_b.get("decision"), "deny")

        # Deterministic 200-input shell_parser grammar fuzz sweep (zero exceptions, jailed paths)
        rng = random.Random(20261208)
        frags = [
            "cargo", "add", "serde", "npm", "install", "&&", "||", ";", "|",
            "'quoted text'", '"escaped \\"quote\\""', "$(echo hi)", "<<EOF\ncargo add foo\nEOF",
            "--manifest-path=../outside/Cargo.toml", "-C", "sub", "python", "-m", "pytest", "`ls`",
        ]
        for _ in range(200):
            cmd = " ".join(rng.choices(frags, k=rng.randint(1, 10)))
            _ = match_command_rules(cmd, cfg_rust.command_rules)
            mans = infer_command_manifests(cmd, (), repo)
            for m in mans:
                self.assertFalse(m.startswith(".."))
                self.assertFalse(Path(m).is_absolute())

        # WSL lifecycle vs info flag parity: wsl --shutdown must trigger EXCLUSIVE_DRAIN, wsl -d Ubuntu -- cargo test hits cargo
        from conv_mesh.config import CommandRule
        wsl_rules = (
            CommandRule(slot="vm_host", command_names=("wsl",), arg_globs=("*--shutdown*", "*--terminate*", "*-t*"), mode="EXCLUSIVE_DRAIN"),
            CommandRule(slot="build_cargo", command_names=("cargo",), mode="EXCLUSIVE"),
        )
        m_shutdown = match_command_rules("wsl --shutdown", wsl_rules)
        self.assertEqual([r.slot for r in m_shutdown], ["vm_host"])
        m_list = match_command_rules("wsl --list --verbose", wsl_rules)
        self.assertEqual(m_list, [])
        m_nested = match_command_rules("wsl -d Ubuntu -- cargo test", wsl_rules)
        self.assertEqual([r.slot for r in m_nested], ["build_cargo"])

    def test_04_onboarding_hooks_cli_init_audit_and_ancestor_git(self) -> None:
        from conv_mesh.hooks.cli import main as cli_main
        from conv_mesh.paths import resolve_git_common_dir
        from conv_mesh.workspace_audit import audit_workspace, detect_repo_stacks

        for fname in ("hooks.json", "hooks.win.json", "hooks.unix.json"):
            doc = json.loads((PKG_ROOT / "plugin_bundle" / fname).read_text(encoding="utf-8"))
            for section in ("conv-mesh-pretool", "conv-mesh-posttool"):
                for entries in doc[section].values():
                    for item in entries:
                        matcher = str(item.get("matcher", ""))
                        self.assertTrue(matcher, f"{fname}:{section} missing tight tool matcher")
                        pat = re.compile(matcher)
                        self.assertIsNotNone(pat.fullmatch("run_command"))
                        self.assertIsNotNone(pat.fullmatch("edit_file"))
                        self.assertIsNotNone(pat.fullmatch("write_file"))
                        self.assertIsNone(pat.fullmatch("read_file"))
            self.assertIsInstance(doc["conv-mesh-wakeup"]["PreInvocation"], list)
            self.assertIsInstance(doc["conv-mesh-cleanup"]["Stop"], list)

        repo = _init_git_repo(self.tmp_root / "repo_audit_cli")
        sub = repo / "packages" / "frontend"
        sub.mkdir(parents=True)
        (sub / "package.json").write_text('{"name":"web"}\n', encoding="utf-8")
        (sub / "package-lock.json").write_text('{"lockfileVersion":3}\n', encoding="utf-8")
        (repo / ".vscode").mkdir()

        # Ancestor .git walk from monorepo subdirectory
        gi = resolve_git_common_dir(sub)
        self.assertTrue(gi.is_git_repo)
        self.assertEqual(gi.validation_error, "")
        self.assertEqual(gi.repo_root.resolve(), repo.resolve())

        # Subdir stack detection
        self.assertIn("node", detect_repo_stacks(repo))

        # Unprotected repo must NOT get 15/15 PASS on lockfile_occ_coverage
        rep_unprot = audit_workspace(repo, data_dir=self.tmp_root / "data_audit_cli", gpu_probe_tool_override="")
        c3 = [c for c in rep_unprot["checks"] if c["id"] == "lockfile_occ_coverage"][0]
        self.assertLessEqual(c3["score"], 5)
        self.assertEqual(c3["status"], "warn")

        # Init with --resolve-paths + --with-skills on MCP-only VS Code repo converges cleanly (Check 5 & 8 PASS)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["init", str(repo), "--preset", "multi-agent", "--ide", "vscode", "--with-skills", "--resolve-paths", "--no-hw-sync"])
        self.assertEqual(rc, 0)
        vscode_mcp = json.loads((repo / ".vscode" / "mcp.json").read_text(encoding="utf-8"))
        cmd_val = str(vscode_mcp["servers"]["conv-mesh"]["command"])
        self.assertTrue(Path(cmd_val).is_absolute() or cmd_val == sys.executable)

        rep_vscode = audit_workspace(repo, data_dir=self.tmp_root / "data_audit_cli", gpu_probe_tool_override="")
        c5 = [c for c in rep_vscode["checks"] if c["id"] == "hook_startup_profile"][0]
        c8 = [c for c in rep_vscode["checks"] if c["id"] == "ide_and_skill_readiness"][0]
        self.assertEqual(c5["score"], 10)
        self.assertEqual(c8["score"], 10)
        self.assertGreaterEqual(rep_vscode["score"], 90)

        # Claude shared settings.json CI mode
        repo_cl = _init_git_repo(self.tmp_root / "repo_claude")
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli_main(["init", str(repo_cl), "--ide", "claude-code", "--claude-shared", "--no-hw-sync"])
        self.assertEqual(rc2, 0)
        self.assertTrue((repo_cl / ".claude" / "settings.json").is_file())

    def test_05_gpu_missing_baseline_recovery_drm_macos_and_win_wsl_warning(self) -> None:
        from conv_mesh.health import (
            AutoGpuHealthProvider,
            detect_shared_physical_host_warning,
            get_local_node_id,
            sample_generic_gpu_vram_mb,
        )

        # Release (consume=True) stays strictly guarded on missing baseline; clear_taint (consume=False) recovers at <=256 MB
        hp_idle = AutoGpuHealthProvider(vram_sampler=lambda: {"used_mb": 0.0, "total_mb": 16384.0}, ram_sampler=lambda: 16384.0)
        rel_res = hp_idle.evaluate_slot_release_health("n0:gpu_train", baseline_vram_mb=None, consume=True)
        self.assertFalse(rel_res.clean)
        self.assertEqual(rel_res.state, "TAINTED_RECOVERY")
        self.assertIn("GPU_VRAM_BASELINE_MISSING", rel_res.reason)

        clr_res = hp_idle.evaluate_slot_release_health("n0:gpu_train", baseline_vram_mb=None, consume=False)
        self.assertTrue(clr_res.clean)
        self.assertEqual(clr_res.state, "CLEAN_FREE")
        self.assertEqual(clr_res.reason, "CLEAN_IDLE_RECOVERY_NO_BASELINE")

        hp_hot = AutoGpuHealthProvider(vram_sampler=lambda: {"used_mb": 4096.0, "total_mb": 16384.0}, ram_sampler=lambda: 16384.0)
        clr_hot = hp_hot.evaluate_slot_release_health("n0:gpu_train", baseline_vram_mb=None, consume=False)
        self.assertFalse(clr_hot.clean)
        self.assertEqual(clr_hot.state, "TAINTED_RECOVERY")

        # macOS unified memory graceful non-tainting sample
        with mock.patch.object(sys, "platform", "darwin"), mock.patch("shutil.which", return_value=None):
            mac_snap = sample_generic_gpu_vram_mb("auto")
            self.assertIsNotNone(mac_snap)
            self.assertTrue(mac_snap.get("unified_memory"))
            self.assertEqual(mac_snap.get("used_mb"), 0.0)

        # Physical host node ID override & Win/WSL warning
        with mock.patch.dict(os.environ, {"CONV_MESH_PHYSICAL_HOST_NODE_ID": "shared-gpu-box"}, clear=False):
            self.assertEqual(get_local_node_id(), "shared-gpu-box")
        with mock.patch.dict(os.environ, {"CONV_MESH_PHYSICAL_HOST_NODE_ID": ""}, clear=False):
            self.assertTrue(bool(detect_shared_physical_host_warning("wsl-devbox")))

    def test_06_ui_worktree_release_operator_cli_and_worktree_bootstrap(self) -> None:
        from conv_mesh.config import ConvMeshConfig
        from conv_mesh.hooks.cli import main as cli_main
        from conv_mesh.mcp.server import APP_HTML_PATH, McpSession, _handle_app_action
        from conv_mesh.sqlite_backend import SqliteLocalBackend
        from conv_mesh.worktree_queue import cleanup_worktree, create_worktree

        html = APP_HTML_PATH.read_text(encoding="utf-8")
        self.assertIn("data-worktree-id", html)
        self.assertIn("supportsAuxPaneOpenFile", html)

        repo = _init_git_repo(self.tmp_root / "repo_wt_release")
        (repo / ".env").write_text("API_PORT=3000\n", encoding="utf-8")
        (repo / ".worktreeinclude").write_text(".env\n../escape.txt\n", encoding="utf-8")
        (repo / ".conv_mesh.toml").write_text(
            'schema_version = 1\n[worktree]\nbase_branch = "main"\ncopy_files = [".env"]\nport_offset_base = 200\nport_offset_stride = 20\n',
            encoding="utf-8",
        )
        wt_root = self.tmp_root / "wts_release"
        wt = create_worktree("r1", "feat/bootstrap-test", project_root=repo, worktree_root=wt_root)
        wt_p = Path(wt.worktree_path)
        self.assertTrue((wt_p / ".env").is_file())
        self.assertEqual((wt_p / ".env").read_text(encoding="utf-8"), "API_PORT=3000\n")
        self.assertGreater(wt.port_offset, 0)

        # Linked worktree manifest lease released cleanly from main-checkout MCP UI via worktree_id
        db_path = repo / ".git" / "conv-mesh" / "mesh.db"
        cfg = ConvMeshConfig(node_id="n0")
        b_wt = SqliteLocalBackend(db_path=db_path, project_root=wt_p, config=cfg)
        self.assertNotEqual(b_wt.worktree_id, "main")
        dec = b_wt.claim_manifest("Cargo.lock", "cid-wt", intent_summary="linked edit", ttl_sec=60.0)
        self.assertTrue(dec.allowed)

        sess = McpSession()
        sess.declared_roots = [repo]
        sess.active_workspace = repo
        act_res, act_err = _handle_app_action(
            sess,
            {
                "action": "release_manifest",
                "project_root": str(repo),
                "db_path": str(db_path),
                "params": {
                    "manifest_path": "Cargo.lock",
                    "owner_cid": "cid-wt",
                    "worktree_id": b_wt.worktree_id,
                    "fencing_token": dec.fencing_token,
                },
            },
        )
        self.assertFalse(act_err, act_res)
        self.assertEqual(act_res["action_result"]["lease_result"]["action"], "released")
        self.assertEqual(act_res["snapshot"]["manifests"], [])

        # Compact operator CLI subcommands
        for subcmd in (
            ["status", str(repo), "--db-path", str(db_path), "--json"],
            ["slots", str(repo), "--db-path", str(db_path), "--json"],
            ["worktree", "list", str(repo), "--json"],
            ["mailbox", "poll", str(repo), "--db-path", str(db_path), "--cid", "cid-op", "--json"],
        ):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(subcmd)
            self.assertEqual(rc, 0, subcmd)
            parsed = json.loads(buf.getvalue())
            self.assertTrue(parsed.get("ok", True), parsed)

        cleanup_worktree(wt_p, branch_name="feat/bootstrap-test", delete_branch=True, project_root=repo)

    def test_07_multiprocessing_merge_queue_checksums_and_quick_bench(self) -> None:
        from conv_mesh.worktree_queue import cleanup_worktree, create_worktree

        repo = _init_git_repo(self.tmp_root / "repo_mp")
        wt_root = self.tmp_root / "wts_mp"
        db_path = self.tmp_root / "mp_merge.db"
        branches = ["feat/mp-a", "feat/mp-b"]
        wts = []
        for idx, br in enumerate(branches):
            spec = create_worktree(f"mp{idx}", br, project_root=repo, worktree_root=wt_root)
            wp = Path(spec.worktree_path)
            (wp / f"mod_{idx}.py").write_text(f"X = {idx}\n", encoding="utf-8")
            _git(wp, "add", f"mod_{idx}.py")
            _git(wp, "commit", "-m", f"add mod_{idx}")
            wts.append((wp, br))

        ctx = multiprocessing.get_context("spawn")
        q = ctx.Queue()
        procs = [
            ctx.Process(target=_mp_merge_worker, args=(str(repo), str(db_path), br, f"mp-cid-{i}", q))
            for i, br in enumerate(branches)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=45)
            self.assertEqual(p.exitcode, 0)
        results = [q.get(timeout=5) for _ in branches]
        for br, ok, status, detail in results:
            self.assertTrue(ok, (br, status, detail))
            self.assertEqual(status, "MERGED")
        for wp, br in wts:
            cleanup_worktree(wp, branch_name=br, delete_branch=True, project_root=repo)

        # Verify build_plugin_zips.py --write-checksums --verify
        zip_out = self.tmp_root / "zips"
        proc_zip = subprocess.run(
            [sys.executable, str(PKG_ROOT / "scripts" / "build_plugin_zips.py"), "--out-dir", str(zip_out), "--write-checksums", "--verify", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
            creationflags=_CREATE_NO_WINDOW if _CREATE_NO_WINDOW else 0,
        )
        self.assertEqual(proc_zip.returncode, 0, proc_zip.stderr)
        zip_rep = json.loads(proc_zip.stdout)
        self.assertTrue(zip_rep["ok"])
        sums_p = zip_out / "SHA256SUMS.txt"
        self.assertTrue(sums_p.is_file())
        for ln in sums_p.read_text(encoding="utf-8").splitlines():
            if ln.strip():
                exp_sha, fname = ln.split("  ", 1)
                self.assertEqual(hashlib.sha256((zip_out / fname).read_bytes()).hexdigest(), exp_sha)

    def test_08_wire_cursor_macos_iokit_and_publish_workflow_guards(self) -> None:
        from conv_mesh.health import (
            AutoGpuHealthProvider,
            _parse_darwin_iokit_vram_output,
            sample_generic_gpu_vram_mb,
        )
        from conv_mesh.hooks.wire_adapter import SESSION_ENV_VARS, adapt_hook_output

        # Wire adapter: CLAUDE_CODE_SESSION_ID in SESSION_ENV_VARS and dual snake/camel Cursor schema
        self.assertIn("CLAUDE_CODE_SESSION_ID", SESSION_ENV_VARS)
        cur_out = adapt_hook_output(
            {"hook_event_name": "preToolUse", "conversation_id": "cur-1", "cursor_version": "1.0"},
            {"decision": "deny", "reason": "LOCKED", "additionalContext": "hold"},
        )
        self.assertEqual(cur_out.get("permission"), "deny")
        self.assertEqual(cur_out.get("user_message"), "LOCKED")
        self.assertEqual(cur_out.get("agent_message"), "LOCKED | hold")
        self.assertEqual(cur_out.get("userMessage"), "LOCKED")
        self.assertEqual(cur_out.get("agentMessage"), "LOCKED | hold")
        cur_post = adapt_hook_output(
            {"hook_event_name": "postToolUse", "conversation_id": "cur-1", "cursor_version": "1.0"},
            {"additionalContext": "note"},
            hook_event="PostToolUse",
        )
        self.assertEqual(cur_post.get("agent_message"), "note")
        self.assertEqual(cur_post.get("agentMessage"), "note")

        # macOS IOKit parser + honest UNSUPPORTED_VRAM_TELEMETRY on headless VMs
        parsed = _parse_darwin_iokit_vram_output(
            '  "PerformanceStatistics" = {"inUseSystemMemory"=536870912,"allocSystemMemory"=1073741824}\n'
        )
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["backend"], "macos-iokit")
        self.assertAlmostEqual(parsed["used_mb"], 512.0, places=2)
        self.assertTrue(parsed["telemetry_supported"])

        with mock.patch.object(sys, "platform", "darwin"), mock.patch("shutil.which", return_value=None):
            mac_snap = sample_generic_gpu_vram_mb("auto")
            self.assertIsNotNone(mac_snap)
            self.assertFalse(mac_snap.get("telemetry_supported"))
            self.assertEqual(mac_snap.get("warning"), "UNSUPPORTED_VRAM_TELEMETRY")
            hp_mac = AutoGpuHealthProvider(gpu_backend="macos-unified", ram_sampler=lambda: 16384.0)
            res_mac = hp_mac.evaluate_slot_release_health("mac0:gpu_train", baseline_vram_mb=None)
            self.assertTrue(res_mac.clean, res_mac.reason)
            self.assertEqual(res_mac.reason, "UNSUPPORTED_VRAM_TELEMETRY")
            # Real macOS IOKit leak (> 64 MB delta) MUST taint cleanly
            hp_iokit_leak = AutoGpuHealthProvider(
                vram_sampler=lambda: {"backend": "macos-iokit", "used_mb": 1024.0, "total_mb": None, "unified_memory": True, "telemetry_supported": True},
                ram_sampler=lambda: 16384.0,
            )
            res_leak = hp_iokit_leak.evaluate_slot_release_health("mac0:gpu_train", baseline_vram_mb=256.0)
            self.assertFalse(res_leak.clean)
            self.assertEqual(res_leak.state, "TAINTED_RECOVERY")

        # Release workflow: publish-pypi.yml attach-release-assets uploads all 4 dists with --repo and SOURCE_DATE_EPOCH
        pub_yml = (PKG_ROOT / ".github" / "workflows" / "publish-pypi.yml").read_text(encoding="utf-8")
        self.assertIn("SOURCE_DATE_EPOCH", pub_yml)
        attach = pub_yml.split("attach-release-assets:")[1]
        self.assertIn("--repo", attach)
        self.assertIn("python-package-distributions", attach)
        self.assertIn("dist/*.whl", attach)
        self.assertIn("dist/*.tar.gz", attach)
        manifest_in = (PKG_ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        self.assertIn("PATRONS.md", manifest_in)

    def test_09_v121_audit_dedup_denial_hints_metrics_and_demo_parity(self) -> None:
        import importlib.util
        from conv_mesh import __version__
        from conv_mesh.config import load_config
        from conv_mesh.hooks.pretool import _append_denial_recovery_hint, evaluate_payload
        from conv_mesh.metrics import format_metrics_markdown, format_metrics_otel_json
        from conv_mesh.paths import HealthCheckResult
        from conv_mesh.sqlite_backend import SqliteLocalBackend
        from conv_mesh.workspace_audit import audit_workspace, format_audit_markdown

        # 1. Audit includes --resolve-paths and emits at most one deduplicated init step
        repo = self.tmp_root / "v121_audit_repo"
        repo.mkdir(parents=True, exist_ok=True)
        _git(repo, "init", "-b", "main")
        (repo / "Cargo.toml").write_text('[package]\nname = "a"\nversion = "0.1.0"\n', encoding="utf-8")
        (repo / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
        rep = audit_workspace(repo, data_dir=self.tmp_root / "v121_data", gpu_probe_tool_override="nvidia-smi")
        self.assertIn("--resolve-paths", rep["recommended_command"])
        init_bullets = [r for r in rep["recommendations"] if "conv-mesh-hook init" in r]
        self.assertEqual(len(init_bullets), 1, rep["recommendations"])
        md_aud = format_audit_markdown(rep)
        self.assertIn("--resolve-paths", md_aud)

        # 2. PreToolUse hard denials attach 1-line CLI recovery hints without altering prefix codes
        taint_once = _append_denial_recovery_hint(
            {"decision": "deny", "reason": "SLOT_TAINTED_RECOVERY: VRAM_LEAK [gpu_train]"},
            slot_name="demo:gpu_train",
        )
        self.assertTrue(taint_once["reason"].startswith("SLOT_TAINTED_RECOVERY:"))
        self.assertIn("conv-mesh-hook clear-taint gpu_train .", taint_once["reason"])
        taint_twice = _append_denial_recovery_hint(taint_once, slot_name="demo:gpu_train")
        self.assertEqual(taint_twice["reason"].count("| Hint:"), 1)

        busy_resp = _append_denial_recovery_hint(
            {"decision": "deny", "reason": "COMPUTE_SLOT_BUSY: held by tab-a [gpu_train]"},
            slot_name="gpu_train",
        )
        self.assertIn("conv-mesh-hook status .", busy_resp["reason"])

        (repo / ".conv_mesh.toml").write_text(
            '[node]\nid = "v121"\n\n[slots]\npolicy = "strict"\ndeclared = ["gpu_train"]\n\n'
            '[slots.health_gated]\nslots = ["gpu_train"]\n\n[hooks]\nstrict = true\n\n'
            '[[hooks.command_rules]]\nslot = "gpu_train"\nmode = "EXCLUSIVE"\nttl_sec = 60\n'
            'command_names = ["pytest"]\narg_globs = ["*gpu*"]\n',
            encoding="utf-8",
            newline="\n",
        )
        cfg = load_config(repo, data_dir=self.tmp_root / "v121_data")
        db_p = self.tmp_root / "v121_mesh.db"
        be = SqliteLocalBackend(db_path=db_p, project_root=repo, config=cfg, default_node_id="v121")
        a1 = evaluate_payload(
            {"tool_name": "Bash", "tool_input": {"command": "cargo add serde"}, "conversation_id": "tab-a"},
            project_root=repo,
            db_path=db_p,
            backend=be,
            config=cfg,
            active_wakeup_enabled=False,
        )
        self.assertEqual(a1.get("decision"), "allow")
        b1 = evaluate_payload(
            {"tool_name": "Bash", "tool_input": {"command": "cargo add tokio"}, "conversation_id": "tab-b"},
            project_root=repo,
            db_path=db_p,
            backend=be,
            config=cfg,
            active_wakeup_enabled=False,
        )
        self.assertEqual(b1.get("decision"), "deny")
        self.assertIn("HARD_EXCLUSIVE_LEASE_CONFLICT", str(b1.get("reason") or ""))
        self.assertIn("conv-mesh-hook status .", str(b1.get("reason") or ""))

        cl = be.try_claim_slot("v121:gpu_train", owner_cid="tab-a", pid=0, mode="EXCLUSIVE", ttl_sec=60.0)
        self.assertTrue(cl.allowed)
        be.release_slot(
            "v121:gpu_train",
            owner_cid="tab-a",
            fencing_token=int(cl.fencing_token),
            health_check=HealthCheckResult(
                clean=False,
                state="TAINTED_RECOVERY",
                vram_delta_mb=2048.0,
                ram_avail_mb=16384.0,
                isolation_viol=0,
                reason="VRAM_LEAK",
                checked_ns=1_796_700_000_000_000_000,
            ),
        )
        b2 = evaluate_payload(
            {"tool_name": "Bash", "tool_input": {"command": "pytest tests/gpu.py"}, "conversation_id": "tab-b"},
            project_root=repo,
            db_path=db_p,
            backend=be,
            config=cfg,
            active_wakeup_enabled=False,
        )
        self.assertEqual(b2.get("decision"), "deny")
        self.assertIn("SLOT_TAINTED_RECOVERY", str(b2.get("reason") or ""))
        self.assertIn("conv-mesh-hook clear-taint gpu_train .", str(b2.get("reason") or ""))

        # 3. Metrics Markdown summary header & OTel service_version match __version__
        sample_report = {
            "profile": "minimal",
            "token_kv_cache": {"prefix_preserved_turns_pct": 100.0},
            "latency_and_queue": {},
            "collisions_and_merges": {"manifest_occ_blocks": 2},
            "hardware_resilience": {"tainted_cascades_blocked": 1, "stale_pids_reaped": 1},
            "parallelism_and_mailbox": {},
            "trust_and_safety": {},
        }
        md_met = format_metrics_markdown(sample_report)
        self.assertIn("> Summary:", md_met)
        self.assertIn("`2` lockfile OCC blocks", md_met)
        otel = format_metrics_otel_json(sample_report)
        attrs = otel["resourceMetrics"][0]["resource"]["attributes"]
        ver_attr = next(a["value"]["stringValue"] for a in attrs if a["key"] == "service.version")
        self.assertEqual(ver_attr, __version__)

        # 4. README funnel constraints (<= 340 lines, pure ASCII LF, required markers)
        readme_raw = (PKG_ROOT / "README.md").read_bytes()
        self.assertNotIn(b"\r", readme_raw)
        self.assertTrue(all(b in (0x09, 0x0A) or 0x20 <= b <= 0x7E for b in readme_raw))
        readme_txt = readme_raw.decode("ascii")
        self.assertLessEqual(len(readme_txt.splitlines()), 340)
        for token in (
            "-I -S -O",
            "${PLUGIN_ROOT}",
            "Native IDE Worktrees",
            "python -m pip show conv-mesh",
            "docs/demo_3beat.gif",
            "docs/demo_3beat.svg",
        ):
            self.assertIn(token, readme_txt)

        # 5. Live split-pane demo runner, deterministic SVG parity, and GIF89a media audit
        demo_py = PKG_ROOT / "scripts" / "run_demo.py"
        spec = importlib.util.spec_from_file_location("_conv_mesh_run_demo_test", str(demo_py))
        self.assertIsNotNone(spec)
        assert spec is not None and spec.loader is not None
        demo_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(demo_mod)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = demo_mod.main(["--verify", "--json"])
        self.assertEqual(rc, 0, buf.getvalue())
        demo_rep = json.loads(buf.getvalue())
        self.assertGreater(int(demo_rep["beat1_audit"]["score_after"]), int(demo_rep["beat1_audit"]["score"]))
        self.assertEqual(demo_rep["beat1_audit"]["grade_after"], "A")
        svg_raw = (PKG_ROOT / "docs" / "demo_3beat.svg").read_bytes()
        self.assertNotIn(b"\r", svg_raw)
        self.assertTrue(all(b in (0x09, 0x0A) or 0x20 <= b <= 0x7E for b in svg_raw))
        self.assertTrue(svg_raw.startswith(b"<svg ") and svg_raw.rstrip().endswith(b"</svg>"))
        svg_txt = svg_raw.decode("ascii")
        logo_txt = (PKG_ROOT / "plugin_bundle" / "assets" / "logo.svg").read_text(encoding="ascii")
        for token in ("#07090e", "#0c1017", "#131924", "#232e42", "#06b6d4", "#10b981"):
            self.assertIn(token, svg_txt)
            self.assertIn(token, logo_txt)
        for token in ("#f43f5e", "#fb7185", "#f59e0b", "#fbbf24", "#34d399", "#38bdf8", "Agent Tab A", "Agent Tab B", "Conv Mesh Panel"):
            self.assertIn(token, svg_txt)
        gif_path = PKG_ROOT / "docs" / "demo_3beat.gif"
        if gif_path.is_file():
            gif_raw = gif_path.read_bytes()
            self.assertTrue(gif_raw.startswith(b"GIF89a"))
            self.assertTrue(gif_raw.endswith(b"\x3b"))
            self.assertLessEqual(len(gif_raw), 600 * 1024)

        # 6. Top-level CLI --help/-h/help/--version & live-NATS smoke probe contract
        from conv_mesh.hooks import cli as hook_cli

        for help_flag in ("--help", "-h", "help"):
            hbuf = io.StringIO()
            with redirect_stdout(hbuf):
                self.assertEqual(hook_cli.main([help_flag]), 0)
            self.assertIn("Usage: conv-mesh-hook", hbuf.getvalue())
            self.assertIn("clear-taint", hbuf.getvalue())
        vbuf = io.StringIO()
        with redirect_stdout(vbuf):
            self.assertEqual(hook_cli.main(["--version"]), 0)
        self.assertIn(__version__, vbuf.getvalue())

        nats_test_py = PKG_ROOT / "tests" / "test_nats_live_smoke.py"
        nspec = importlib.util.spec_from_file_location("_conv_mesh_nats_probe_check", str(nats_test_py))
        assert nspec is not None and nspec.loader is not None
        nmod = importlib.util.module_from_spec(nspec)
        nspec.loader.exec_module(nmod)
        probe = nmod._UnhealthyThenCleanProbe()
        hc_bad = probe.evaluate_slot_release_health(
            "linux0:gpu_worker",
            acquired_ns=10,
            fencing_token=1,
            baseline_vram_mb=0.0,
            consume=True,
            now_ns=123456,
        )
        self.assertFalse(hc_bad.clean)
        self.assertEqual(hc_bad.checked_ns, 123456)
        probe.clean = True
        hc_ok = probe.evaluate_slot_release_health("linux0:gpu_worker", now_ns=654321)
        self.assertTrue(hc_ok.clean)
        self.assertEqual(hc_ok.checked_ns, 654321)

        # 7. Pre-launch PyPI README absolute links, metadata parity, demo provenance, publish-pypi guards, and L1b MCP identity_hint
        import re
        import tomllib
        import urllib.parse
        from conv_mesh.mcp import server as mcp_srv

        rel_links = [
            m.group(0)
            for m in re.finditer(r"\[([^\]]+)\]\(([^)]+)\)", readme_txt)
            if not m.group(2).startswith("#")
            and urllib.parse.urlparse(m.group(2)).scheme not in ("https", "mailto")
        ]
        self.assertEqual(rel_links, [], f"Relative Markdown links 404 on PyPI: {rel_links}")
        self.assertFalse(readme_txt.splitlines()[3].startswith("-- "))

        human_buf = io.StringIO()
        with redirect_stdout(human_buf):
            self.assertEqual(demo_mod.main(["--verify"]), 0)
        self.assertIn("Sandbox: isolated temp Git repo", human_buf.getvalue())

        pyproj_ver = tomllib.loads((PKG_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
        self.assertEqual(pyproj_ver, __version__)
        pjson_ver = json.loads((PKG_ROOT / "plugin_bundle" / "plugin.json").read_text(encoding="utf-8")).get("version")
        self.assertEqual(pjson_ver, __version__)
        zjson_ver = json.loads((PKG_ROOT / ".zenodo.json").read_text(encoding="utf-8")).get("version")
        self.assertEqual(zjson_ver, __version__)
        self.assertIn(f'version: "{__version__}"', (PKG_ROOT / "CITATION.cff").read_text(encoding="utf-8"))
        changelog_txt = (PKG_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIsNotNone(
            re.search(rf"^## \[?{re.escape(__version__)}\]?(?:\b|\s|$)", changelog_txt, flags=re.MULTILINE),
            f"CHANGELOG.md missing heading for version {__version__}",
        )

        pub_wf = PKG_ROOT / ".github" / "workflows" / "publish-pypi.yml"
        if pub_wf.is_file():
            pub_txt = pub_wf.read_text(encoding="utf-8")
            self.assertIn("default: true", pub_txt)
            self.assertIn("!github.event.release.prerelease", pub_txt)
            self.assertIn("!github.event.release.draft", pub_txt)
            self.assertIn("needs: [build-and-verify, publish-pypi]", pub_txt)
            self.assertIn("node tests/test_ui_app_dom.mjs", pub_txt)
            self.assertIn("conv-mesh-hook --version", pub_txt)

        # L1b additive identity_hint parity on standalone MCP handlers
        saved_env = {k: os.environ.pop(k, None) for k in mcp_srv.SESSION_ENV_VARS}
        saved_legacy = os.environ.pop("CONV_MESH_LEGACY_PPID_CID", None)
        saved_data_dir = os.environ.get("CONV_MESH_DATA_DIR")
        try:
            os.environ["CONV_MESH_DATA_DIR"] = str(repo / ".cm_mcp_data")
            sess = mcp_srv.McpSession()
            sess.active_workspace = repo
            w_fb, w_err = mcp_srv._handle_wait_slot(
                sess, {"slot_name": "demo_wait", "timeout_sec": 0.05}
            )
            self.assertFalse(w_err)
            self.assertIn("identity_hint", w_fb)
            # Release fallback slot before testing explicit owner_cid
            w_rel, w_rel_err = mcp_srv._handle_claim_slot(
                sess,
                {
                    "action": "release",
                    "slot_name": "demo_wait",
                    "owner_cid": w_fb["owner_cid"],
                    "fencing_token": w_fb["fencing_token"],
                    "force_live_pid": True,
                },
            )
            self.assertFalse(w_rel_err, w_rel)
            w_ex, w_ex_err = mcp_srv._handle_wait_slot(
                sess, {"slot_name": "demo_wait", "owner_cid": "explicit-tab", "timeout_sec": 0.05}
            )
            self.assertFalse(w_ex_err)
            self.assertNotIn("identity_hint", w_ex)

            ask_fb, ask_err = mcp_srv._handle_ask_peer(
                sess, {"to_cid": "*", "question": "ping?", "force": True}
            )
            self.assertFalse(ask_err)
            self.assertIn("identity_hint", ask_fb)
            poll_fb, poll_err = mcp_srv._handle_poll_inbox(sess, {"direction": "all"})
            self.assertFalse(poll_err)
            self.assertIn("identity_hint", poll_fb)
            poll_ex, poll_ex_err = mcp_srv._handle_poll_inbox(
                sess, {"cid": "explicit-tab", "direction": "all"}
            )
            self.assertFalse(poll_ex_err)
            self.assertNotIn("identity_hint", poll_ex)
            ans_fb, _ans_err = mcp_srv._handle_answer_peer(
                sess, {"msg_id": ask_fb["msg_id"], "answer": "pong"}
            )
            self.assertIn("identity_hint", ans_fb)
        finally:
            for k, v in saved_env.items():
                if v is not None:
                    os.environ[k] = v
            if saved_legacy is not None:
                os.environ["CONV_MESH_LEGACY_PPID_CID"] = saved_legacy
            if saved_data_dir is None:
                os.environ.pop("CONV_MESH_DATA_DIR", None)
            else:
                os.environ["CONV_MESH_DATA_DIR"] = saved_data_dir

    def test_10_pre_post_demo_and_audit_dual_audience_ux(self) -> None:
        import importlib.util
        from conv_mesh.hooks import cli as hook_cli
        from conv_mesh.hooks.ide_installers import detect_present_ides
        from conv_mesh.workspace_audit import (
            audit_workspace,
            compare_workspace_audits,
            format_audit_comparison,
            format_audit_markdown,
        )

        # 1. Load live demo module and verify additive JSON + arithmetic identities
        demo_py = PKG_ROOT / "scripts" / "run_demo.py"
        spec = importlib.util.spec_from_file_location("_conv_mesh_run_demo_ux", str(demo_py))
        assert spec is not None and spec.loader is not None
        demo_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(demo_mod)

        jbuf = io.StringIO()
        with redirect_stdout(jbuf):
            self.assertEqual(demo_mod.main(["--verify", "--json"]), 0)
        demo_rep = json.loads(jbuf.getvalue())
        self.assertTrue(demo_rep["sandbox"]["isolated_temp_repo"])
        self.assertFalse(demo_rep["sandbox"]["host_repo_modified"])
        b1 = demo_rep["beat1_audit"]
        self.assertEqual(b1["score_delta"], b1["score_after"] - b1["score"])
        self.assertEqual(sum(int(d["delta"]) for d in b1["check_deltas"]), b1["score_delta"])
        self.assertEqual(
            b1["score_after"] + sum(int(g["missing_points"]) for g in b1["remaining_gaps"]),
            b1["max_score"],
        )
        self.assertEqual(len(b1["checks_before"]), 8)
        self.assertEqual(len(b1["checks_after"]), 8)

        # 2. Default guided mode, --markdown, --compact, --explain, --ps-ref
        tbuf = io.StringIO()
        with redirect_stdout(tbuf):
            self.assertEqual(demo_mod.main(["--verify", "--ps-ref"]), 0)
        guided_txt = tbuf.getvalue()
        for tok in (
            "Sandbox: isolated temp Git repo",
            "Your files: UNTOUCHED",
            "47/100",
            "93/100",
            "+46",
            "Why 93/100 instead of 100/100?",
            "hook_startup_profile",
            "hardware_gpu_guard",
            "Profile A",
            "CONV_MESH_GPU_PROBE=auto",
            "conv-mesh-hook audit . --markdown --explain",
            "POWERSHELL QUICK REFERENCE",
            '$env:CONV_MESH_GPU_PROBE = "auto"',
            "--out before.json",
            "--compare before.json --markdown",
        ):
            self.assertIn(tok, guided_txt)
        ps_section = guided_txt.split("POWERSHELL QUICK REFERENCE", 1)[1]
        self.assertNotIn("&&", ps_section)

        mbuf = io.StringIO()
        with redirect_stdout(mbuf):
            self.assertEqual(demo_mod.main(["--verify", "--markdown", "--explain", "--ps-ref"]), 0)
        md_txt = mbuf.getvalue()
        self.assertIn("| Check (Plain Name / ID) | Before | After | Delta |", md_txt)
        self.assertIn("Host Tier Scoring Reference", md_txt)
        self.assertIn("Key Terms (Beginner Guide)", md_txt)
        self.assertIn("```powershell", md_txt)
        for ln in md_txt.splitlines():
            if ln.startswith("| **") and "(`" in ln:
                # 7 columns -> exactly 8 unescaped '|' characters (no unescaped pipe inside tag/detail cells)
                unescaped_pipes = len(re.findall(r"(?<!\\)\|", ln))
                self.assertEqual(unescaped_pipes, 8, f"Broken GFM table row: {ln}")

        cbuf = io.StringIO()
        with redirect_stdout(cbuf):
            self.assertEqual(demo_mod.main(["--verify", "--compact"]), 0)
        compact_lines = [ln for ln in cbuf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(compact_lines), 5)
        self.assertTrue(compact_lines[0].startswith("Sandbox: isolated temp Git repo"))

        # 3. Fix .agents/skills false positive on codex & generic (Tier 2 MCP-only scores 10/10 on Check 5 & 8)
        for ide_name in ("codex", "generic"):
            r_t2 = _init_git_repo(self.tmp_root / f"repo_t2_{ide_name}")
            d_t2 = self.tmp_root / f"data_t2_{ide_name}"
            buf_init = io.StringIO()
            with redirect_stdout(buf_init):
                rc_i = hook_cli.main(
                    ["init", str(r_t2), "--preset", "rust-cargo", "--ide", ide_name, "--with-skills", "--no-hw-sync"]
                )
            self.assertEqual(rc_i, 0, buf_init.getvalue())
            det = detect_present_ides(r_t2)
            self.assertNotIn("antigravity", det, f".agents/skills falsely triggered `antigravity` for {ide_name}: {det}")
            rep_t2 = audit_workspace(r_t2, data_dir=d_t2, gpu_probe_tool_override="")
            self.assertEqual(rep_t2["host_tier"]["tier"], "tier2_mcp_only")
            c5 = next(c for c in rep_t2["checks"] if c["id"] == "hook_startup_profile")
            c8 = next(c for c in rep_t2["checks"] if c["id"] == "ide_and_skill_readiness")
            self.assertEqual(c5["score"], 10, c5)
            self.assertEqual(c8["score"], 10, c8)
            self.assertEqual(rep_t2["score"], 100, rep_t2)

        # 4. Repo-hermetic Goose guidance & Tier 3 CLI-only detection
        r_cli = _init_git_repo(self.tmp_root / "repo_tier3_cli")
        rep_cli = audit_workspace(r_cli, data_dir=self.tmp_root / "data_t3", gpu_probe_tool_override="")
        self.assertEqual(rep_cli["host_tier"]["tier"], "tier3_cli_unwired")

        r_goose = _init_git_repo(self.tmp_root / "repo_goose")
        buf_g = io.StringIO()
        with redirect_stdout(buf_g):
            self.assertEqual(
                hook_cli.main(["init", str(r_goose), "--preset", "rust-cargo", "--ide", "goose", "--with-skills", "--no-hw-sync"]),
                0,
            )
        rep_goose = audit_workspace(r_goose, data_dir=self.tmp_root / "data_g", gpu_probe_tool_override="")
        self.assertEqual(rep_goose["host_tier"]["tier"], "tier2_mcp_global")
        c5_g = next(c for c in rep_goose["checks"] if c["id"] == "hook_startup_profile")
        self.assertIn("~/.config/goose/config.yaml", c5_g["detail"])

        # 5. Post-init GPU recommendation accuracy + audit --out / --compare (UTF-8 and PowerShell UTF-16LE BOM)
        r_cmp = _init_git_repo(self.tmp_root / "repo_cmp")
        d_cmp = self.tmp_root / "data_cmp"
        before_json = self.tmp_root / "before_utf8.json"
        with mock.patch.dict(os.environ, {"CONV_MESH_GPU_PROBE": ""}, clear=False):
            b_aud = audit_workspace(r_cmp, data_dir=d_cmp, gpu_probe_tool_override="nvidia-smi")
            before_json.write_text(json.dumps(b_aud, indent=2, ensure_ascii=True), encoding="utf-8", newline="\n")
            before_utf16 = self.tmp_root / "before_ps51_utf16.json"
            before_utf16.write_bytes(json.dumps(b_aud, indent=2, ensure_ascii=True).encode("utf-16"))

            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    hook_cli.main(
                        ["init", str(r_cmp), "--preset", "rust-cargo", "--ide", "claude-code", "--with-skills", "--no-hw-sync"]
                    ),
                    0,
                )
            # Enable health_gated gpu_train to verify post-init 6/10 recommendation does NOT ask for [slots.health_gated] again
            toml_p = r_cmp / ".conv_mesh.toml"
            toml_p.write_text(
                toml_p.read_text(encoding="utf-8").replace("slots = []", 'slots = ["gpu_train"]'),
                encoding="utf-8",
                newline="\n",
            )
            a_aud = audit_workspace(r_cmp, data_dir=d_cmp, gpu_probe_tool_override="nvidia-smi")
            self.assertTrue(a_aud["setup_complete"])
            gpu_recs = [r for r in a_aud["recommendations"] if "CONV_MESH_GPU_PROBE" in r]
            self.assertTrue(gpu_recs)
            self.assertNotIn("Enable both", gpu_recs[0])
            md_after = format_audit_markdown(a_aud, explain=True)
            self.assertIn("Setup status: Initialized", md_after)
            self.assertIn("Optional Upgrades", md_after)
            self.assertIn("What It Protects", md_after)
            self.assertIn("Key Terms (Beginner Guide)", md_after)

            cmp_obj = compare_workspace_audits(b_aud, a_aud)
            self.assertEqual(sum(int(r["delta"]) for r in cmp_obj["check_deltas"]), cmp_obj["score_delta"])
            self.assertIn("TOTAL:", format_audit_comparison(cmp_obj, fmt="text"))

            # CLI --out and --compare on UTF-8 and PowerShell UTF-16LE BOM files
            out_saved = self.tmp_root / "saved_after.json"
            for baseline_p in (before_json, before_utf16):
                cb = io.StringIO()
                with redirect_stdout(cb):
                    rc_c = hook_cli.main(
                        [
                            "audit",
                            str(r_cmp),
                            "--data-dir",
                            str(d_cmp),
                            "--out",
                            str(out_saved),
                            "--compare",
                            str(baseline_p),
                            "--markdown",
                            "--explain",
                        ]
                    )
                self.assertEqual(rc_c, 0, cb.getvalue())
                self.assertIn("Pre-Test vs. Post-Test Readiness", cb.getvalue())
                self.assertTrue(out_saved.is_file())

        # 6. Adversarial remediations: run_demo env isolation, --out/--compare same-path safety, and NaN/bad-type rejection
        polluted_env = {
            "CONV_MESH_GPU_PROBE": "auto",
            "CONV_MESH_TRANSPORT": "nats",
            "CONV_MESH_METRICS_PROFILE": "full",
            "CONV_MESH_ENABLE_SYMBOL_ADVISORY": "1",
        }
        with mock.patch.dict(os.environ, polluted_env, clear=False):
            pbuf = io.StringIO()
            with redirect_stdout(pbuf):
                self.assertEqual(demo_mod.main(["--verify", "--json"]), 0, pbuf.getvalue())
            p_rep = json.loads(pbuf.getvalue())
            self.assertEqual(p_rep["beat1_audit"]["score"], 47)
            self.assertEqual(p_rep["beat1_audit"]["score_after"], 93)
            self.assertTrue(p_rep["svg_verified"])
            for k, v in polluted_env.items():
                self.assertEqual(os.environ.get(k), v)

        same_p = self.tmp_root / "same_before_after.json"
        same_p.write_text(
            json.dumps(
                {
                    "score": 10,
                    "max_score": 100,
                    "grade": "D",
                    "checks": [{"id": "git_worktree_readiness", "score": 0, "max_score": 15}],
                },
                ensure_ascii=True,
            ),
            encoding="utf-8",
            newline="\n",
        )
        sbuf = io.StringIO()
        with redirect_stdout(sbuf):
            self.assertEqual(
                hook_cli.main(["audit", str(r_cmp), "--data-dir", str(d_cmp), "--out", str(same_p), "--compare", str(same_p), "--json"]),
                0,
            )
        same_cmp = json.loads(sbuf.getvalue())
        self.assertEqual(same_cmp["score_before"], 10)
        self.assertGreater(same_cmp["score_after"], 10)
        self.assertEqual(json.loads(same_p.read_text(encoding="utf-8"))["score"], same_cmp["score_after"])

        for fname, raw_bad in (
            ("nan_baseline.json", '{"score": NaN, "checks": [{"id": "git_worktree_readiness", "score": NaN, "max_score": 15}]}'),
            ("bad_type_baseline.json", '{"score": "oops", "checks": [{"id": "git_worktree_readiness", "score": "oops", "max_score": 15}]}'),
        ):
            bp = self.tmp_root / fname
            bp.write_text(raw_bad, encoding="utf-8", newline="\n")
            ebuf = io.StringIO()
            with redirect_stdout(ebuf):
                rc_err = hook_cli.main(["audit", str(r_cmp), "--data-dir", str(d_cmp), "--compare", str(bp)])
            self.assertEqual(rc_err, 2)
            self.assertFalse(json.loads(ebuf.getvalue())["ok"])


if __name__ == "__main__":
    unittest.main()
