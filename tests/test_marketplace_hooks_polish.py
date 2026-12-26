"""Unit tests for marketplace hooks, wire protocol, and read-only path polish."""

from __future__ import annotations

import ast
import gc
import io
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock

PKG_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PKG_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

_NO_WINDOW = int(getattr(subprocess, "CREATE_NO_WINDOW", 0)) if sys.platform == "win32" else 0


def _rmtree_safe(path: Path) -> None:
    if not path.exists():
        return
    gc.collect()

    def _on_err(func: Any, p: str, _exc: Any) -> None:
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            func(p)
        except OSError:
            pass

    for _ in range(6):
        try:
            if sys.version_info >= (3, 12):
                shutil.rmtree(path, onexc=_on_err)
            else:
                shutil.rmtree(path, onerror=_on_err)
            return
        except OSError:
            gc.collect()
            time.sleep(0.03)
    shutil.rmtree(path, ignore_errors=True)


def _make_isolated_dir(prefix: str) -> Path:
    repo_root = PKG_ROOT.parents[1] if len(PKG_ROOT.parents) >= 2 else PKG_ROOT
    shm_root = repo_root / "scratch" / "shm"
    if shm_root.is_dir():
        return Path(tempfile.mkdtemp(prefix=f"cm_unit_test_{prefix}_", dir=str(shm_root)))
    return Path(tempfile.mkdtemp(prefix=f"cm_mkt_{prefix}_"))


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess:
    kw: Dict[str, Any] = {"cwd": str(cwd), "capture_output": True, "text": True, "check": False}
    if _NO_WINDOW:
        kw["creationflags"] = _NO_WINDOW
    return subprocess.run(["git", *args], **kw)


def _init_git_repo(repo: Path) -> Path:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "ci@localhost")
    _git(repo, "config", "user.name", "Marketplace Polish CI")
    (repo / "Cargo.lock").write_text("version = 3\n", encoding="utf-8", newline="\n")
    (repo / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8", newline="\n")
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8", newline="\n")
    (repo / "other.py").write_text("OTHER = 2\n", encoding="utf-8", newline="\n")
    _git(repo, "add", ".")
    _git(repo, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init")
    return repo


class TestMarketplaceHooksPolish(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_root = _make_isolated_dir("mkt_polish")
        self.addCleanup(_rmtree_safe, self.tmp_root)
        self.data_dir = self.tmp_root / "plugin_data"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._saved_env = os.environ.copy()
        self._saved_cwd = os.getcwd()
        os.environ["PLUGIN_DATA"] = str(self.data_dir)
        os.environ["CONV_MESH_DATA_DIR"] = str(self.data_dir)
        for key in (
            "PLUGIN_ROOT",
            "CONV_MESH_PROJECT_ROOT",
            "CONV_MESH_DB_PATH",
            "CONV_MESH_WORKTREE_ROOT",
            "CONV_MESH_WIRE_SCHEMA",
            "CONV_MESH_HOOK_ERROR_MODE",
            "CONV_MESH_ENABLE_ACTIVE_WAKEUP",
            "CONV_MESH_ENABLE_LEASE_MESH",
            "CONV_MESH_ENABLE_SYMBOL_ADVISORY",
            "CONV_MESH_HOOK_EMIT_ADDITIONAL_CONTEXT",
            "CONV_MESH_METRICS_PROFILE",
            "CONV_MESH_DIAG_CAPTURE",
        ):
            os.environ.pop(key, None)

    def tearDown(self) -> None:
        os.chdir(self._saved_cwd)
        os.environ.clear()
        os.environ.update(self._saved_env)

    def test_01_plugin_root_guard_paths_and_hooks_noop(self) -> None:
        from conv_mesh.hooks.posttool import handle_post_tool_use, handle_stop
        from conv_mesh.hooks.pretool import evaluate_payload, handle_pre_invocation
        from conv_mesh.paths import (
            is_plugin_root_path,
            resolve_workspace_root,
            resolve_workspace_root_optional,
        )

        plugin_dir = self.tmp_root / "plugin_install"
        (plugin_dir / "scripts").mkdir(parents=True, exist_ok=True)
        sibling_dir = self.tmp_root / "plugin_install_extra"
        sibling_dir.mkdir(parents=True, exist_ok=True)
        repo_dir = _init_git_repo(self.tmp_root / "real_repo")

        # Unset PLUGIN_ROOT returns False
        self.assertFalse(is_plugin_root_path(plugin_dir))

        with mock.patch.dict(os.environ, {"PLUGIN_ROOT": str(plugin_dir)}, clear=False):
            self.assertTrue(is_plugin_root_path(plugin_dir))
            self.assertTrue(is_plugin_root_path(plugin_dir / "scripts"))
            self.assertFalse(is_plugin_root_path(sibling_dir))
            self.assertFalse(is_plugin_root_path(repo_dir))
            if sys.platform == "win32":
                self.assertTrue(is_plugin_root_path(Path(str(plugin_dir).upper())))

            os.chdir(plugin_dir)
            self.assertIsNone(resolve_workspace_root_optional())
            self.assertEqual(resolve_workspace_root(), plugin_dir.resolve())
            self.assertEqual(
                resolve_workspace_root_optional(workspace_paths=[str(repo_dir)]),
                repo_dir.resolve(),
            )

            # Hooks must no-op without probing or creating any DB when cwd or cwd_hint is PLUGIN_ROOT
            with mock.patch("sqlite3.connect", side_effect=AssertionError("DB must not be opened")):
                res_pre = evaluate_payload(
                    {
                        "conversationId": "cid-plugin",
                        "toolCall": {"name": "run_command", "args": {"CommandLine": "echo hi"}},
                    }
                )
                self.assertEqual(res_pre, {"decision": "allow"})

                res_pre_hint = evaluate_payload(
                    {
                        "conversationId": "cid-plugin",
                        "cwd": str(plugin_dir),
                        "toolCall": {"name": "edit_file", "args": {"Path": str(plugin_dir / "scripts" / "x.py")}},
                    }
                )
                self.assertEqual(res_pre_hint, {"decision": "allow"})

                res_post = handle_post_tool_use(
                    {
                        "conversationId": "cid-plugin",
                        "cwd": str(plugin_dir),
                        "toolCall": {"name": "run_command", "args": {"CommandLine": "echo hi"}},
                    }
                )
                self.assertEqual(res_post, {})

                res_inv = handle_pre_invocation({"hookEventName": "PreInvocation", "conversationId": "cid-plugin"})
                self.assertEqual(res_inv, {})

                res_stop = handle_stop({"hookEventName": "Stop", "conversationId": "cid-plugin"})
                self.assertEqual(res_stop, {})

            self.assertFalse((plugin_dir / ".git").exists())
            self.assertEqual(list(self.data_dir.rglob("*.db")), [])

    def test_02_readonly_git_dir_db_fallback_and_reparse_preservation(self) -> None:
        from conv_mesh.paths import plugin_data_dir, resolve_db_path, resolve_git_common_dir

        repo = _init_git_repo(self.tmp_root / "ro_git_repo")
        info = resolve_git_common_dir(repo)
        self.assertTrue(info.is_git_repo)
        self.assertIsNotNone(info.git_common_dir)
        expected_git_db = (repo / ".git" / "conv-mesh" / "mesh.db").resolve()
        expected_fallback = (plugin_data_dir() / "workspaces" / info.repo_hash[:16] / "mesh.db").resolve()

        # Writable .git resolves under .git/conv-mesh/mesh.db without leaving probe dirs behind
        self.assertEqual(resolve_db_path(repo, ensure_exclude=False), expected_git_db)
        leftovers = [p.name for p in (repo / ".git").iterdir() if p.name.startswith(".cm_")]
        self.assertEqual(leftovers, [])

        # Case A: .git cannot create conv-mesh directory (PermissionError on mkdir) -> fallback
        with mock.patch.object(Path, "mkdir", side_effect=PermissionError("read-only .git")):
            fb_a = resolve_db_path(repo, ensure_exclude=True)
        self.assertEqual(fb_a, expected_fallback)

        # Case B: .git/conv-mesh exists as a directory but cannot create probe files -> fallback
        cm_dir = repo / ".git" / "conv-mesh"
        cm_dir.mkdir(parents=True, exist_ok=True)
        with mock.patch("os.open", side_effect=PermissionError("read-only conv-mesh")):
            fb_b = resolve_db_path(repo, ensure_exclude=False)
        self.assertEqual(fb_b, expected_fallback)

        # Case C: .git/conv-mesh/mesh.db exists and is read-only -> fallback
        ro_db = cm_dir / "mesh.db"
        ro_db.write_bytes(b"")
        os.chmod(ro_db, stat.S_IREAD)
        try:
            fb_c = resolve_db_path(repo, ensure_exclude=False)
            self.assertEqual(fb_c, expected_fallback)
        finally:
            os.chmod(ro_db, stat.S_IWRITE | stat.S_IREAD)
            ro_db.unlink()

        # Case D: .git/conv-mesh blocked by a regular file -> fallback
        cm_dir.rmdir()
        cm_dir.write_text("blocker\n", encoding="utf-8", newline="\n")
        try:
            fb_d = resolve_db_path(repo, ensure_exclude=False)
            self.assertEqual(fb_d, expected_fallback)
        finally:
            cm_dir.unlink()

        # Reparse/symlink rejection on .git/conv-mesh/mesh.db stays intact
        sym_repo = _init_git_repo(self.tmp_root / "sym_guard_repo")
        outside = self.tmp_root / "outside_target.db"
        outside.write_bytes(b"")
        (sym_repo / ".git" / "conv-mesh").mkdir(parents=True, exist_ok=True)
        try:
            os.symlink(str(outside), str(sym_repo / ".git" / "conv-mesh" / "mesh.db"))
        except (OSError, NotImplementedError):
            return
        sym_info = resolve_git_common_dir(sym_repo)
        self.assertFalse(sym_info.is_git_repo)
        self.assertEqual(sym_info.validation_error, "REPARSE_CONV_MESH_DIR_REJECTED")

    def test_03_cmd_pretool_error_handling_allow_default_vs_ask_mode(self) -> None:
        from conv_mesh.hooks.cli import main as cli_main

        # Default mode: malformed JSON -> stderr log + clean allow
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with (
            mock.patch("sys.stdin", io.StringIO("{not valid json")),
            redirect_stdout(out_buf),
            redirect_stderr(err_buf),
        ):
            rc = cli_main(["pretool"])
        self.assertEqual(rc, 0)
        self.assertIn("[CONV_MESH PRETOOL ERROR]", err_buf.getvalue())
        self.assertEqual(json.loads(out_buf.getvalue()).get("decision"), "allow")

        # Default mode: runtime exception with native payload -> clean allow
        ag_in = json.dumps(
            {"conversationId": "c1", "toolCall": {"name": "run_command", "args": {"CommandLine": "echo 1"}}},
            allow_nan=False,
        )
        out_ag = io.StringIO()
        err_ag = io.StringIO()
        with (
            mock.patch("sys.stdin", io.StringIO(ag_in)),
            mock.patch("conv_mesh.hooks.pretool.evaluate_payload", side_effect=OSError("disk hiccup")),
            redirect_stdout(out_ag),
            redirect_stderr(err_ag),
        ):
            rc = cli_main(["pretool"])
        self.assertEqual(rc, 0)
        self.assertIn("[CONV_MESH PRETOOL ERROR] disk hiccup", err_ag.getvalue())
        self.assertEqual(json.loads(out_ag.getvalue()).get("decision"), "allow")

        # Explicit CONV_MESH_HOOK_ERROR_MODE=ask preserves ask behavior
        out_ask = io.StringIO()
        err_ask = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"CONV_MESH_HOOK_ERROR_MODE": "ask"}, clear=False),
            mock.patch("sys.stdin", io.StringIO(ag_in)),
            mock.patch("conv_mesh.hooks.pretool.evaluate_payload", side_effect=RuntimeError("boom")),
            redirect_stdout(out_ask),
            redirect_stderr(err_ask),
        ):
            rc = cli_main(["pretool"])
        self.assertEqual(rc, 0)
        self.assertIn("[CONV_MESH PRETOOL ERROR] boom", err_ask.getvalue())
        parsed_ask = json.loads(out_ask.getvalue())
        self.assertEqual(parsed_ask.get("decision"), "ask")
        self.assertIn("boom", str(parsed_ask.get("reason") or ""))

    def test_04_preinvocation_zero_byte_idle_and_unread_once_wakeup(self) -> None:
        from conv_mesh.hooks.cli import main as cli_main
        from conv_mesh.hooks.pretool import handle_pre_invocation
        from conv_mesh.hooks.wire_adapter import adapt_hook_output
        from conv_mesh.mailbox import ask_peer

        repo = _init_git_repo(self.tmp_root / "preinv_repo")
        db_path = repo / ".git" / "conv-mesh" / "mesh.db"

        # Idle repo (no .mailbox_open sidecar): zero SQLite opens, 0 bytes
        with mock.patch("sqlite3.connect", side_effect=AssertionError("SQLite opened on idle PreInvocation")):
            idle_res = handle_pre_invocation(
                {"hookEventName": "PreInvocation", "conversationId": "cid-target", "workspacePaths": [str(repo)]},
                project_root=repo,
                db_path=db_path,
            )
        self.assertEqual(idle_res, {})

        # Post an open ask for cid-target
        ask_res = ask_peer(
            "cid-sender",
            "cid-target",
            "Can we merge branch feat/a now?",
            subject="Merge timing",
            force=True,
            db_path=db_path,
            project_root=repo,
        )
        self.assertTrue(ask_res["ok"])
        self.assertTrue(Path(f"{db_path}.mailbox_open").is_file())

        # Active wakeup disabled -> immediate {} without consuming message
        off_res = handle_pre_invocation(
            {"hookEventName": "PreInvocation", "conversationId": "cid-target"},
            project_root=repo,
            db_path=db_path,
            active_wakeup_enabled=False,
        )
        self.assertEqual(off_res, {})

        # First active PreInvocation delivers unread hint once
        ag_payload = {
            "hookEventName": "PreInvocation",
            "conversationId": "cid-target",
            "workspacePaths": [str(repo)],
        }
        first_res = handle_pre_invocation(ag_payload, project_root=repo, db_path=db_path)
        hint = str(first_res.get("additionalContext") or "")
        self.assertIn("[MESH_MAILBOX_OPEN]", hint)
        self.assertIn("Merge timing", hint)

        # Adapt for native "antigravity" -> injectSteps.systemMessage.systemMessage
        ag_adapted = adapt_hook_output(ag_payload, first_res, hook_event="PreInvocation")
        self.assertEqual(
            ag_adapted,
            {"injectSteps": [{"systemMessage": {"systemMessage": hint}}]},
        )

        # Adapt for Agent Plugins 1.1.0 -> additional_context
        ap11_payload = {
            "hook_event_name": "PreInvocation",
            "session_id": "cid-target",
            "tool_profile": "default",
            "cwd": str(repo),
        }
        ap11_adapted = adapt_hook_output(ap11_payload, first_res, hook_event="PreInvocation")
        self.assertEqual(ap11_adapted, {"additional_context": hint})

        # Second call for same cid returns {} (unread-once)
        second_res = handle_pre_invocation(ag_payload, project_root=repo, db_path=db_path)
        self.assertEqual(second_res, {})
        self.assertEqual(adapt_hook_output(ag_payload, second_res, hook_event="PreInvocation"), {})

        # CLI preinvocation emits {} for idle native payload and empty stdout for idle 1.1.0 payload
        buf_ag = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"CONV_MESH_DB_PATH": str(db_path)}, clear=False),
            mock.patch("sys.stdin", io.StringIO(json.dumps(ag_payload, allow_nan=False))),
            redirect_stdout(buf_ag),
        ):
            self.assertEqual(cli_main(["preinvocation"]), 0)
        self.assertEqual(json.loads(buf_ag.getvalue()), {})

        buf_11 = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"CONV_MESH_DB_PATH": str(db_path)}, clear=False),
            mock.patch("sys.stdin", io.StringIO(json.dumps(ap11_payload, allow_nan=False))),
            redirect_stdout(buf_11),
        ):
            self.assertEqual(cli_main(["preinvocation"]), 0)
        self.assertEqual(buf_11.getvalue(), "")

        # CLI preinvocation fails open on malformed stdin
        buf_err_out = io.StringIO()
        buf_err = io.StringIO()
        with (
            mock.patch("sys.stdin", io.StringIO("{broken")),
            redirect_stdout(buf_err_out),
            redirect_stderr(buf_err),
        ):
            self.assertEqual(cli_main(["preinvocation"]), 0)
        self.assertIn("[CONV_MESH PREINVOCATION ERROR]", buf_err.getvalue())
        self.assertEqual(json.loads(buf_err_out.getvalue()), {})

    def test_05_stop_hook_cleans_hook_leases_preserves_explicit_mcp_and_live_runners(self) -> None:
        from conv_mesh.config import ConvMeshConfig
        from conv_mesh.hooks.cli import main as cli_main
        from conv_mesh.hooks.posttool import handle_stop
        from conv_mesh.sqlite_backend import SqliteLocalBackend

        repo = _init_git_repo(self.tmp_root / "stop_repo")
        db_missing = repo / ".git" / "conv-mesh" / "does_not_exist.db"

        # Fast path: missing DB returns {} without creating DB file
        res_empty = handle_stop(
            {"hookEventName": "Stop", "conversationId": "cid-a", "workspacePaths": [str(repo)]},
            project_root=repo,
            db_path=db_missing,
        )
        self.assertEqual(res_empty, {})
        self.assertFalse(db_missing.exists())

        # Seed mixed [hook], explicit MCP, live-runner, and peer leases
        db_path = repo / ".git" / "conv-mesh" / "mesh.db"
        cfg = ConvMeshConfig(node_id="n0")
        be = SqliteLocalBackend(db_path=db_path, project_root=repo, config=cfg)

        self.assertTrue(be.advisory_file_touch("app.py", "cid-a", intent_summary="[hook] edit_file", ttl_sec=60.0).allowed)
        self.assertTrue(be.advisory_file_touch("other.py", "cid-b", intent_summary="[hook] edit_file", ttl_sec=60.0).allowed)
        self.assertTrue(be.claim_manifest("Cargo.lock", "cid-a", intent_summary="[hook] edit_file", ttl_sec=120.0).allowed)
        self.assertTrue(
            be.claim_manifest("package-lock.json", "cid-a", intent_summary="explicit-mcp-dep-bump", ttl_sec=120.0).allowed
        )
        self.assertTrue(
            be.try_claim_slot("n0:hook_slot", "cid-a", mode="EXCLUSIVE", pid=0, intent_summary="[hook] pytest", ttl_sec=120.0).allowed
        )
        self.assertTrue(
            be.try_claim_slot("n0:mcp_slot", "cid-a", mode="EXCLUSIVE", pid=0, intent_summary="explicit-mcp-slot", ttl_sec=30.0).allowed
        )
        fake_live_pid = os.getpid() + 42424
        with mock.patch("conv_mesh.sqlite_backend.is_pid_alive", side_effect=lambda p: int(p) == fake_live_pid):
            self.assertTrue(
                be.try_claim_slot(
                    "n0:live_slot",
                    "cid-a",
                    mode="EXCLUSIVE",
                    pid=fake_live_pid,
                    intent_summary="[hook] bg-runner",
                    ttl_sec=120.0,
                ).allowed
            )

            stop_res = handle_stop(
                {"hookEventName": "Stop", "conversationId": "cid-a", "workspacePaths": [str(repo)]},
                project_root=repo,
                db_path=db_path,
                config=cfg,
            )
            self.assertEqual(stop_res, {})

            snap = be.status_snapshot()
            adv_paths = {(r["canonical_rel_path"], r["owner_cid"]) for r in snap.get("advisory_files") or ()}
            man_paths = {(r["canonical_rel_path"], r["owner_cid"]) for r in snap.get("manifests") or ()}
            held_slots = {
                s["slot_key"]: s for s in snap.get("slots") or () if str(s.get("health_state") or "") == "HELD"
            }

            self.assertNotIn(("app.py", "cid-a"), adv_paths)
            self.assertIn(("other.py", "cid-b"), adv_paths)
            cargo_key = "cargo.lock" if sys.platform == "win32" else "Cargo.lock"
            self.assertNotIn((cargo_key, "cid-a"), man_paths)
            self.assertIn(("package-lock.json", "cid-a"), man_paths)
            self.assertNotIn("n0:hook_slot", held_slots)
            self.assertIn("n0:mcp_slot", held_slots)
            self.assertIn("n0:live_slot", held_slots)

        # CLI stop emits {} for native host and empty stdout for Agent Plugins 1.1.0
        buf_ag = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"CONV_MESH_DB_PATH": str(db_path)}, clear=False),
            mock.patch(
                "sys.stdin",
                io.StringIO(json.dumps({"hookEventName": "Stop", "conversationId": "cid-nobody", "workspacePaths": [str(repo)]}, allow_nan=False)),
            ),
            redirect_stdout(buf_ag),
        ):
            self.assertEqual(cli_main(["stop"]), 0)
        self.assertEqual(json.loads(buf_ag.getvalue()), {})

        buf_11 = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"CONV_MESH_DB_PATH": str(db_path)}, clear=False),
            mock.patch(
                "sys.stdin",
                io.StringIO(
                    json.dumps(
                        {"hook_event_name": "Stop", "session_id": "cid-nobody", "continuation_active": False, "cwd": str(repo)},
                        allow_nan=False,
                    )
                ),
            ),
            redirect_stdout(buf_11),
        ):
            self.assertEqual(cli_main(["stop"]), 0)
        self.assertEqual(buf_11.getvalue(), "")

    def test_06_failed_edit_releases_hook_leases_and_preserves_explicit_mcp_lock(self) -> None:
        from conv_mesh.hooks.posttool import handle_post_tool_use
        from conv_mesh.hooks.pretool import evaluate_payload
        from conv_mesh.sqlite_backend import SqliteLocalBackend

        repo = _init_git_repo(self.tmp_root / "failed_edit_repo")
        db_path = repo / ".git" / "conv-mesh" / "mesh.db"
        be = SqliteLocalBackend(db_path=db_path, project_root=repo)

        # 1. Hook-acquired manifest edit on Cargo.lock -> fails -> lock released immediately
        pre_m = evaluate_payload(
            {
                "conversationId": "tab-a",
                "toolCall": {"name": "edit_file", "args": {"Path": str(repo / "Cargo.lock")}},
            },
            project_root=repo,
            db_path=db_path,
            active_wakeup_enabled=False,
        )
        self.assertEqual(pre_m.get("decision"), "allow")
        snap_before = be.status_snapshot()
        self.assertEqual(len(snap_before["manifests"]), 1)
        self.assertTrue(str(snap_before["manifests"][0]["intent_summary"]).startswith("[hook]"))

        # Failed edit signaled via Agent Plugins 1.1.0 tool_result.is_error
        handle_post_tool_use(
            {
                "hook_event_name": "PostToolUse",
                "session_id": "tab-a",
                "tool_name": "edit_file",
                "tool_input": {"file_path": str(repo / "Cargo.lock")},
                "tool_result": {"is_error": True},
            },
            project_root=repo,
            db_path=db_path,
        )
        self.assertEqual(be.status_snapshot()["manifests"], [])

        # Peer tab-b can now edit Cargo.lock immediately
        pre_b = evaluate_payload(
            {
                "conversationId": "tab-b",
                "toolCall": {"name": "edit_file", "args": {"Path": str(repo / "Cargo.lock")}},
            },
            project_root=repo,
            db_path=db_path,
            active_wakeup_enabled=False,
        )
        self.assertEqual(pre_b.get("decision"), "allow")
        # Release tab-b via error
        handle_post_tool_use(
            {
                "conversationId": "tab-b",
                "is_error": True,
                "toolCall": {"name": "edit_file", "args": {"Path": str(repo / "Cargo.lock")}},
            },
            project_root=repo,
            db_path=db_path,
        )
        self.assertEqual(be.status_snapshot()["manifests"], [])

        # 2. Hook-acquired advisory edit on app.py -> fails -> advisory lease released
        self.assertEqual(
            evaluate_payload(
                {
                    "conversationId": "tab-a",
                    "toolCall": {"name": "edit_file", "args": {"Path": str(repo / "app.py")}},
                },
                project_root=repo,
                db_path=db_path,
                active_wakeup_enabled=False,
            ).get("decision"),
            "allow",
        )
        self.assertEqual(len(be.status_snapshot()["advisory_files"]), 1)
        handle_post_tool_use(
            {
                "conversationId": "tab-a",
                "status": "error",
                "toolCall": {"name": "edit_file", "args": {"Path": str(repo / "app.py")}},
            },
            project_root=repo,
            db_path=db_path,
        )
        self.assertEqual(be.status_snapshot()["advisory_files"], [])

        # 3. Explicit MCP manifest claim -> hook edit fails -> explicit MCP lock PRESERVED
        self.assertTrue(be.claim_manifest("Cargo.lock", "tab-a", intent_summary="manual-mcp-lock", ttl_sec=120.0).allowed)
        self.assertEqual(
            evaluate_payload(
                {
                    "conversationId": "tab-a",
                    "toolCall": {"name": "edit_file", "args": {"Path": str(repo / "Cargo.lock")}},
                },
                project_root=repo,
                db_path=db_path,
                active_wakeup_enabled=False,
            ).get("decision"),
            "allow",
        )
        self.assertEqual(be.status_snapshot()["manifests"][0]["intent_summary"], "manual-mcp-lock")
        handle_post_tool_use(
            {
                "conversationId": "tab-a",
                "is_error": True,
                "toolCall": {"name": "edit_file", "args": {"Path": str(repo / "Cargo.lock")}},
            },
            project_root=repo,
            db_path=db_path,
        )
        snap_after = be.status_snapshot()
        self.assertEqual(len(snap_after["manifests"]), 1)
        self.assertEqual(snap_after["manifests"][0]["intent_summary"], "manual-mcp-lock")

    def test_07_plugin_aware_denial_recovery_hints(self) -> None:
        from conv_mesh.hooks.pretool import _append_denial_recovery_hint

        plugin_dir = self.tmp_root / "plugin_hints"
        plugin_dir.mkdir(parents=True, exist_ok=True)

        # Plugin-only environment (PLUGIN_ROOT set and conv-mesh-hook absent from PATH) -> MCP hints
        with (
            mock.patch.dict(os.environ, {"PLUGIN_ROOT": str(plugin_dir)}, clear=False),
            mock.patch("shutil.which", return_value=None),
        ):
            r_taint = _append_denial_recovery_hint(
                {"decision": "deny", "reason": "SLOT_TAINTED_RECOVERY: VRAM_LEAK"},
                slot_name="n0:gpu_train",
            )
            self.assertIn("mesh_claim_slot(slot_name='gpu_train', action='clear_taint')", r_taint["reason"])
            self.assertIn("mesh_open_panel", r_taint["reason"])
            self.assertNotIn("conv-mesh-hook", r_taint["reason"])

            r_slot = _append_denial_recovery_hint(
                {"decision": "deny", "reason": "COMPUTE_SLOT_BUSY: held by peer"},
                slot_name="gpu_train",
            )
            self.assertIn("mesh_status", r_slot["reason"])
            self.assertIn("mesh_wait_slot(slot_name='gpu_train')", r_slot["reason"])
            self.assertNotIn("conv-mesh-hook", r_slot["reason"])

            r_man = _append_denial_recovery_hint(
                {"decision": "deny", "reason": "HARD_EXCLUSIVE_LEASE_CONFLICT: locked"},
                manifest_rel="Cargo.lock",
            )
            self.assertIn("mesh_status", r_man["reason"])
            self.assertIn("mesh_open_panel", r_man["reason"])
            self.assertIn("Cargo.lock", r_man["reason"])
            self.assertNotIn("conv-mesh-hook", r_man["reason"])

        # CLI-present environment preserves exact existing CLI hint strings
        with (
            mock.patch.dict(os.environ, {"PLUGIN_ROOT": ""}, clear=False),
            mock.patch("shutil.which", return_value="/usr/local/bin/conv-mesh-hook"),
        ):
            r_cli = _append_denial_recovery_hint(
                {"decision": "deny", "reason": "SLOT_TAINTED_RECOVERY: VRAM_LEAK"},
                slot_name="n0:gpu_train",
            )
            self.assertIn("conv-mesh-hook clear-taint gpu_train .", r_cli["reason"])

    def test_08_agent_plugins_1_1_wire_adapter_installer_and_audit_check5(self) -> None:
        from conv_mesh.hooks.cli import main as cli_main
        from conv_mesh.hooks.ide_installers import apply_ide_configs
        from conv_mesh.hooks.wire_adapter import (
            _normalize_event_name,
            adapt_hook_output,
            detect_host_schema,
            should_emit_empty_stdout,
        )
        from conv_mesh.workspace_audit import audit_workspace

        # Schema detection for Agent Plugins 1.1.0
        self.assertEqual(detect_host_schema({"tool_profile": "default", "tool_name": "edit_file"}), "agent_plugins_1_1")
        self.assertEqual(
            detect_host_schema({"hook_event_name": "Stop", "continuation_active": False}),
            "agent_plugins_1_1",
        )
        self.assertEqual(
            detect_host_schema({"hook_event_name": "PostToolUse", "tool_name": "edit_file", "tool_result": {"ok": True}}),
            "agent_plugins_1_1",
        )
        for env_val in ("agent_plugins_1_1", "agent-plugins-1.1", "portable_1_1"):
            with mock.patch.dict(os.environ, {"CONV_MESH_WIRE_SCHEMA": env_val}, clear=False):
                self.assertEqual(detect_host_schema({}), "agent_plugins_1_1")

        # Existing detections remain intact
        self.assertEqual(detect_host_schema({"hookEventName": "PreToolUse", "conversationId": "c1"}), "antigravity")
        self.assertEqual(detect_host_schema({"hook_event_name": "PostToolUse", "tool_response": {}}), "claude_code")
        self.assertEqual(detect_host_schema({"hook_event_name": "BeforeTool"}), "gemini_cli")
        self.assertEqual(detect_host_schema({"composer_id": "cur-1"}), "cursor")
        self.assertEqual(detect_host_schema({"codex_session_id": "cx-1"}), "codex")
        self.assertEqual(detect_host_schema({"goose_session_id": "g-1"}), "goose")
        self.assertEqual(detect_host_schema({"vscode_session_id": "v-1"}), "vscode")
        self.assertEqual(detect_host_schema({}), "generic")

        # Event normalization
        self.assertEqual(_normalize_event_name("PreInvocation", "PreToolUse"), "PreInvocation")
        self.assertEqual(_normalize_event_name("pre-invocation", "PreToolUse"), "PreInvocation")
        self.assertEqual(_normalize_event_name("UserPromptSubmit", "PreToolUse"), "UserPromptSubmit")
        self.assertEqual(_normalize_event_name("SessionStart", "PreToolUse"), "SessionStart")
        self.assertEqual(_normalize_event_name("Stop", "PreToolUse"), "Stop")

        # Adapt outputs for Agent Plugins 1.1.0 & native host
        ap_pre = {"tool_profile": "default", "hook_event_name": "PreToolUse", "tool_name": "edit_file"}
        self.assertEqual(adapt_hook_output(ap_pre, {"decision": "allow"}, hook_event="PreToolUse"), {"decision": "allow"})
        self.assertEqual(
            adapt_hook_output(ap_pre, {"decision": "deny", "reason": "LOCKED"}, hook_event="PreToolUse"),
            {"decision": "deny", "reason": "LOCKED"},
        )

        ap_post = {"hook_event_name": "PostToolUse", "tool_name": "edit_file", "tool_result": {"ok": True}}
        self.assertEqual(adapt_hook_output(ap_post, {}, hook_event="PostToolUse"), {})
        self.assertTrue(should_emit_empty_stdout(ap_post, {}, hook_event="PostToolUse"))
        self.assertEqual(
            adapt_hook_output(ap_post, {"additionalContext": "note"}, hook_event="PostToolUse"),
            {"additional_context": "note"},
        )
        self.assertFalse(should_emit_empty_stdout(ap_post, {"additional_context": "note"}, hook_event="PostToolUse"))

        ag_stop = {"hookEventName": "Stop", "conversationId": "c1"}
        ap_stop = {"hook_event_name": "Stop", "continuation_active": False}
        self.assertEqual(adapt_hook_output(ag_stop, {}, hook_event="Stop"), {})
        self.assertFalse(should_emit_empty_stdout(ag_stop, {}, hook_event="Stop"))
        self.assertEqual(adapt_hook_output(ap_stop, {}, hook_event="Stop"), {})
        self.assertTrue(should_emit_empty_stdout(ap_stop, {}, hook_event="Stop"))
        self.assertEqual(
            adapt_hook_output(ag_stop, {"decision": "continue", "reason": "keep going"}, hook_event="Stop"),
            {"decision": "continue", "reason": "keep going"},
        )
        self.assertEqual(
            adapt_hook_output(ap_stop, {"decision": "continue", "reason": "keep going"}, hook_event="Stop"),
            {"decision": "continue", "reason": "keep going"},
        )

        # CLI posttool emits empty stdout on idle 1.1.0 payload
        repo = _init_git_repo(self.tmp_root / "wire_cli_repo")
        post_11_payload = {
            "hook_event_name": "PostToolUse",
            "session_id": "s1",
            "tool_name": "read_file",
            "tool_result": {"ok": True},
            "cwd": str(repo),
        }
        buf_post = io.StringIO()
        with (
            mock.patch("sys.stdin", io.StringIO(json.dumps(post_11_payload, allow_nan=False))),
            redirect_stdout(buf_post),
        ):
            self.assertEqual(cli_main(["posttool"]), 0)
        self.assertEqual(buf_post.getvalue(), "")

        # Installer: tight matcher + flat PreInvocation/Stop arrays for "antigravity"
        apply_ide_configs(repo, "antigravity")
        h_doc = json.loads((repo / ".agents" / "hooks.json").read_text(encoding="utf-8"))
        cm = h_doc["conv-mesh"]
        expected_matcher = "run_command|edit_file|write_file|replace_file_content|multi_replace_file_content|write_to_file"
        self.assertEqual(cm["PreToolUse"][0]["matcher"], expected_matcher)
        self.assertEqual(cm["PostToolUse"][0]["matcher"], expected_matcher)
        self.assertEqual(cm["PreInvocation"], [{"type": "command", "command": "conv-mesh-hook preinvocation"}])
        self.assertEqual(cm["Stop"], [{"type": "command", "command": "conv-mesh-hook stop"}])

        # Workspace audit Check 5 recognizes ./scripts/run_hook.py, ./scripts/launch.mjs, and ./hooks/run_hook.py
        for idx, hook_cmd in enumerate(
            (
                "python -I -S -O ./scripts/run_hook.py pretool",
                "node ./scripts/launch.mjs pretool",
                "python -I -S -O ./hooks/run_hook.py pretool",
            )
        ):
            r_aud = _init_git_repo(self.tmp_root / f"audit_fast_{idx}")
            (r_aud / ".agents").mkdir(parents=True, exist_ok=True)
            (r_aud / ".agents" / "hooks.json").write_text(
                json.dumps(
                    {
                        "conv-mesh": {
                            "PreToolUse": [
                                {"matcher": expected_matcher, "hooks": [{"type": "command", "command": hook_cmd}]}
                            ]
                        }
                    },
                    allow_nan=False,
                ),
                encoding="utf-8",
                newline="\n",
            )
            rep = audit_workspace(r_aud, data_dir=self.data_dir, gpu_probe_tool_override="")
            c5 = next(c for c in rep["checks"] if c["id"] == "hook_startup_profile")
            self.assertEqual(c5["score"], 10, f"Check 5 did not score 10/10 for {hook_cmd}: {c5}")
            self.assertEqual(c5["status"], "pass")

    def test_09_zero_import_fastpath_hygiene_and_stdlib_ascii_audit(self) -> None:
        repo = _init_git_repo(self.tmp_root / "hygiene_repo")
        db_path = self.tmp_root / "hygiene.db"
        probe = (
            "import sys\n"
            f"sys.path.insert(0, {str(SRC_DIR)!r})\n"
            "from conv_mesh.hooks.pretool import evaluate_payload, handle_pre_invocation\n"
            "from conv_mesh.hooks.posttool import handle_stop\n"
            f"r1 = evaluate_payload({{'tool_name': 'read_file', 'tool_input': {{'path': 'a.py'}}, 'cwd': {str(repo)!r}}}, project_root={str(repo)!r}, db_path={str(db_path)!r}, active_wakeup_enabled=False)\n"
            f"r2 = handle_pre_invocation({{'hookEventName': 'PreInvocation', 'conversationId': 'c1', 'workspacePaths': [{str(repo)!r}]}}, project_root={str(repo)!r}, db_path={str(db_path)!r})\n"
            f"r3 = handle_stop({{'hookEventName': 'Stop', 'conversationId': 'c1', 'workspacePaths': [{str(repo)!r}]}}, project_root={str(repo)!r}, db_path={str(db_path)!r})\n"
            "assert r1 == {'decision': 'allow'}, r1\n"
            "assert r2 == {}, r2\n"
            "assert r3 == {}, r3\n"
            "forbidden = ('ast', 'conv_mesh.diag', 'conv_mesh.metrics', 'conv_mesh.hooks.symbol_advisory', 'shutil')\n"
            "leaked = [m for m in forbidden if m in sys.modules]\n"
            "assert not leaked, f'LEAKED:{leaked}'\n"
            "print('POLISH_FASTPATH_CLEAN')\n"
        )
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith("CONV_MESH_")}
        clean_env["PLUGIN_DATA"] = str(self.data_dir)
        proc = subprocess.run(
            [sys.executable, "-I", "-S", "-O", "-c", probe],
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=clean_env,
            timeout=15,
            check=False,
            creationflags=_NO_WINDOW,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("POLISH_FASTPATH_CLEAN", proc.stdout)

        # Verify ASCII, LF-only, stdlib-only, and allow_nan=False across all edited modules and this test file
        checked_files = (
            SRC_DIR / "conv_mesh" / "paths.py",
            SRC_DIR / "conv_mesh" / "hooks" / "wire_adapter.py",
            SRC_DIR / "conv_mesh" / "hooks" / "pretool.py",
            SRC_DIR / "conv_mesh" / "hooks" / "posttool.py",
            SRC_DIR / "conv_mesh" / "hooks" / "cli.py",
            SRC_DIR / "conv_mesh" / "hooks" / "ide_installers.py",
            SRC_DIR / "conv_mesh" / "workspace_audit.py",
            Path(__file__).resolve(),
        )
        stdlib_names = set(getattr(sys, "stdlib_module_names", ())) | {"_sqlite3"}
        for fpath in checked_files:
            raw = fpath.read_bytes()
            self.assertNotIn(b"\r", raw, f"CR byte in {fpath.name}")
            bad_bytes = [b for b in raw if b not in (0x09, 0x0A) and not (0x20 <= b <= 0x7E)]
            self.assertEqual(bad_bytes, [], f"Non-ASCII bytes in {fpath.name}: {bad_bytes[:5]}")
            text = raw.decode("ascii")
            tree = ast.parse(text, filename=str(fpath))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertTrue(top == "conv_mesh" or top in stdlib_names, f"Non-stdlib {alias.name} in {fpath.name}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    self.assertTrue(top == "conv_mesh" or top in stdlib_names, f"Non-stdlib {node.module} in {fpath.name}")
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if (
                        isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "json"
                        and node.func.attr in ("dumps", "dump")
                    ):
                        kw = [k for k in node.keywords if k.arg == "allow_nan"]
                        self.assertTrue(
                            kw and isinstance(kw[0].value, ast.Constant) and kw[0].value.value is False,
                            f"Missing allow_nan=False in {fpath.name}:{node.lineno}",
                        )

    def test_10_linked_worktree_subdir_worktree_id_parity(self) -> None:
        from conv_mesh.hooks.posttool import handle_post_tool_use
        from conv_mesh.hooks.pretool import _fast_worktree_id, evaluate_payload
        from conv_mesh.paths import resolve_git_common_dir
        from conv_mesh.sqlite_backend import SqliteLocalBackend

        repo = _init_git_repo(self.tmp_root / "wt_sub_main")
        wt_dir = self.tmp_root / "wt_sub_linked"
        _git(repo, "worktree", "add", "-b", "feat-sub-parity", str(wt_dir), "main")
        pkg_sub = wt_dir / "packages" / "svc"
        pkg_sub.mkdir(parents=True, exist_ok=True)
        target = pkg_sub / "created.py"
        db_path = repo / ".git" / "conv-mesh" / "mesh.db"

        expected_wt_id = resolve_git_common_dir(pkg_sub).worktree_id
        self.assertTrue(expected_wt_id.startswith("wt:"))
        self.assertEqual(_fast_worktree_id(pkg_sub), expected_wt_id)

        res_pre = evaluate_payload(
            {
                "conversationId": "tab-wt-sub",
                "toolCall": {"name": "write_file", "args": {"Path": str(target)}},
            },
            project_root=pkg_sub,
            db_path=db_path,
            active_wakeup_enabled=False,
        )
        self.assertEqual(res_pre.get("decision"), "allow")
        target.write_text("X = 42\n", encoding="utf-8", newline="\n")
        handle_post_tool_use(
            {
                "conversationId": "tab-wt-sub",
                "toolCall": {"name": "write_file", "args": {"Path": str(target)}},
            },
            project_root=pkg_sub,
            db_path=db_path,
        )
        be = SqliteLocalBackend(db_path=db_path, project_root=pkg_sub)
        snap = be.status_snapshot()
        adv = [r for r in snap["advisory_files"] if r["canonical_rel_path"] == "created.py"]
        self.assertEqual(len(adv), 1)
        self.assertTrue(adv[0]["file_sha256"])

    def test_11_mcp_tools_titles_and_annotations(self) -> None:
        from conv_mesh.mcp.server import (
            TOOLS,
            McpSession,
            _handle_app_snapshot,
            _handle_open_panel,
            _handle_poll_inbox,
            process_jsonrpc_message,
        )

        self.assertEqual(len(TOOLS), 11)
        by_name = {t["name"]: t for t in TOOLS}
        expected_read_only = {"mesh_poll_inbox", "mesh_open_panel", "mesh_app_snapshot"}
        expected_destructive = {"mesh_worktree", "mesh_app_action"}
        expected_idempotent = {
            "mesh_answer_peer",
            "mesh_poll_inbox",
            "mesh_status",
            "mesh_open_panel",
            "mesh_app_snapshot",
        }
        for name, tool in by_name.items():
            title = tool.get("title")
            self.assertIsInstance(title, str, f"Missing title on {name}")
            self.assertTrue(bool(title and title.strip()), f"Empty title on {name}")
            ann = tool.get("annotations")
            self.assertIsInstance(ann, dict, f"Missing annotations on {name}")
            self.assertEqual(ann.get("title"), title, f"Annotation title mismatch on {name}")
            self.assertIs(ann.get("openWorldHint"), False, f"openWorldHint must be False on {name}")
            self.assertIsInstance(ann.get("readOnlyHint"), bool, f"readOnlyHint not bool on {name}")
            self.assertIsInstance(ann.get("destructiveHint"), bool, f"destructiveHint not bool on {name}")
            self.assertIsInstance(ann.get("idempotentHint"), bool, f"idempotentHint not bool on {name}")
            self.assertIs(ann["readOnlyHint"], name in expected_read_only, f"readOnlyHint mismatch on {name}")
            self.assertIs(ann["destructiveHint"], name in expected_destructive, f"destructiveHint mismatch on {name}")
            self.assertIs(ann["idempotentHint"], name in expected_idempotent, f"idempotentHint mismatch on {name}")

        resp = process_jsonrpc_message({"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {}})
        listed = (resp or {}).get("result", {}).get("tools", [])
        self.assertEqual(len(listed), 11)
        for item in listed:
            self.assertTrue(isinstance(item.get("title"), str) and item["title"].strip())
            self.assertIs(item.get("annotations", {}).get("openWorldHint"), False)

        # Verify all readOnlyHint=True tools leave .git/info/exclude and mesh.db untouched on a fresh repo
        fresh_ro_repo = _init_git_repo(self.tmp_root / "mcp_readonly_repo")
        exclude_p = fresh_ro_repo / ".git" / "info" / "exclude"
        exclude_before = exclude_p.read_bytes() if exclude_p.is_file() else None
        sess = McpSession()
        for fn in (_handle_poll_inbox, _handle_open_panel, _handle_app_snapshot):
            res_payload, is_err = fn(sess, {"project_root": str(fresh_ro_repo), "cid": "ro-check"})
            self.assertFalse(is_err, f"{fn.__name__} returned error: {res_payload}")
            self.assertTrue(res_payload.get("ok"), f"{fn.__name__} ok=False: {res_payload}")
        exclude_after = exclude_p.read_bytes() if exclude_p.is_file() else None
        self.assertEqual(exclude_before, exclude_after, "readOnlyHint=True tool mutated .git/info/exclude")
        self.assertFalse((fresh_ro_repo / ".git" / "conv-mesh" / "mesh.db").exists())

    def test_12_launch_mjs_direct_python_cache_and_posttool_zero_spawn(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node executable not on PATH")

        from conv_mesh.sqlite_backend import SqliteLocalBackend

        bundle_dir = PKG_ROOT / "plugin_bundle"
        launch_mjs = bundle_dir / "scripts" / "launch.mjs"
        self.assertTrue(launch_mjs.is_file())

        def _base_env(data_dir: Path) -> Dict[str, str]:
            env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith("CONV_MESH_") and k != "PYTHONPATH"
            }
            env["PLUGIN_ROOT"] = str(bundle_dir)
            env["PLUGIN_DATA"] = str(data_dir)
            return env

        # 1. Candidate discovery caches direct Python executable (not ["py", "-3"])
        repo_direct = _init_git_repo(self.tmp_root / "launch_direct_repo")
        data_direct = self.tmp_root / "launch_direct_data"
        data_direct.mkdir(parents=True, exist_ok=True)
        pre_proc = subprocess.run(
            [node_bin, str(launch_mjs), "pretool"],
            cwd=str(bundle_dir),
            env=_base_env(data_direct),
            input=json.dumps(
                {
                    "conversationId": "cid-direct-cache",
                    "cwd": str(repo_direct),
                    "workspacePaths": [str(repo_direct)],
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}},
                },
                allow_nan=False,
            ),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            creationflags=_NO_WINDOW,
        )
        self.assertEqual(pre_proc.returncode, 0, pre_proc.stderr)
        self.assertEqual(json.loads(pre_proc.stdout).get("decision"), "allow")
        cache_path = data_direct / "python_bin.json"
        self.assertTrue(cache_path.is_file(), "python_bin.json was not written")
        cached = json.loads(cache_path.read_text(encoding="utf-8"))
        cached_cmd = cached.get("cmd") or []
        self.assertEqual(len(cached_cmd), 1, f"Expected direct single-element python path, got {cached_cmd}")
        self.assertNotEqual(cached_cmd, ["py", "-3"])
        self.assertTrue(Path(cached_cmd[0]).is_file(), f"Cached python path does not exist: {cached_cmd}")
        if sys.platform == "win32":
            self.assertNotEqual(Path(cached_cmd[0]).name.lower(), "py.exe")

        # 2. Idle posttool zero-spawn fast-path (no mesh.db, no .conv_mesh.toml)
        fresh_repo = _init_git_repo(self.tmp_root / "launch_idle_post_repo")
        idle_data = self.tmp_root / "launch_idle_post_data"
        idle_data.mkdir(parents=True, exist_ok=True)
        idle_env = _base_env(idle_data)
        idle_env["CONV_MESH_PYTHON"] = "/nonexistent/python"

        # 2a. Native payload -> "{}" with zero Python spawn
        native_post = subprocess.run(
            [node_bin, str(launch_mjs), "posttool"],
            cwd=str(bundle_dir),
            env=idle_env,
            input=json.dumps(
                {
                    "conversationId": "cid-idle-native",
                    "cwd": str(fresh_repo),
                    "workspacePaths": [str(fresh_repo)],
                    "toolCall": {"name": "edit_file", "args": {"Path": str(fresh_repo / "app.py")}},
                },
                allow_nan=False,
            ),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            creationflags=_NO_WINDOW,
        )
        self.assertEqual(native_post.returncode, 0, native_post.stderr)
        self.assertEqual(native_post.stdout.strip(), "{}")
        self.assertEqual(native_post.stderr, "")
        self.assertFalse((idle_data / "python_bin.json").exists())

        # 2b. Agent Plugins 1.1.0 payload -> empty stdout with zero Python spawn
        ap11_post = subprocess.run(
            [node_bin, str(launch_mjs), "posttool"],
            cwd=str(bundle_dir),
            env=idle_env,
            input=json.dumps(
                {
                    "hook_event_name": "PostToolUse",
                    "session_id": "cid-idle-11",
                    "tool_name": "edit_file",
                    "tool_input": {"file_path": str(fresh_repo / "app.py")},
                    "tool_result": {"ok": True},
                    "cwd": str(fresh_repo),
                },
                allow_nan=False,
            ),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            creationflags=_NO_WINDOW,
        )
        self.assertEqual(ap11_post.returncode, 0, ap11_post.stderr)
        self.assertEqual(ap11_post.stdout, "")
        self.assertEqual(ap11_post.stderr, "")
        self.assertFalse((idle_data / "python_bin.json").exists())

        # 3. Does NOT skip posttool when .conv_mesh.toml exists (with no mesh.db)
        toml_repo = _init_git_repo(self.tmp_root / "launch_toml_repo")
        (toml_repo / ".conv_mesh.toml").write_text("schema_version = 1\n", encoding="ascii", newline="\n")
        self.assertFalse((toml_repo / ".git" / "conv-mesh" / "mesh.db").exists())
        toml_data = self.tmp_root / "launch_toml_data"
        toml_data.mkdir(parents=True, exist_ok=True)
        toml_proc = subprocess.run(
            [node_bin, str(launch_mjs), "posttool"],
            cwd=str(bundle_dir),
            env=_base_env(toml_data),
            input=json.dumps(
                {
                    "conversationId": "cid-toml-post",
                    "cwd": str(toml_repo),
                    "workspacePaths": [str(toml_repo)],
                    "toolCall": {"name": "edit_file", "args": {"Path": str(toml_repo / "app.py")}},
                },
                allow_nan=False,
            ),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            creationflags=_NO_WINDOW,
        )
        self.assertEqual(toml_proc.returncode, 0, toml_proc.stderr)
        self.assertTrue(
            (toml_data / "python_bin.json").is_file(),
            "posttool skipped Python even though .conv_mesh.toml exists",
        )

        # 4. Does NOT skip posttool when mesh.db exists (and executes error lease release)
        db_repo = _init_git_repo(self.tmp_root / "launch_db_repo")
        db_path = db_repo / ".git" / "conv-mesh" / "mesh.db"
        be = SqliteLocalBackend(db_path=db_path, project_root=db_repo)
        self.assertTrue(
            be.claim_manifest("Cargo.lock", "cid-db-post", intent_summary="[hook] edit_file", ttl_sec=120.0).allowed
        )
        self.assertEqual(len(be.status_snapshot()["manifests"]), 1)
        db_data = self.tmp_root / "launch_db_data"
        db_data.mkdir(parents=True, exist_ok=True)
        db_proc = subprocess.run(
            [node_bin, str(launch_mjs), "posttool"],
            cwd=str(bundle_dir),
            env=_base_env(db_data),
            input=json.dumps(
                {
                    "conversationId": "cid-db-post",
                    "cwd": str(db_repo),
                    "workspacePaths": [str(db_repo)],
                    "is_error": True,
                    "toolCall": {"name": "edit_file", "args": {"Path": str(db_repo / "Cargo.lock")}},
                },
                allow_nan=False,
            ),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            creationflags=_NO_WINDOW,
        )
        self.assertEqual(db_proc.returncode, 0, db_proc.stderr)
        self.assertTrue(
            (db_data / "python_bin.json").is_file(),
            "posttool skipped Python even though mesh.db exists",
        )
        self.assertEqual(be.status_snapshot()["manifests"], [])

        # 5. Read-only .git fallback DB hashed on common_dir: posttool MUST NOT skip Python
        from conv_mesh.paths import resolve_git_common_dir

        ro_fb_repo = _init_git_repo(self.tmp_root / "launch_ro_fb_repo")
        ro_info = resolve_git_common_dir(ro_fb_repo)
        ro_fb_data = self.tmp_root / "launch_ro_fb_data"
        ro_fb_db = ro_fb_data / "workspaces" / ro_info.repo_hash[:16] / "mesh.db"
        ro_fb_db.parent.mkdir(parents=True, exist_ok=True)
        ro_fb_db.write_bytes(b"")
        ro_fb_proc = subprocess.run(
            [node_bin, str(launch_mjs), "posttool"],
            cwd=str(bundle_dir),
            env=_base_env(ro_fb_data),
            input=json.dumps(
                {
                    "conversationId": "cid-ro-fb",
                    "cwd": str(ro_fb_repo),
                    "workspacePaths": [str(ro_fb_repo)],
                    "toolCall": {"name": "edit_file", "args": {"Path": str(ro_fb_repo / "app.py")}},
                },
                allow_nan=False,
            ),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            creationflags=_NO_WINDOW,
        )
        self.assertEqual(ro_fb_proc.returncode, 0, ro_fb_proc.stderr)
        self.assertTrue(
            (ro_fb_data / "python_bin.json").is_file(),
            "posttool skipped Python even though read-only .git fallback DB exists",
        )

        # 6. Non-Git subdirectory with ancestor .conv_mesh.toml: posttool MUST NOT skip Python
        nongit_root = self.tmp_root / "launch_nongit_root"
        nongit_sub = nongit_root / "nested" / "sub"
        nongit_sub.mkdir(parents=True, exist_ok=True)
        (nongit_root / ".conv_mesh.toml").write_text("schema_version = 1\n", encoding="ascii", newline="\n")
        nongit_data = self.tmp_root / "launch_nongit_data"
        nongit_data.mkdir(parents=True, exist_ok=True)
        nongit_proc = subprocess.run(
            [node_bin, str(launch_mjs), "posttool"],
            cwd=str(bundle_dir),
            env=_base_env(nongit_data),
            input=json.dumps(
                {
                    "conversationId": "cid-nongit-anc",
                    "cwd": str(nongit_sub),
                    "toolCall": {"name": "edit_file", "args": {"TargetPath": str(nongit_sub / "a.py")}},
                },
                allow_nan=False,
            ),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            creationflags=_NO_WINDOW,
        )
        self.assertEqual(nongit_proc.returncode, 0, nongit_proc.stderr)
        self.assertTrue(
            (nongit_data / "python_bin.json").is_file(),
            "posttool skipped Python despite ancestor .conv_mesh.toml in non-Git dir",
        )

        # 7. Native payload carrying tool_result emits "{}" (not empty stdout) on idle zero-spawn
        native_tr_proc = subprocess.run(
            [node_bin, str(launch_mjs), "posttool"],
            cwd=str(bundle_dir),
            env=idle_env,
            input=json.dumps(
                {
                    "hookEventName": "PostToolUse",
                    "conversationId": "cid-native-tr",
                    "cwd": str(fresh_repo),
                    "toolCall": {"name": "edit_file", "args": {"Path": str(fresh_repo / "app.py")}},
                    "tool_result": {"ok": True},
                },
                allow_nan=False,
            ),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            creationflags=_NO_WINDOW,
        )
        self.assertEqual(native_tr_proc.returncode, 0, native_tr_proc.stderr)
        self.assertEqual(native_tr_proc.stdout.strip(), "{}")
        self.assertFalse((idle_data / "python_bin.json").exists())

        # 8. Win32 8.3 short-path parity (e.g. RUNNER~1 on GitHub Actions windows-latest)
        if sys.platform == "win32":
            import ctypes

            short_repo = _init_git_repo(self.tmp_root / "long_runneradmin_shortpath_repo")
            buf = ctypes.create_unicode_buffer(4096)
            n_chars = ctypes.windll.kernel32.GetShortPathNameW(str(short_repo), buf, 4096)
            short_repo_str = buf.value if n_chars > 0 else str(short_repo)
            short_info = resolve_git_common_dir(Path(short_repo_str))
            short_data = self.tmp_root / "launch_short83_data"
            short_db = short_data / "workspaces" / short_info.repo_hash[:16] / "mesh.db"
            short_db.parent.mkdir(parents=True, exist_ok=True)
            short_db.write_bytes(b"")
            short_proc = subprocess.run(
                [node_bin, str(launch_mjs), "posttool"],
                cwd=str(bundle_dir),
                env=_base_env(short_data),
                input=json.dumps(
                    {
                        "conversationId": "cid-win-short83",
                        "cwd": short_repo_str,
                        "workspacePaths": [short_repo_str],
                        "toolCall": {"name": "edit_file", "args": {"Path": os.path.join(short_repo_str, "app.py")}},
                    },
                    allow_nan=False,
                ),
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
                creationflags=_NO_WINDOW,
            )
            self.assertEqual(short_proc.returncode, 0, short_proc.stderr)
            self.assertTrue(
                (short_data / "python_bin.json").is_file(),
                f"posttool skipped Python on Win32 8.3 short path {short_repo_str!r}",
            )


if __name__ == "__main__":
    unittest.main()
