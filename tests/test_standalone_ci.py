#!/usr/bin/env python3
"""
Standalone CI acceptance suite for conv-mesh:
  1. Static AST zero-outbound-network guard across src/conv_mesh/.
  2. Pure-stdlib isolated boot (-I -S -O) and fast-path import hygiene.
  3. Core SQLite WAL lockfile OCC, hierarchical slot drain, and health gating.
  4. Voluntary zero-code diagnostic bundle (conv-mesh-diag/v1) privacy check.
  5. 11-tool stdio MCP server handshake and workspace readiness audit.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from io import StringIO
from pathlib import Path
from typing import Dict, List, Set
from unittest import mock

_NO_WINDOW_FLAGS = int(getattr(subprocess, "CREATE_NO_WINDOW", 0)) if sys.platform == "win32" else 0


def _rmtree_safe(path: Path) -> None:
    if not path.exists():
        return

    def _handle_err(func, p, _exc):
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            func(p)
        except OSError:
            pass

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_handle_err)
    else:
        shutil.rmtree(path, onerror=_handle_err)


def _init_git_repo_fast(tmp: Path) -> None:
    subprocess.run(
        ["git", "init", "-b", "main", str(tmp)],
        capture_output=True,
        check=True,
        creationflags=_NO_WINDOW_FLAGS,
    )
    subprocess.run(
        ["git", "-C", str(tmp), "config", "user.name", "CI"],
        capture_output=True,
        check=True,
        creationflags=_NO_WINDOW_FLAGS,
    )
    subprocess.run(
        ["git", "-C", str(tmp), "config", "user.email", "ci@localhost"],
        capture_output=True,
        check=True,
        creationflags=_NO_WINDOW_FLAGS,
    )


def _git_commit_fast(tmp: Path, msg: str = "init") -> None:
    subprocess.run(
        ["git", "-C", str(tmp), "-c", "commit.gpgsign=false", "commit", "-q", "-m", msg],
        capture_output=True,
        check=True,
        creationflags=_NO_WINDOW_FLAGS,
    )

PKG_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PKG_ROOT / "src"
CONV_MESH_SRC = SRC_ROOT / "conv_mesh"

if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

_FORBIDDEN_NETWORK_MODULES: Set[str] = {
    "http",
    "http.client",
    "ftplib",
    "smtplib",
    "poplib",
    "imaplib",
    "telnetlib",
    "xmlrpc",
    "requests",
    "httpx",
    "aiohttp",
    "urllib3",
    "websocket",
    "websockets",
}
_FORBIDDEN_SOCKET_CALLS: Set[str] = {
    "socket",
    "create_connection",
    "create_server",
    "fromfd",
    "socketpair",
}
_FORBIDDEN_URLLIB_REQ_CALLS: Set[str] = {
    "urlopen",
    "urlretrieve",
    "build_opener",
    "install_opener",
    "Request",
}
_ALLOWED_SOCKET_MODULES: Set[str] = {
    "nats_backend.py",
    "health.py",
    "peer_discovery.py",
}
_ALLOWED_URLLIB_REQ_MODULES: Set[str] = {
    "peer_discovery.py",
    "mcp/server.py",
}
_FORBIDDEN_ASYNCIO_CALLS: Set[str] = {
    "open_connection",
    "start_server",
    "create_connection",
    "create_server",
}


def _scan_ast_network_violations(text: str, rel: str) -> List[str]:
    violations: List[str] = []
    tree = ast.parse(text, filename=rel)
    aliases: Dict[str, str] = {}
    nodes = list(ast.walk(tree))

    # Pass 1: collect all imports and alias bindings before evaluating calls.
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name
                top = mod.split(".")[0]
                if mod in _FORBIDDEN_NETWORK_MODULES or top in _FORBIDDEN_NETWORK_MODULES:
                    violations.append(f"{rel}:{node.lineno}: forbidden import '{mod}'")
                if top == "socket" and rel not in _ALLOWED_SOCKET_MODULES:
                    violations.append(f"{rel}:{node.lineno}: unexpected 'import socket'")
                if mod == "urllib.request" and rel not in _ALLOWED_URLLIB_REQ_MODULES:
                    violations.append(f"{rel}:{node.lineno}: unexpected 'import urllib.request'")
                aliases[alias.asname or alias.name] = mod
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            mod = node.module
            top = mod.split(".")[0]
            if mod in _FORBIDDEN_NETWORK_MODULES or top in _FORBIDDEN_NETWORK_MODULES:
                violations.append(f"{rel}:{node.lineno}: forbidden from-import '{mod}'")
            if top == "socket" and rel not in _ALLOWED_SOCKET_MODULES:
                violations.append(f"{rel}:{node.lineno}: unexpected 'from socket import'")
            if mod == "urllib.request" and rel not in _ALLOWED_URLLIB_REQ_MODULES:
                violations.append(f"{rel}:{node.lineno}: unexpected 'from urllib.request import'")
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{mod}.{alias.name}"

    # Pass 2: check all call sites using resolved aliases.
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name):
            resolved = aliases.get(node.func.id, "")
            if node.func.id == "__import__" or resolved == "importlib.import_module":
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    dyn_mod = node.args[0].value.strip()
                    dyn_top = dyn_mod.split(".")[0]
                    if dyn_mod in _FORBIDDEN_NETWORK_MODULES or dyn_top in _FORBIDDEN_NETWORK_MODULES:
                        violations.append(f"{rel}:{node.lineno}: dynamic import '{dyn_mod}'")
                    if dyn_top == "socket" and rel not in _ALLOWED_SOCKET_MODULES:
                        violations.append(f"{rel}:{node.lineno}: dynamic socket import '{dyn_mod}'")
                    if dyn_mod == "urllib.request" and rel not in _ALLOWED_URLLIB_REQ_MODULES:
                        violations.append(f"{rel}:{node.lineno}: dynamic urllib.request import")
            if resolved.startswith("socket.") and resolved.split(".", 1)[1] in _FORBIDDEN_SOCKET_CALLS and rel != "nats_backend.py":
                violations.append(f"{rel}:{node.lineno}: aliased {resolved}()")
            if resolved.startswith("urllib.request.") and resolved.split(".", 2)[2] in _FORBIDDEN_URLLIB_REQ_CALLS and rel != "peer_discovery.py":
                violations.append(f"{rel}:{node.lineno}: aliased {resolved}()")
            if resolved.startswith("asyncio.") and resolved.split(".", 1)[1] in _FORBIDDEN_ASYNCIO_CALLS:
                violations.append(f"{rel}:{node.lineno}: aliased {resolved}()")
        elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            resolved_base = aliases.get(node.func.value.id, node.func.value.id)
            if resolved_base == "importlib" and node.func.attr == "import_module":
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    dyn_mod = node.args[0].value.strip()
                    dyn_top = dyn_mod.split(".")[0]
                    if dyn_mod in _FORBIDDEN_NETWORK_MODULES or dyn_top in _FORBIDDEN_NETWORK_MODULES:
                        violations.append(f"{rel}:{node.lineno}: importlib.import_module('{dyn_mod}')")
                    if dyn_top == "socket" and rel not in _ALLOWED_SOCKET_MODULES:
                        violations.append(f"{rel}:{node.lineno}: importlib.import_module('{dyn_mod}')")
                    if dyn_mod == "urllib.request" and rel not in _ALLOWED_URLLIB_REQ_MODULES:
                        violations.append(f"{rel}:{node.lineno}: importlib.import_module('urllib.request')")
            if resolved_base == "socket" and node.func.attr in _FORBIDDEN_SOCKET_CALLS and rel != "nats_backend.py":
                violations.append(f"{rel}:{node.lineno}: socket.{node.func.attr}()")
            if resolved_base in ("request", "urllib.request") and node.func.attr in _FORBIDDEN_URLLIB_REQ_CALLS and rel != "peer_discovery.py":
                violations.append(f"{rel}:{node.lineno}: {resolved_base}.{node.func.attr}()")
            if resolved_base == "asyncio" and node.func.attr in _FORBIDDEN_ASYNCIO_CALLS:
                violations.append(f"{rel}:{node.lineno}: asyncio.{node.func.attr}()")
        elif (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Attribute)
            and isinstance(node.func.value.value, ast.Name)
        ):
            resolved_root = aliases.get(node.func.value.value.id, node.func.value.value.id)
            if (
                resolved_root == "urllib"
                and node.func.value.attr == "request"
                and node.func.attr in _FORBIDDEN_URLLIB_REQ_CALLS
                and rel != "peer_discovery.py"
            ):
                violations.append(f"{rel}:{node.lineno}: urllib.request.{node.func.attr}()")
    return violations


class TestZeroOutboundNetworkAstGuard(unittest.TestCase):
    def test_zero_unapproved_network_imports_or_calls(self) -> None:
        py_files = sorted(CONV_MESH_SRC.rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 15)
        pb_dir = PKG_ROOT / "plugin_bundle"
        pb_files = sorted(pb_dir.rglob("*.py")) if pb_dir.is_dir() else []
        self.assertGreaterEqual(len(pb_files), 2)
        violations: List[str] = []

        for fpath in py_files:
            rel = fpath.relative_to(CONV_MESH_SRC).as_posix()
            text = fpath.read_text(encoding="utf-8")
            violations.extend(_scan_ast_network_violations(text, rel))

            if rel == "health.py":
                self.assertNotIn("create_connection", text)
                self.assertNotIn(".connect(", text)
            if rel == "mcp/server.py":
                self.assertNotIn("urlopen", text)
                self.assertNotIn("build_opener", text)
            if rel == "peer_discovery.py":
                self.assertIn("ProxyHandler({})", text)
                self.assertIn("validate_loopback_ls_address", text)
                self.assertNotIn("socket.create_connection", text)
                self.assertNotIn("socket.socket", text)

        for pb_path in pb_files:
            rel = "plugin_bundle/" + pb_path.relative_to(pb_dir).as_posix()
            violations.extend(_scan_ast_network_violations(pb_path.read_text(encoding="utf-8"), rel))

        self.assertEqual(violations, [], "Outbound network violations:\n" + "\n".join(violations))

    def test_ast_guard_catches_dynamic_network_imports(self) -> None:
        self.assertTrue(_scan_ast_network_violations("import importlib\nimportlib.import_module('http.client')\n", "bad1.py"))
        self.assertTrue(_scan_ast_network_violations("import importlib as il\nil.import_module('urllib.request')\n", "bad1b.py"))
        self.assertTrue(_scan_ast_network_violations("from importlib import import_module as im\nim('socket')\n", "bad1c.py"))
        self.assertTrue(_scan_ast_network_violations("m = __import__('requests')\n", "bad2.py"))
        self.assertTrue(_scan_ast_network_violations("import asyncio\nasyncio.open_connection('1.2.3.4', 80)\n", "bad3.py"))
        self.assertTrue(_scan_ast_network_violations("import asyncio as aio\naio.open_connection('1.2.3.4', 80)\n", "bad3b.py"))
        self.assertTrue(_scan_ast_network_violations("import urllib as u\nu.request.urlopen('example')\n", "bad4.py"))
        self.assertTrue(
            _scan_ast_network_violations("import socket\nsocket.socket()\n", "plugin_bundle/scripts/run_hook.py")
        )
        self.assertTrue(
            _scan_ast_network_violations(
                "import urllib as u\nu.request.urlopen('example')\n",
                "plugin_bundle/scripts/run_server.py",
            )
        )


class TestPluginBundleAndLicense(unittest.TestCase):
    def test_spdx_apache2_license_and_plugin_bundle_schemas(self) -> None:
        lic_bytes = (PKG_ROOT / "LICENSE").read_bytes()
        self.assertEqual(
            hashlib.sha256(lic_bytes).hexdigest(),
            "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
        )
        pb_dir = PKG_ROOT / "plugin_bundle"
        for hooks_name, expected_cmd_sub in (
            ("hooks.json", "node ./scripts/launch.mjs"),
            ("hooks.win.json", "./scripts/run_hook.py"),
            ("hooks.unix.json", "./scripts/run_hook.py"),
        ):
            raw = (pb_dir / hooks_name).read_text(encoding="utf-8")
            self.assertNotIn("${PLUGIN_ROOT}", raw)
            doc = json.loads(raw)
            self.assertEqual(
                set(doc.keys()),
                {"conv-mesh-pretool", "conv-mesh-posttool", "conv-mesh-wakeup", "conv-mesh-cleanup"},
            )
            for hook_group in doc.values():
                for ev_entries in hook_group.values():
                    for entry in ev_entries:
                        handlers = entry.get("hooks", []) if "hooks" in entry else [entry]
                        for h in handlers:
                            self.assertIn(expected_cmd_sub, h.get("command", ""))
        mkt_mcp = json.loads((pb_dir / "mcp_config.json").read_text(encoding="utf-8"))
        mkt_srv = mkt_mcp["mcpServers"]["conv-mesh"]
        self.assertEqual(mkt_srv.get("command"), "node")
        self.assertEqual(list(mkt_srv.get("args") or []), ["${PLUGIN_ROOT}/scripts/launch.mjs", "mcp"])
        for mcp_name in ("mcp_config.win.json", "mcp_config.unix.json"):
            doc = json.loads((pb_dir / mcp_name).read_text(encoding="utf-8"))
            srv = doc["mcpServers"]["conv-mesh"]
            args = list(srv.get("args") or [])
            for flag in ("-I", "-S", "-O", "-X", "utf8", "-u", "${PLUGIN_ROOT}/scripts/run_server.py"):
                self.assertIn(flag, args)
        launch_mjs_raw = (pb_dir / "scripts" / "launch.mjs").read_bytes()
        self.assertEqual([b for b in launch_mjs_raw if b not in (0x09, 0x0A) and not (0x20 <= b <= 0x7E)], [])
        launch_mjs_txt = launch_mjs_raw.decode("utf-8")
        for forbidden_net in ("node:http", "node:https", "node:net", "node:tls", "node:dgram", "node:dns", "fetch("):
            self.assertNotIn(forbidden_net, launch_mjs_txt)
        bundle_readme_raw = (pb_dir / "README.md").read_bytes()
        self.assertEqual([b for b in bundle_readme_raw if b not in (0x09, 0x0A) and not (0x20 <= b <= 0x7E)], [])
        for skill_dir in (
            "conv-mesh",
            "conv-mesh-context-hygiene",
            "conv-mesh-perf-triage",
            "conv-mesh-safe-handoff",
            "conv-mesh-workspace-audit",
            "conv-mesh-worktree-flow",
        ):
            self.assertTrue((pb_dir / "skills" / skill_dir / "SKILL.md").is_file(), f"Missing {skill_dir}")
        pjson = json.loads((pb_dir / "plugin.json").read_text(encoding="utf-8"))
        self.assertTrue(pjson.get("$schema"))
        self.assertEqual(pjson.get("license"), "Apache-2.0")
        self.assertTrue(isinstance(pjson.get("keywords"), list) and len(pjson["keywords"]) >= 5)
        self.assertEqual(pjson.get("logo"), "assets/logo.svg")
        self.assertTrue(pjson.get("homepage"))
        self.assertTrue(pjson.get("repository"))
        self.assertTrue((pjson.get("author") or {}).get("url"))
        svg_raw = (pb_dir / "assets" / "logo.svg").read_bytes()
        bad_bytes = [b for b in svg_raw if b not in (0x09, 0x0A) and not (0x20 <= b <= 0x7E)]
        self.assertEqual(bad_bytes, [])
        svg_txt = svg_raw.decode("utf-8")
        self.assertIn("<svg", svg_txt)
        self.assertIn('viewBox="0 0 128 128"', svg_txt)
        self.assertNotIn("<script", svg_txt.lower())

    def test_stage_marketplace_dir_and_tools_annotations(self) -> None:
        from conv_mesh.mcp.server import TOOLS

        self.assertEqual(len(TOOLS), 11)
        for tool in TOOLS:
            title = tool.get("title")
            ann = tool.get("annotations")
            self.assertIsInstance(title, str)
            self.assertTrue(bool(title and title.strip()))
            self.assertIsInstance(ann, dict)
            self.assertEqual(ann.get("title"), title)
            self.assertIs(ann.get("openWorldHint"), False)
            self.assertIsInstance(ann.get("readOnlyHint"), bool)
            self.assertIsInstance(ann.get("destructiveHint"), bool)
            self.assertIsInstance(ann.get("idempotentHint"), bool)

        tmp = Path(tempfile.mkdtemp(prefix="conv_mesh_stage_ci_"))
        try:
            out_dir = tmp / "dist_plugins"
            stage_dir = tmp / "dist_marketplace"
            script_path = PKG_ROOT / "scripts" / "build_plugin_zips.py"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(script_path),
                    "--repo-root",
                    str(PKG_ROOT),
                    "--out-dir",
                    str(out_dir),
                    "--stage-marketplace-dir",
                    str(stage_dir),
                    "--write-checksums",
                    "--verify",
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
                creationflags=_NO_WINDOW_FLAGS,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            res = json.loads(proc.stdout)
            self.assertTrue(res.get("ok"), res)
            stage_info = res.get("marketplace_stage") or {}
            self.assertTrue(stage_info.get("ok"), stage_info)
            for rel in (
                "plugin.json",
                "hooks.json",
                "mcp_config.json",
                "assets/logo.svg",
                "README.md",
                "LICENSE",
                "scripts/launch.mjs",
                "scripts/run_hook.py",
                "scripts/run_server.py",
                "scripts/_vendor/conv_mesh/__init__.py",
                "skills/conv-mesh/SKILL.md",
                "skills/conv-mesh-context-hygiene/SKILL.md",
                "skills/conv-mesh-perf-triage/SKILL.md",
                "skills/conv-mesh-safe-handoff/SKILL.md",
                "skills/conv-mesh-workspace-audit/SKILL.md",
                "skills/conv-mesh-worktree-flow/SKILL.md",
            ):
                self.assertTrue((stage_dir / Path(rel)).is_file(), f"Missing staged file: {rel}")

            scripts_dir = str(PKG_ROOT / "scripts")
            if scripts_dir not in sys.path:
                sys.path.insert(0, scripts_dir)
            import build_plugin_zips as bpz

            bad_pjson = json.loads((stage_dir / "plugin.json").read_text(encoding="utf-8"))
            bad_pjson["suggestedPrompts"] = ["Call mesh_open_panel to inspect slots"]
            bad_errs = bpz._verify_plugin_json(bad_pjson, "synthetic")
            self.assertTrue(
                any("PLUGIN_JSON_RAW_TOOL_IN_SUGGESTED_PROMPTS" in e for e in bad_errs),
                bad_errs,
            )
        finally:
            _rmtree_safe(tmp)


class TestStandaloneCoreSmoke(unittest.TestCase):
    def test_isolated_stdlib_boot_and_fastpath_imports(self) -> None:
        code = (
            "import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from conv_mesh.hooks.pretool import evaluate_payload\n"
            "res = evaluate_payload({'tool_name': 'read_file', 'tool_input': {'path': 'a.py'}}, active_wakeup_enabled=False)\n"
            "if res.get('decision') != 'allow':\n"
            "    raise SystemExit(f'BAD_DECISION:{res}')\n"
            "eager = [m for m in ('ast', 'conv_mesh.diag', 'conv_mesh.metrics') if m in sys.modules]\n"
            "if eager:\n"
            "    raise SystemExit(f'EAGER_IMPORTS:{eager}')\n"
            "print('ISOLATED_BOOT_OK')\n"
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-S", "-O", "-c", code, str(SRC_ROOT)],
            capture_output=True,
            text=True,
            timeout=20.0,
            check=False,
            creationflags=_NO_WINDOW_FLAGS,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("ISOLATED_BOOT_OK", proc.stdout)

    def test_occ_manifest_and_support_bundle_privacy_in_temp_repo(self) -> None:
        from conv_mesh.diag import build_support_bundle
        from conv_mesh.mcp.server import TOOLS
        from conv_mesh.sqlite_backend import SqliteLocalBackend

        self.assertEqual(len(TOOLS), 11)
        tmp = Path(tempfile.mkdtemp(prefix="conv_mesh_ci_"))
        try:
            _init_git_repo_fast(tmp)
            (tmp / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
            (tmp / "app.py").write_text("def secret_fn(x):\n    return x + 1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(tmp), "add", "Cargo.lock", "app.py"], capture_output=True, check=True, creationflags=_NO_WINDOW_FLAGS)
            _git_commit_fast(tmp, "init")

            db_path = tmp / ".git" / "conv-mesh" / "mesh.db"
            backend = SqliteLocalBackend(db_path=db_path, project_root=tmp)
            a = backend.claim_manifest("Cargo.lock", "cid_a", ttl_sec=30.0)
            b = backend.claim_manifest("Cargo.lock", "cid_b", ttl_sec=30.0)
            self.assertTrue(a.allowed)
            self.assertFalse(b.allowed)

            bundle = build_support_bundle(project_root=tmp, redact_mode="strict")
            raw_json = json.dumps(bundle, sort_keys=True, allow_nan=False)
            self.assertTrue(bundle["privacy_audit"]["self_audit_passed"])
            self.assertEqual(bundle["privacy_audit"]["violations"], [])
            self.assertEqual(bundle["privacy_audit"]["source_bytes_copied"], 0)
            self.assertNotIn("secret_fn", raw_json)
            self.assertNotIn(str(tmp), raw_json)
        finally:
            _rmtree_safe(tmp)


class TestWave1ASecurityAndProtocolRegressions(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="conv_mesh_w1a_"))
        _init_git_repo_fast(self.tmp)
        (self.tmp / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.tmp), "add", "Cargo.lock"], capture_output=True, check=True, creationflags=_NO_WINDOW_FLAGS)
        _git_commit_fast(self.tmp, "init")

    def tearDown(self) -> None:
        _rmtree_safe(self.tmp)

    def test_sqlite_lease_taint_baseline_and_diag(self) -> None:
        from conv_mesh.config import (
            ConvMeshConfig,
            TrustRecord,
            add_trusted_repo,
            canonical_repo_key,
            load_config,
            save_trusted_repos,
        )
        from conv_mesh.diag import build_support_bundle, record_diag_event
        from conv_mesh.health import NeutralHealthProvider
        from conv_mesh.hooks.pretool import evaluate_payload
        from conv_mesh.mailbox import ask_peer
        from conv_mesh.protocols import HealthCheckResult
        from conv_mesh.sqlite_backend import SqliteLocalBackend
        from conv_mesh.triage import triage_bundle_dict

        # Empty trust pin denied; malformed .conv_mesh.toml degrades safely to passive defaults
        bad_repo = self.tmp / "bad_toml"
        bad_repo.mkdir()
        _init_git_repo_fast(bad_repo)
        (bad_repo / ".conv_mesh.toml").write_text("not valid = [toml", encoding="utf-8")
        data_bad = self.tmp / "data_bad"
        with mock.patch("sys.stderr", StringIO()):
            cfg_bad = load_config(bad_repo, data_dir=data_bad)
        self.assertFalse(cfg_bad.trusted)
        self.assertEqual(cfg_bad.slot_policy, "open")
        self.assertTrue(any("config_parse_error:" in k for k in cfg_bad.untrusted_ignored_keys))

        empty_pin_repo = self.tmp / "empty_pin_repo"
        empty_pin_repo.mkdir()
        _init_git_repo_fast(empty_pin_repo)
        (empty_pin_repo / ".conv_mesh.toml").write_text('[storage]\ndb_path = "/tmp/untrusted.db"\n', encoding="utf-8")
        save_trusted_repos(
            {
                canonical_repo_key(empty_pin_repo): TrustRecord(
                    repo_path=canonical_repo_key(empty_pin_repo),
                    config_sha256="",
                    db_path=str(self.tmp / "untrusted.db"),
                )
            },
            data_dir=data_bad,
        )
        cfg_empty_pin = load_config(empty_pin_repo, data_dir=data_bad)
        self.assertFalse(cfg_empty_pin.trusted)
        self.assertEqual(cfg_empty_pin.db_path, "")

        (bad_repo / ".conv_mesh.toml").write_text('[slots]\npolicy = "open"\n', encoding="utf-8")
        rec = add_trusted_repo(bad_repo, data_dir=data_bad)
        self.assertTrue(rec.config_sha256)

        calls: List[str] = []

        class _BaselineHp(NeutralHealthProvider):
            def sample_slot_vram_baseline(self, slot_key: str) -> float:
                calls.append(slot_key)
                return 512.25

        cfg = ConvMeshConfig(
            node_id="n0",
            health_gated_slots=frozenset({"gpu_train", "gpu_pool", "gpu_worker"}),
            hierarchies={"gpu_pool": ("gpu_worker", "gpu_eval")},
            child_to_parent={"gpu_worker": "gpu_pool", "gpu_eval": "gpu_pool"},
        )
        db_path = self.tmp / ".git" / "conv-mesh" / "mesh.db"
        backend = SqliteLocalBackend(db_path=db_path, project_root=self.tmp, config=cfg, health_provider=_BaselineHp(config=cfg))

        with mock.patch.dict(os.environ, {"CONV_MESH_DIAG_CAPTURE": "1"}):
            # Same-owner renewal preserves fencing_token & MAX(expires_ns)
            now = time.time_ns()
            live_pid = os.getpid()
            d1 = backend.try_claim_slot("n0:gpu_train", "cid_1", pid=live_pid, ttl_sec=60.0, now_ns=now)
            self.assertTrue(d1.allowed)
            self.assertEqual(len(calls), 1)
            snap_after_claim = backend.status_snapshot(now_ns=now)
            slot_row = next(s for s in snap_after_claim["slots"] if s["slot_key"] == "n0:gpu_train")
            self.assertAlmostEqual(float(slot_row.get("baseline_vram_mb") or 0.0), 512.25, places=2)

            d_deny = backend.try_claim_slot("n0:gpu_train", "cid_2", pid=live_pid, ttl_sec=60.0, now_ns=now + 1)
            self.assertFalse(d_deny.allowed)
            self.assertEqual(len(calls), 1, "Denied claim must not sample VRAM baseline")

            d_wait_deny = backend.wait_slot("n0:gpu_train", "cid_2", timeout_sec=0.05, poll_interval_sec=0.01, now_ns=now + 1)
            self.assertFalse(d_wait_deny.allowed)
            self.assertEqual(len(calls), 1, "Timed-out waiter must not sample VRAM baseline")

            d_ren = backend.try_claim_slot("n0:gpu_train", "cid_1", pid=live_pid, ttl_sec=10.0, now_ns=now + 2)
            self.assertEqual(d_ren.reason, "SLOT_RENEWED")
            self.assertEqual(d_ren.fencing_token, d1.fencing_token)
            hb_short = backend.heartbeat_slot("n0:gpu_train", "cid_1", fencing_token=d1.fencing_token, ttl_sec=5.0, now_ns=now + 3)
            self.assertEqual(hb_short["expires_ns"], d1.expires_ns)
            hb_long = backend.heartbeat_slot("n0:gpu_train", "cid_1", fencing_token=d1.fencing_token, ttl_sec=120.0, now_ns=now + 4)
            self.assertGreater(hb_long["expires_ns"], d1.expires_ns)

            # Manifest renewal preserves fencing_token
            m1 = backend.claim_manifest("Cargo.lock", "cid_1", ttl_sec=30.0, now_ns=now)
            m2 = backend.claim_manifest("Cargo.lock", "cid_1", ttl_sec=30.0, now_ns=now + 1)
            self.assertEqual(m2.fencing_token, m1.fencing_token)
            backend.release_manifest("Cargo.lock", "cid_1", now_ns=now + 2)

            # Child taint propagates to SHARED_PARENT & blocks clear while active children remain
            c1 = backend.try_claim_slot("n0:gpu_worker", "cid_a", pid=live_pid, ttl_sec=60.0, now_ns=now + 10)
            c2 = backend.try_claim_slot("n0:gpu_eval", "cid_b", pid=live_pid, ttl_sec=60.0, now_ns=now + 10)
            self.assertTrue(c1.allowed and c2.allowed)
            bad_hc = HealthCheckResult(
                clean=False,
                state="TAINTED_RECOVERY",
                vram_delta_mb=2048.0,
                ram_avail_mb=4096.0,
                isolation_viol=0,
                reason="CHILD_OOM",
                checked_ns=now + 11,
            )
            rel_c1 = backend.release_slot("n0:gpu_worker", "cid_a", fencing_token=c1.fencing_token, health_check=bad_hc, now_ns=now + 12)
            self.assertEqual(rel_c1["health_state"], "TAINTED_RECOVERY")
            p_status = backend.get_slot_status("n0:gpu_pool")
            self.assertEqual(p_status["slot"]["health_state"], "TAINTED_RECOVERY")

            clean_hc = HealthCheckResult(
                clean=True,
                state="CLEAN_FREE",
                vram_delta_mb=0.0,
                ram_avail_mb=8192.0,
                isolation_viol=0,
                reason="OK",
                checked_ns=now + 13,
            )
            clr_blocked = backend.clear_tainted_slot("n0:gpu_pool", "admin", health_check=clean_hc, now_ns=now + 13)
            self.assertFalse(clr_blocked["ok"])
            self.assertEqual(clr_blocked["action"], "children_active")
            self.assertEqual(clr_blocked["reason"], "ACTIVE_CHILDREN_PRESENT")
            backend.release_slot("n0:gpu_eval", "cid_b", fencing_token=c2.fencing_token, now_ns=now + 14)

            # Mailbox wakeup + clear_tainted_slot + reap_expired diag capture
            ask_peer("cid_other", "cid_1", "Question?", force=True, db_path=db_path, project_root=self.tmp)
            evaluate_payload(
                {"tool_name": "read_file", "tool_input": {"path": "a.py"}, "session_id": "cid_1"},
                project_root=self.tmp,
                db_path=db_path,
                active_wakeup_enabled=True,
            )
            clr_tainted_child = backend.clear_tainted_slot("n0:gpu_pool", "admin", health_check=clean_hc, now_ns=now + 19)
            self.assertFalse(clr_tainted_child["ok"])
            self.assertEqual(clr_tainted_child["action"], "children_tainted")
            self.assertEqual(clr_tainted_child["reason"], "TAINTED_CHILDREN_PRESENT")
            clr = backend.clear_tainted_slot("n0:gpu_worker", "admin", health_check=clean_hc, now_ns=now + 20)
            self.assertTrue(clr["ok"])
            self.assertEqual(backend.get_slot_status("n0:gpu_pool")["slot"]["health_state"], "CLEAN_FREE")
            backend.reap_expired(now_ns=now + 200_000_000_000)

        bundle = build_support_bundle(project_root=self.tmp, db_path=db_path, redact_mode="strict")
        ops = {ev.get("op") for ev in bundle["protocol_events"]}
        self.assertIn("child_claim", ops)
        self.assertIn("clear_taint", ops)
        self.assertIn("mailbox_wakeup", ops)
        self.assertIn("release", ops)
        rep = triage_bundle_dict(bundle)
        self.assertTrue(rep["ok"], rep["replay"]["violations"])

        # Post-trim bug_fingerprint consistency when >128 events exist in the ring
        from conv_mesh.diag import _open_rw as _open_diag_rw

        trim_db = self.tmp / ".git" / "conv-mesh" / "trim.db"
        seed_conn = _open_diag_rw(trim_db)
        try:
            seed_rows = [
                (
                    now + i,
                    "protocol_event",
                    json.dumps(
                        {
                            "actor_id": f"cid_{i}",
                            "resource_kind": "manifest",
                            "resource_id": "Cargo.lock",
                            "op": "occ_check",
                            "fencing_token_before": 0,
                            "fencing_token_after": 0,
                            "decision": "deny",
                            "reason_code": "MVCC_OCC_SHA256_DRIFT",
                        },
                        separators=(",", ":"),
                        ensure_ascii=True,
                        allow_nan=False,
                    ),
                )
                for i in range(154)
            ]
            seed_conn.executemany(
                "INSERT INTO mesh_diag_ring (recorded_ns, event_kind, payload_json) VALUES (?, ?, ?)",
                seed_rows,
            )
            seed_conn.execute("COMMIT")
        finally:
            seed_conn.close()
        for i in range(154, 160):
            record_diag_event(
                trim_db,
                "protocol_event",
                {
                    "actor_id": f"cid_{i}",
                    "resource_kind": "manifest",
                    "resource_id": "Cargo.lock",
                    "op": "occ_check",
                    "fencing_token_before": 0,
                    "fencing_token_after": 0,
                    "decision": "deny",
                    "reason_code": "MVCC_OCC_SHA256_DRIFT",
                },
                full_capture=True,
                now_ns=now + i,
            )
        trim_bundle = build_support_bundle(project_root=self.tmp, db_path=trim_db, redact_mode="strict")
        self.assertEqual(len(trim_bundle["protocol_events"]), 128)
        trim_rep = triage_bundle_dict(trim_bundle)
        self.assertTrue(trim_rep["fingerprint_match"])

        # Non-owner release_advisory_file returns fencing_token without NameError
        adv_path = str(self.tmp / "shared_note.py")
        Path(adv_path).write_text("x = 1\n", encoding="utf-8")
        adv_claim = backend.advisory_file_touch(adv_path, "cid_1", ttl_sec=30.0, now_ns=now)
        self.assertTrue(adv_claim.allowed)
        self.assertGreater(adv_claim.fencing_token, 0)
        adv_non_owner = backend.release_advisory_file(adv_path, "cid_other", now_ns=now + 1)
        self.assertFalse(adv_non_owner["ok"])
        self.assertEqual(adv_non_owner["action"], "not_owner")
        self.assertGreater(int(adv_non_owner.get("fencing_token") or 0), 0)

        # Subclass overriding _evict_expired_and_dead_in_tx without evicted_records_out
        class _LegacyEvictBackend(SqliteLocalBackend):
            def _evict_expired_and_dead_in_tx(
                self,
                conn,
                cur_ns,
                *,
                target_slot=None,
                health_probe=None,
                evicted_slots_out=None,
            ):
                return super()._evict_expired_and_dead_in_tx(
                    conn,
                    cur_ns,
                    target_slot=target_slot,
                    health_probe=health_probe,
                    evicted_slots_out=evicted_slots_out,
                )

        sub_db = self.tmp / ".git" / "conv-mesh" / "legacy_sub.db"
        sub_be = _LegacyEvictBackend(
            db_path=sub_db,
            project_root=self.tmp,
            config=ConvMeshConfig(node_id="n0"),
        )
        sub_now = now + 500
        sub_c = sub_be.try_claim_slot("n0:build", "cid_sub", pid=live_pid, ttl_sec=30.0, now_ns=sub_now)
        self.assertTrue(sub_c.allowed)
        sub_hb = sub_be.heartbeat_slot("n0:build", "cid_sub", fencing_token=sub_c.fencing_token, ttl_sec=60.0, now_ns=sub_now + 1)
        self.assertTrue(sub_hb["ok"])
        sub_reap = sub_be.reap_expired(now_ns=sub_now + 120_000_000_000)
        self.assertGreaterEqual(int(sub_reap.get("slots_evicted", 0)), 1)

        # clear_tainted_slot(child) clears CHILD_TAINTED:<child>: parent only when active_children == 0 and no other child is tainted
        cas_cfg = ConvMeshConfig(
            node_id="n0",
            health_gated_slots=frozenset({"gpu_pool", "gpu_worker", "gpu_eval"}),
            hierarchies={"gpu_pool": ("gpu_worker", "gpu_eval")},
            child_to_parent={"gpu_worker": "gpu_pool", "gpu_eval": "gpu_pool"},
        )
        cas_be = SqliteLocalBackend(
            db_path=self.tmp / ".git" / "conv-mesh" / "cascade.db",
            project_root=self.tmp,
            config=cas_cfg,
        )
        t_cas = now + 1000
        # Case A: active sibling prevents parent clear
        cw1 = cas_be.try_claim_slot("n0:gpu_worker", "cid_w1", pid=live_pid, ttl_sec=60.0, now_ns=t_cas)
        ce1 = cas_be.try_claim_slot("n0:gpu_eval", "cid_e1", pid=live_pid, ttl_sec=60.0, now_ns=t_cas)
        self.assertTrue(cw1.allowed and ce1.allowed)
        cas_be.release_slot("n0:gpu_worker", "cid_w1", fencing_token=cw1.fencing_token, health_check=bad_hc, now_ns=t_cas + 1)
        self.assertEqual(cas_be.get_slot_status("n0:gpu_pool")["slot"]["health_state"], "TAINTED_RECOVERY")
        clr_a = cas_be.clear_tainted_slot("n0:gpu_worker", "admin", health_check=clean_hc, now_ns=t_cas + 2)
        self.assertTrue(clr_a["ok"])
        self.assertEqual(cas_be.get_slot_status("n0:gpu_worker")["slot"]["health_state"], "CLEAN_FREE")
        self.assertEqual(cas_be.get_slot_status("n0:gpu_pool")["slot"]["health_state"], "TAINTED_RECOVERY")
        cas_be.release_slot("n0:gpu_eval", "cid_e1", fencing_token=ce1.fencing_token, health_check=clean_hc, now_ns=t_cas + 3)
        self.assertTrue(cas_be.clear_tainted_slot("n0:gpu_pool", "admin", health_check=clean_hc, now_ns=t_cas + 4)["ok"])

        # Case B: second tainted child prevents parent clear
        cw2 = cas_be.try_claim_slot("n0:gpu_worker", "cid_w2", pid=live_pid, ttl_sec=60.0, now_ns=t_cas + 10)
        ce2 = cas_be.try_claim_slot("n0:gpu_eval", "cid_e2", pid=live_pid, ttl_sec=60.0, now_ns=t_cas + 10)
        self.assertTrue(cw2.allowed and ce2.allowed)
        cas_be.release_slot("n0:gpu_worker", "cid_w2", fencing_token=cw2.fencing_token, health_check=bad_hc, now_ns=t_cas + 11)
        cas_be.release_slot("n0:gpu_eval", "cid_e2", fencing_token=ce2.fencing_token, health_check=bad_hc, now_ns=t_cas + 12)
        clr_b = cas_be.clear_tainted_slot("n0:gpu_worker", "admin", health_check=clean_hc, now_ns=t_cas + 13)
        self.assertTrue(clr_b["ok"])
        self.assertEqual(cas_be.get_slot_status("n0:gpu_worker")["slot"]["health_state"], "CLEAN_FREE")
        self.assertEqual(cas_be.get_slot_status("n0:gpu_pool")["slot"]["health_state"], "TAINTED_RECOVERY")
        self.assertTrue(cas_be.clear_tainted_slot("n0:gpu_eval", "admin", health_check=clean_hc, now_ns=t_cas + 14)["ok"])
        self.assertTrue(cas_be.clear_tainted_slot("n0:gpu_pool", "admin", health_check=clean_hc, now_ns=t_cas + 15)["ok"])

        # Case C: clearing sole tainted child when active_children == 0 cascades clear to CHILD_TAINTED:<child>: parent
        cw3 = cas_be.try_claim_slot("n0:gpu_worker", "cid_w3", pid=live_pid, ttl_sec=60.0, now_ns=t_cas + 20)
        self.assertTrue(cw3.allowed)
        cas_be.release_slot("n0:gpu_worker", "cid_w3", fencing_token=cw3.fencing_token, health_check=bad_hc, now_ns=t_cas + 21)
        self.assertEqual(cas_be.get_slot_status("n0:gpu_pool")["slot"]["health_state"], "TAINTED_RECOVERY")
        clr_c = cas_be.clear_tainted_slot("n0:gpu_worker", "admin", health_check=clean_hc, now_ns=t_cas + 22)
        self.assertTrue(clr_c["ok"])
        self.assertEqual(cas_be.get_slot_status("n0:gpu_worker")["slot"]["health_state"], "CLEAN_FREE")
        self.assertEqual(cas_be.get_slot_status("n0:gpu_pool")["slot"]["health_state"], "CLEAN_FREE")
        self.assertTrue(cas_be.try_claim_slot("n0:gpu_worker", "cid_w4", pid=live_pid, ttl_sec=60.0, now_ns=t_cas + 23).allowed)

    def test_diag_triage_and_a2a(self) -> None:
        import conv_mesh
        from conv_mesh.a2a_bridge import build_local_agent_card
        from conv_mesh.diag import build_support_bundle, format_support_bundle_header, run_privacy_self_audit
        from conv_mesh.triage import (
            RUNTIME_SPEC_PROPERTIES,
            STATIC_Z3_SPEC_PROPERTIES,
            format_triage_markdown,
            triage_bundle_dict,
            triage_bundle_file,
        )

        self.assertEqual(
            RUNTIME_SPEC_PROPERTIES,
            (
                "thm1_manifest_mutual_exclusion",
                "thm2_fencing_token_monotonic_invalidation",
                "thm3_live_pid_release_protection",
                "thm4_hierarchical_drain_exclusion",
                "thm5_health_gated_tainted_recovery",
                "thm6_monotonic_lease_renewal_and_reap",
                "thm7_merge_queue_cas_linearizability",
                "thm8_delegated_cas_single_use_and_rollback",
                "thm9_mailbox_at_most_once_bounded_wakeup",
                "thm10_zero_gossip_prefix_cache_invariance",
            ),
        )
        self.assertEqual(
            STATIC_Z3_SPEC_PROPERTIES,
            (
                "thm11a_two_tier_trust_pin_execution_safety",
                "thm11b_zero_code_ast_scrub_noninterference",
            ),
        )

        # Basename only in copy-pasteable markdown header
        hdr = format_support_bundle_header(
            {"bug_fingerprint": "sha256:1234", "environment": {}, "privacy_audit": {}},
            "D:/workspace/secret_project/bundle.json",
        )
        self.assertIn("bundle.json", hdr)
        self.assertNotIn("secret_project", hdr)
        self.assertNotIn("D:/workspace", hdr)

        # Leaf-value privacy audit passes with USERNAME=user/host/windows/amd on clean bundle, catches 3-char token in leaf values
        db_path = self.tmp / ".git" / "conv-mesh" / "mesh.db"
        for tok in ("user", "host", "windows", "amd"):
            with mock.patch.dict(os.environ, {"USERNAME": tok}):
                clean_b = build_support_bundle(project_root=self.tmp, db_path=db_path, redact_mode="strict")
                self.assertTrue(clean_b["privacy_audit"]["self_audit_passed"], clean_b["privacy_audit"])
        with mock.patch.dict(os.environ, {"USERNAME": "bob"}):
            pa = run_privacy_self_audit(b'{"note":"owned by bob"}', redact_mode="strict")
            self.assertFalse(pa["self_audit_passed"])

        # Reject NaN and bad JSON types safely
        nan_file = self.tmp / "nan.json"
        nan_file.write_text('{"schema": "conv-mesh-diag/v1", "bug_fingerprint": NaN}', encoding="utf-8")
        r_nan = triage_bundle_file(nan_file)
        self.assertFalse(r_nan["ok"])
        self.assertIn("reason", r_nan)
        self.assertIn("Reason:", format_triage_markdown(r_nan))
        r_bad_type = triage_bundle_dict({"schema": "conv-mesh-diag/v1", "protocol_events": 123})
        self.assertFalse(r_bad_type["ok"])
        self.assertIn("INVALID_FIELD_TYPE", r_bad_type["reason"])

        # A2A URL strict stdio allowlist, capabilities.extensions, and dynamic version
        bad_url = "https" + "://evil.example/a2a"
        card = build_local_agent_card(project_root=self.tmp, transport_url=bad_url)
        self.assertEqual(card["url"], "stdio://conv-mesh-mcp")
        self.assertEqual(card["version"], conv_mesh.__version__)
        self.assertIn("extensions", card["capabilities"])
        self.assertIn("conv_mesh", card["capabilities"]["extensions"])

    def test_hooks_installers_and_mcp(self) -> None:
        from conv_mesh.config import CommandRule
        from conv_mesh.hooks.cli import INIT_PRESETS, main as cli_main
        from conv_mesh.hooks.ide_installers import _strip_jsonc, apply_ide_configs
        from conv_mesh.hooks.pretool import evaluate_payload
        from conv_mesh.hooks.shell_parser import extract_invoked_commands, match_command_rules
        from conv_mesh.hooks.wire_adapter import adapt_hook_output, is_file_edit_tool, normalize_hook_input
        from conv_mesh.mcp.server import TOOLS, McpSession, process_jsonrpc_message
        from conv_mesh.paths import _has_reparse_conv_mesh_storage, resolve_git_common_dir
        from conv_mesh.sqlite_backend import SqliteLocalBackend
        from conv_mesh.workspace_audit import audit_workspace

        self.assertEqual(len(TOOLS), 11)

        # Storage path check covers .git/conv-mesh/hardware_profile.json without crashing
        self.assertIsInstance(_has_reparse_conv_mesh_storage(self.tmp / ".git"), bool)
        reparse_repo = self.tmp / "reparse_hw_repo"
        reparse_repo.mkdir()
        _init_git_repo_fast(reparse_repo)
        self.assertFalse(_has_reparse_conv_mesh_storage(reparse_repo / ".git"))

        # String-aware JSONC stripping preserves ,} and ,] inside string literals
        raw_jsonc = '{\n  // comment\n  "pattern": "foo,} and [,]",\n  "ok": true,\n}\n'
        parsed = json.loads(_strip_jsonc(raw_jsonc))
        self.assertEqual(parsed["pattern"], "foo,} and [,]")

        # Installer contracts across IDEs
        ides_csv = ",".join(["claude-code", "cursor", "codex", "antigravity", "goose"])
        apply_ide_configs(self.tmp, ides_csv, mcp_entrypoint="python -m conv_mesh.mcp.server")
        ag_hooks = json.loads((self.tmp / ".agents" / "hooks.json").read_text(encoding="utf-8"))
        self.assertIn("conv-mesh", ag_hooks)
        self.assertNotIn("hooks", ag_hooks)
        self.assertFalse((self.tmp / ".agents" / "mcp_config.json").exists())
        ag_plugin_dir = self.tmp / ".agents" / "plugins" / "conv-mesh"
        self.assertTrue((ag_plugin_dir / "plugin.json").is_file())
        ag_pjson = json.loads((ag_plugin_dir / "plugin.json").read_text(encoding="utf-8"))
        ag_prompts = ag_pjson.get("suggestedPrompts") or []
        self.assertEqual(len(ag_prompts), 3)
        self.assertFalse(any("mesh_open_panel" in str(p) for p in ag_prompts))
        ag_mcp = json.loads((ag_plugin_dir / "mcp_config.json").read_text(encoding="utf-8"))
        self.assertEqual(ag_mcp["mcpServers"]["conv-mesh"]["command"], "python")
        self.assertEqual(ag_mcp["mcpServers"]["conv-mesh"]["args"], ["-m", "conv_mesh.mcp.server"])

        claude_cfg = json.loads((self.tmp / ".claude" / "settings.local.json").read_text(encoding="utf-8"))
        claude_matcher = claude_cfg["hooks"]["PreToolUse"][0]["matcher"]
        self.assertEqual(claude_matcher, "")
        re.compile(claude_matcher)

        cur_hooks = json.loads((self.tmp / ".cursor" / "hooks.json").read_text(encoding="utf-8"))
        self.assertIn("preToolUse", cur_hooks["hooks"])
        self.assertNotIn("beforeShellExecution", cur_hooks["hooks"])
        self.assertIn("afterShellExecution", cur_hooks["hooks"])

        self.assertTrue((self.tmp / ".codex" / "config.toml").is_file())
        self.assertFalse((self.tmp / ".codex" / "conv_mesh_mcp.toml").exists())
        (self.tmp / ".codex" / "config.toml").write_text("bad = [toml", encoding="utf-8")
        with self.assertRaises(ValueError):
            apply_ide_configs(self.tmp, "codex")

        # Wire adapter tool names, OCC lock enforcement, error normalization, output sanitization
        self.assertTrue(is_file_edit_tool("StrReplace"))
        self.assertTrue(is_file_edit_tool("Delete"))
        self.assertTrue(is_file_edit_tool("replace_string_in_file"))
        norm_sr = normalize_hook_input({"tool_name": "StrReplace", "tool_input": {"path": "app.py"}, "exitCode": 2})
        self.assertTrue(is_file_edit_tool(norm_sr["tool_name"]))
        self.assertIn("app.py", norm_sr["target_files"])
        self.assertTrue(norm_sr["has_error"])
        norm_tr = normalize_hook_input({"tool_name": "Bash", "tool_response": {"is_error": True}})
        self.assertTrue(norm_tr["has_error"])
        norm_st = normalize_hook_input({"tool_name": "Bash", "status": "error"})
        self.assertTrue(norm_st["has_error"])

        db_occ = self.tmp / ".git" / "conv-mesh" / "occ_wire.db"
        occ_backend = SqliteLocalBackend(db_path=db_occ, project_root=self.tmp)
        self.assertTrue(occ_backend.claim_manifest("Cargo.lock", "cid_holder", ttl_sec=30.0).allowed)
        for tool_nm in ("StrReplace", "Delete", "replace_string_in_file"):
            occ_res = evaluate_payload(
                {
                    "tool_name": tool_nm,
                    "tool_input": {"file_path": str(self.tmp / "Cargo.lock")},
                    "session_id": "cid_intruder",
                    "cwd": str(self.tmp),
                },
                project_root=self.tmp,
                db_path=db_occ,
            )
            self.assertNotEqual(occ_res.get("decision"), "allow", f"{tool_nm} bypassed OCC lock")

        out_codex = adapt_hook_output(
            {"codex_session_id": "t1"},
            {"decision": "allow", "shared_collision": True, "peer_cid": "p1", "additionalContext": "hi"},
            hook_event="PreToolUse",
        )
        self.assertNotIn("shared_collision", out_codex)
        self.assertNotIn("peer_cid", out_codex)

        # _cmd_pretool error fallback formats per host
        buf = StringIO()
        with (
            mock.patch("sys.stdin", StringIO('{"tool_name":"Bash","hook_event_name":"PreToolUse","tool_input":{"command":"pytest"}}')),
            mock.patch("conv_mesh.hooks.pretool.evaluate_payload", side_effect=RuntimeError("boom")),
            mock.patch("sys.stdout", buf),
        ):
            rc = cli_main(["pretool", "--repo", str(self.tmp)])
        self.assertEqual(rc, 0)
        self.assertIn("hookSpecificOutput", json.loads(buf.getvalue()))

        # Shell wrapper parsing + positional args + git rule + INIT_PRESETS
        p_uv = extract_invoked_commands("uv run pytest -q")
        self.assertEqual(p_uv[0]["command_name"], "pytest")
        p_poetry = extract_invoked_commands("poetry run pytest -q")
        self.assertEqual(p_poetry[0]["command_name"], "pytest")
        p_to = extract_invoked_commands("timeout 30 npx jest")
        self.assertEqual(p_to[0]["command_name"], "jest")
        p_wsl = extract_invoked_commands("wsl -d Ubuntu-24.04 -- cargo test")
        self.assertEqual(p_wsl[0]["command_name"], "cargo")

        cargo_rule = CommandRule(slot="cargo_test", command_names=("cargo",), arg_globs=("test*",))
        self.assertEqual(len(match_command_rules("bash -c 'cargo test' _ arg1", [cargo_rule])), 1)
        self.assertEqual(len(match_command_rules("powershell -Command 'cargo test' -Verbose", [cargo_rule])), 1)
        git_rule = CommandRule(slot="git_push", command_names=("git",), arg_globs=("push*",))
        self.assertEqual(len(match_command_rules("git push origin main", [git_rule])), 1)
        self.assertIn('"build"', INIT_PRESETS["go-service"])
        self.assertNotIn('"nvidia-smi"', INIT_PRESETS["python-gpu"])

        # Workspace audit CONV_MESH_GPU_PROBE=off and read-only doctor + audit --json
        with mock.patch.dict(os.environ, {"CONV_MESH_GPU_PROBE": "off"}):
            aud_off = audit_workspace(self.tmp, gpu_probe_tool_override="nvidia-smi")
        gpu_chk = next(c for c in aud_off["checks"] if c["id"] == "hardware_gpu_guard")
        self.assertLess(gpu_chk["score"], 10)
        self.assertNotEqual(gpu_chk["status"], "pass")

        ro_repo = self.tmp / "ro_doc_repo"
        ro_repo.mkdir()
        _init_git_repo_fast(ro_repo)
        doc_buf = StringIO()
        with mock.patch("sys.stdout", doc_buf):
            rc_doc = cli_main(["doctor", str(ro_repo), "--json"])
        self.assertEqual(rc_doc, 0)
        doc_res = json.loads(doc_buf.getvalue())
        self.assertTrue(doc_res["read_only"])
        self.assertFalse((ro_repo / ".git" / "conv-mesh" / "mesh.db").exists())
        self.assertFalse((ro_repo / ".git" / "conv-mesh" / "hardware_profile.json").exists())

        aud_buf = StringIO()
        with mock.patch("sys.stdout", aud_buf):
            rc_aud = cli_main(["audit", str(ro_repo), "--json"])
        self.assertEqual(rc_aud, 0)
        self.assertIn("score", json.loads(aud_buf.getvalue()))

        # MCP protocol negotiation, dead-capability cleanup, and empty-roots UI handling
        sess = McpSession()
        sess.client_supports_roots = True
        init_resp = process_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {"roots": {}}},
            },
            session=sess,
        )
        self.assertEqual(init_resp["result"]["protocolVersion"], "2025-06-18")
        res_caps = init_resp["result"]["capabilities"].get("resources") or {}
        self.assertFalse(res_caps.get("subscribe", False))
        self.assertFalse(res_caps.get("listChanged", False))
        sess.update_declared_roots([])

        panel_resp = process_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "mesh_open_panel", "arguments": {}}},
            session=sess,
        )
        panel_payload = panel_resp["result"]["structuredContent"]
        self.assertTrue(panel_payload["ok"])
        self.assertFalse(panel_payload["workspace_selected"])

        snap_resp = process_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "mesh_app_snapshot", "arguments": {}}},
            session=sess,
        )
        snap_payload = snap_resp["result"]["structuredContent"]
        self.assertTrue(snap_payload["ok"])
        self.assertFalse(snap_payload["workspace_selected"])

        write_resp = process_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "mesh_claim_slot", "arguments": {"slot_name": "gpu_train"}},
            },
            session=sess,
        )
        self.assertTrue("error" in write_resp or bool((write_resp.get("result") or {}).get("isError")))

    def test_benchmark_axis1_quick(self) -> None:
        bench_dir = PKG_ROOT / "benchmarks"
        if str(bench_dir) not in sys.path:
            sys.path.insert(0, str(bench_dir))
        import run_benchmarks

        ax1 = run_benchmarks.run_axis1_hook_startup(self.tmp, quick=True)
        self.assertEqual(ax1["flags"], ["-I", "-S", "-O"])
        self.assertTrue(ax1["interleaved"])
        self.assertGreater(ax1["profile_a_s_o_ms"]["p50"], 0.0)

    def test_pkg_hardware_safety_guards(self) -> None:
        from conv_mesh.health import (
            _extract_amd_static_total_vram_mb,
            detect_host_hardware_profile,
            load_hardware_profile,
            resolve_hardware_profile_path,
            save_hardware_profile,
        )
        from conv_mesh.hooks.cli import main as cli_main
        from conv_mesh.workspace_audit import audit_workspace, detect_repo_stacks

        # amd-smi static --asic --json without vram_used
        amd_static = json.dumps(
            [{"asic": {"market_name": "AMD Radeon RX 7900 GRE"}, "vram": {"size": {"value": 16384, "unit": "MB"}}}]
        )
        self.assertAlmostEqual(_extract_amd_static_total_vram_mb(json.loads(amd_static)), 16384.0, places=1)

        # Pure Python repo without ML/GPU manifest does not detect gpu stack even when host has GPU
        pure_repo = self.tmp / "pure_repo"
        pure_repo.mkdir()
        _init_git_repo_fast(pure_repo)
        (pure_repo / "pyproject.toml").write_text('[project]\nname = "pure-lib"\nversion = "0.1.0"\n', encoding="utf-8")
        self.assertEqual(detect_repo_stacks(pure_repo), ["python"])
        aud = audit_workspace(pure_repo)
        self.assertEqual(aud["detected_stacks"], ["python"])

        # doctor is read-only by default (does not write hardware_profile.json)
        db_p = pure_repo / ".git" / "conv-mesh" / "mesh.db"
        hw_p = resolve_hardware_profile_path(db_p)
        buf = StringIO()
        with mock.patch("sys.stdout", buf):
            cli_main(["doctor", str(pure_repo), "--json"])
        self.assertFalse(hw_p.exists())

    def test_symlink_reparse_conv_mesh_storage_rejected(self) -> None:
        from conv_mesh.paths import _has_reparse_conv_mesh_storage, resolve_git_common_dir

        reparse_repo = self.tmp / "reparse_hw_repo_sym"
        reparse_repo.mkdir()
        _init_git_repo_fast(reparse_repo)
        outside_hw = self.tmp / "outside_hw.json"
        outside_hw.write_text("{}\n", encoding="utf-8")
        cm_dir = reparse_repo / ".git" / "conv-mesh"
        cm_dir.mkdir(parents=True, exist_ok=True)
        sym_hw = cm_dir / "hardware_profile.json"
        try:
            os.symlink(str(outside_hw), str(sym_hw))
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlink creation unavailable on host: {exc}")
        self.assertTrue(_has_reparse_conv_mesh_storage(reparse_repo / ".git"))
        git_info = resolve_git_common_dir(reparse_repo)
        self.assertFalse(git_info.is_git_repo)
        self.assertEqual(git_info.validation_error, "REPARSE_CONV_MESH_DIR_REJECTED")

    def test_pkg_symlink_hardware_profile_rejected(self) -> None:
        from conv_mesh.health import (
            detect_host_hardware_profile,
            load_hardware_profile,
            save_hardware_profile,
        )

        outside = self.tmp / "outside.json"
        link_p = self.tmp / "sym_hw.json"
        prof = detect_host_hardware_profile(use_cache=False)
        try:
            os.symlink(str(outside), str(link_p))
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlink creation unavailable on host: {exc}")
        with self.assertRaises(ValueError):
            save_hardware_profile(prof, link_p)
        self.assertIsNone(load_hardware_profile(link_p))


class TestOpsecIdentifierGuard(unittest.TestCase):
    def test_no_internal_qa_identifiers_in_package(self) -> None:
        exts = {".py", ".md", ".toml", ".yml", ".cff", ".json"}
        # Build regex tokens dynamically so this guard definition does not self-match.
        pat = re.compile(
            r"(?:" + "e" + r"xp\d{3}|(?<![a-z0-9])" + r"(?:s?q)" + r"\d{2}(?![a-z0-9]))",
            re.IGNORECASE,
        )
        hits: List[str] = []
        for path in sorted(PKG_ROOT.rglob("*")):
            if not path.is_file() or path.suffix not in exts:
                continue
            if any(part in (".git", "__pycache__", ".pytest_cache") for part in path.parts):
                continue
            rel = path.relative_to(PKG_ROOT).as_posix()
            for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
                if pat.search(line):
                    hits.append(f"{rel}:{lineno}: {line.strip()[:120]}")
        self.assertEqual(hits, [], "Internal QA/experiment identifier leak(s) found:\n" + "\n".join(hits))


if __name__ == "__main__":
    unittest.main()
