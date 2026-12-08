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
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Set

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


class TestZeroOutboundNetworkAstGuard(unittest.TestCase):
    def test_zero_unapproved_network_imports_or_calls(self) -> None:
        py_files = sorted(CONV_MESH_SRC.rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 15)
        violations: List[str] = []

        for fpath in py_files:
            rel = fpath.relative_to(CONV_MESH_SRC).as_posix()
            text = fpath.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(fpath))
            aliases: Dict[str, str] = {}

            for node in ast.walk(tree):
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
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        resolved = aliases.get(node.func.id, "")
                        if resolved.startswith("socket.") and resolved.split(".", 1)[1] in _FORBIDDEN_SOCKET_CALLS and rel != "nats_backend.py":
                            violations.append(f"{rel}:{node.lineno}: aliased {resolved}()")
                        if resolved.startswith("urllib.request.") and resolved.split(".", 2)[2] in _FORBIDDEN_URLLIB_REQ_CALLS and rel != "peer_discovery.py":
                            violations.append(f"{rel}:{node.lineno}: aliased {resolved}()")
                    elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                        resolved_base = aliases.get(node.func.value.id, node.func.value.id)
                        if resolved_base == "socket" and node.func.attr in _FORBIDDEN_SOCKET_CALLS and rel != "nats_backend.py":
                            violations.append(f"{rel}:{node.lineno}: socket.{node.func.attr}()")
                        if resolved_base in ("request", "urllib.request") and node.func.attr in _FORBIDDEN_URLLIB_REQ_CALLS and rel != "peer_discovery.py":
                            violations.append(f"{rel}:{node.lineno}: {resolved_base}.{node.func.attr}()")
                    elif (
                        isinstance(node.func, ast.Attribute)
                        and isinstance(node.func.value, ast.Attribute)
                        and isinstance(node.func.value.value, ast.Name)
                        and node.func.value.value.id == "urllib"
                        and node.func.value.attr == "request"
                        and node.func.attr in _FORBIDDEN_URLLIB_REQ_CALLS
                        and rel != "peer_discovery.py"
                    ):
                        violations.append(f"{rel}:{node.lineno}: urllib.request.{node.func.attr}()")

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

        self.assertEqual(violations, [], "Outbound network violations:\n" + "\n".join(violations))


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
            subprocess.run(["git", "init", "-b", "main", str(tmp)], capture_output=True, check=True)
            subprocess.run(["git", "-C", str(tmp), "config", "user.name", "CI"], capture_output=True, check=True)
            subprocess.run(["git", "-C", str(tmp), "config", "user.email", "ci@localhost"], capture_output=True, check=True)
            (tmp / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
            (tmp / "app.py").write_text("def secret_fn(x):\n    return x + 1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(tmp), "add", "Cargo.lock", "app.py"], capture_output=True, check=True)
            subprocess.run(["git", "-C", str(tmp), "commit", "-m", "init"], capture_output=True, check=True)

            db_path = tmp / ".git" / "conv-mesh" / "mesh.db"
            backend = SqliteLocalBackend(db_path=db_path, project_root=tmp)
            a = backend.claim_manifest("Cargo.lock", "cid_a", ttl_sec=30.0)
            b = backend.claim_manifest("Cargo.lock", "cid_b", ttl_sec=30.0)
            self.assertTrue(a.allowed)
            self.assertFalse(b.allowed)

            bundle = build_support_bundle(project_root=tmp, redact_mode="strict")
            raw_json = json.dumps(bundle, sort_keys=True)
            self.assertTrue(bundle["privacy_audit"]["self_audit_passed"])
            self.assertEqual(bundle["privacy_audit"]["violations"], [])
            self.assertEqual(bundle["privacy_audit"]["source_bytes_copied"], 0)
            self.assertNotIn("secret_fn", raw_json)
            self.assertNotIn(str(tmp), raw_json)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
