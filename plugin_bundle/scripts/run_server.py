#!/usr/bin/env python3
import os
import sys

def _run() -> int:
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", write_through=True)
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.environ.get("PLUGIN_ROOT") or os.path.dirname(here))
    for cand in (
        os.path.join(os.path.dirname(root), "src"),
        os.path.join(root, "vendor"),
        os.path.join(root, "scripts", "_vendor"),
    ):
        if os.path.isdir(cand) and cand not in sys.path:
            sys.path.insert(0, cand)
    if os.environ.get("PLUGIN_DATA"):
        os.environ.setdefault("CONV_MESH_DATA_DIR", os.environ["PLUGIN_DATA"])
    from conv_mesh.mcp.server import main
    return int(main() or 0)

if __name__ == "__main__":
    raise SystemExit(_run())
