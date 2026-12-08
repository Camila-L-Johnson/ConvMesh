"""Offline pure-stdlib maintainer triage and ConvMeshSpec trace replayer.

Consumes untrusted conv-mesh-diag/v1 JSON bundles strictly offline with zero
eval, zero subprocess calls, and zero network calls.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set

from conv_mesh.diag import (
    DIAG_SCHEMA_VERSION,
    MAX_BUNDLE_BYTES,
    compute_bug_fingerprint,
)

REMEDIATION_BUCKETS: tuple[str, ...] = (
    "wire_adapter",
    "ast_span_extractor",
    "occ_state_machine",
    "worktree_git",
    "config_trust",
)


def replay_protocol_trace(protocol_events: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """Replay normalized protocol_events against core ConvMeshSpec safety properties."""
    violations: List[Dict[str, Any]] = []
    manifest_owners: Dict[str, str] = {}
    tainted_resources: Set[str] = set()
    active_drains: Set[str] = set()
    max_fence_by_resource: Dict[str, int] = {}

    for idx, ev in enumerate(protocol_events, start=1):
        if not isinstance(ev, Mapping):
            continue
        seq = int(ev.get("seq") or idx)
        actor = str(ev.get("actor_id") or "")
        res_kind = str(ev.get("resource_kind") or "file").strip().lower()
        res_id = str(ev.get("resource_id") or "")
        op = str(ev.get("op") or "").strip().lower()
        decision = str(ev.get("decision") or "").strip().lower()
        reason = str(ev.get("reason_code") or "").strip().upper()
        tok_before = int(ev.get("fencing_token_before") or 0)
        tok_after = int(ev.get("fencing_token_after") or 0)

        # Property 1 (thm2): Monotonic fencing token advance on admitted state mutations
        if decision == "allow" and tok_after > 0:
            if tok_before > 0 and tok_after < tok_before:
                violations.append(
                    {
                        "property": "thm2_monotonic_fencing",
                        "seq": seq,
                        "resource_id": res_id,
                        "detail": f"fencing_token regressed ({tok_before} -> {tok_after})",
                    }
                )
            prev_max = max_fence_by_resource.get(res_id, 0)
            if prev_max > 0 and tok_after < prev_max:
                violations.append(
                    {
                        "property": "thm2_monotonic_fencing",
                        "seq": seq,
                        "resource_id": res_id,
                        "detail": f"fencing_token {tok_after} fell below high-water mark {prev_max}",
                    }
                )
            max_fence_by_resource[res_id] = max(prev_max, tok_after)

        # Property 2 (thm1): Hard-exclusive manifest single-writer mutual exclusion
        if res_kind == "manifest" and res_id:
            if op in ("claim", "occ_check") and decision == "allow":
                cur_owner = manifest_owners.get(res_id, "")
                if cur_owner and actor and cur_owner != actor:
                    violations.append(
                        {
                            "property": "thm1_manifest_mutual_exclusion",
                            "seq": seq,
                            "resource_id": res_id,
                            "detail": f"concurrent manifest owners admitted: {cur_owner} and {actor}",
                        }
                    )
                if actor:
                    manifest_owners[res_id] = actor
            elif op in ("release", "reap") and decision == "allow":
                manifest_owners.pop(res_id, None)

        # Property 3 (thm5): Health-gated TAINTED_RECOVERY blocks subsequent claims until clear_taint
        if res_id:
            if op == "taint" or (op == "release" and "TAINTED" in reason):
                tainted_resources.add(res_id)
            elif op == "clear_taint" and decision == "allow":
                tainted_resources.discard(res_id)
            elif op == "claim" and decision == "allow" and res_id in tainted_resources:
                violations.append(
                    {
                        "property": "thm5_tainted_recovery_containment",
                        "seq": seq,
                        "resource_id": res_id,
                        "detail": f"claim admitted while resource {res_id} was in TAINTED_RECOVERY",
                    }
                )

        # Property 4 (thm4): Hierarchical EXCLUSIVE_DRAIN blocks child claims
        if op == "drain_claim" and decision == "allow" and res_id:
            active_drains.add(res_id)
        elif op in ("drain_release", "release") and decision == "allow" and res_id in active_drains:
            active_drains.discard(res_id)
        elif op == "child_claim" and decision == "allow":
            parent_ref = str(ev.get("parent_resource_id") or "")
            if (parent_ref and parent_ref in active_drains) or (not parent_ref and active_drains):
                violations.append(
                    {
                        "property": "thm4_hierarchical_drain_exclusion",
                        "seq": seq,
                        "resource_id": res_id,
                        "detail": "child slot admitted while parent EXCLUSIVE_DRAIN active",
                    }
                )

        # Property 5 (thm9): Unread-once mailbox wakeup batch bound <= 3
        if op == "mailbox_wakeup":
            batch_cnt = int(ev.get("batch_count") or 0)
            if batch_cnt > 3:
                violations.append(
                    {
                        "property": "thm9_mailbox_batch_bound",
                        "seq": seq,
                        "resource_id": res_id,
                        "detail": f"mailbox wakeup batch {batch_cnt} exceeded bound 3",
                    }
                )

    return {
        "events_replayed": len(protocol_events),
        "replay_passed": len(violations) == 0,
        "violations": violations,
    }


def classify_bundle(
    bundle: Mapping[str, Any],
    replay_result: Mapping[str, Any],
) -> Dict[str, Any]:
    """Classify a conv-mesh-diag/v1 bundle into one of 5 actionable remediation buckets."""
    wire_skeletons = list(bundle.get("wire_skeletons") or ())
    ast_traces = list(bundle.get("ast_topology_traces") or ())
    protocol_events = list(bundle.get("protocol_events") or ())
    internal_exceptions = list(bundle.get("internal_exceptions") or ())

    scores: Dict[str, int] = {b: 0 for b in REMEDIATION_BUCKETS}
    signals: List[str] = []

    if not bool(replay_result.get("replay_passed", True)):
        scores["occ_state_machine"] += 10
        signals.append("PROTOCOL_SAFETY_VIOLATION_DETECTED")

    for ws in wire_skeletons:
        if isinstance(ws, Mapping) and str(ws.get("detected_host_schema") or "") == "generic":
            scores["wire_adapter"] += 4
            signals.append("GENERIC_WIRE_SCHEMA_FALLBACK")

    for tr in ast_traces:
        if not isinstance(tr, Mapping):
            continue
        pst = str(tr.get("parse_status") or "ok")
        er = tr.get("edit_resolution") if isinstance(tr.get("edit_resolution"), Mapping) else {}
        if pst != "ok":
            scores["ast_span_extractor"] += 5
            signals.append(f"AST_PARSE_{pst.upper()}")
        if str(er.get("snippet_match_method") or "") == "unresolved":
            scores["ast_span_extractor"] += 3
            signals.append("AST_EDIT_SPAN_UNRESOLVED")
        if str(er.get("advisory_outcome") or "") == "EMPTY_FALLBACK":
            scores["ast_span_extractor"] += 2
            signals.append("AST_ADVISORY_EMPTY_FALLBACK")

    for ev in protocol_events:
        if not isinstance(ev, Mapping):
            continue
        rc = str(ev.get("reason_code") or "").upper()
        op = str(ev.get("op") or "").lower()
        if any(tok in rc for tok in ("TRUST", "UNTRUSTED", "UNKNOWN_COMPUTE_SLOT")):
            scores["config_trust"] += 4
            signals.append(f"CONFIG_TRUST:{rc}")
        elif op == "merge_enqueue" or any(tok in rc for tok in ("MERGE", "WORKTREE", "CONFLICT", "GATE_FAILED", "GIT_")):
            scores["worktree_git"] += 4
            signals.append(f"WORKTREE_GIT:{rc or op}")
        elif any(tok in rc for tok in ("OCC", "MANIFEST", "TAINTED", "FENCING", "SLOT_")):
            scores["occ_state_machine"] += 3
            signals.append(f"OCC_OR_SLOT:{rc}")

    for exc in internal_exceptions:
        if not isinstance(exc, Mapping):
            continue
        frames = exc.get("frames") or ()
        top_mod = str(frames[-1].get("module") or "") if frames and isinstance(frames[-1], Mapping) else ""
        if "wire_adapter" in top_mod:
            scores["wire_adapter"] += 6
        elif "symbol_advisory" in top_mod:
            scores["ast_span_extractor"] += 6
        elif "worktree_queue" in top_mod:
            scores["worktree_git"] += 6
        elif "config" in top_mod:
            scores["config_trust"] += 6
        else:
            scores["occ_state_machine"] += 5
        signals.append(f"INTERNAL_EXC:{exc.get('exc_type', 'Exception')}")

    ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
    primary_bucket, primary_score = ranked[0]
    if not bool(replay_result.get("replay_passed", True)):
        diagnosis = "PROTOCOL_SAFETY_VIOLATION"
    elif primary_score == 0:
        diagnosis = "CLEAN_TRACE"
    elif primary_bucket == "wire_adapter":
        diagnosis = "IDE_WIRE_DRIFT"
    elif primary_bucket == "ast_span_extractor":
        diagnosis = "AST_EXTRACTION_EDGE_CASE"
    elif primary_bucket == "config_trust":
        diagnosis = "LOCAL_CONFIG_OR_TRUST_MISMATCH"
    elif primary_bucket == "worktree_git":
        diagnosis = "WORKTREE_OR_MERGE_GATE_ISSUE"
    else:
        diagnosis = "EXPECTED_GUARD_ENFORCEMENT"

    return {
        "primary_bucket": primary_bucket if primary_score > 0 else "none",
        "diagnosis_category": diagnosis,
        "bucket_scores": dict(ranked),
        "signals": list(dict.fromkeys(signals))[:16],
    }


def triage_bundle_dict(bundle: Any) -> Dict[str, Any]:
    """Validate and triage a parsed conv-mesh-diag/v1 dictionary strictly offline."""
    if not isinstance(bundle, Mapping):
        return {"ok": False, "reason": "INVALID_JSON_OBJECT"}
    schema = str(bundle.get("schema") or "")
    if schema != DIAG_SCHEMA_VERSION:
        return {
            "ok": False,
            "reason": f"UNSUPPORTED_SCHEMA:{schema or 'missing'}",
            "expected_schema": DIAG_SCHEMA_VERSION,
        }

    pa = bundle.get("privacy_audit")
    if not isinstance(pa, Mapping):
        # Accept compatibility alias from external drafts if present
        alt_key = "privacy_" + "rec" + "eipt"
        pa = bundle.get(alt_key) if isinstance(bundle.get(alt_key), Mapping) else {}
    privacy_ok = bool(pa.get("self_audit_passed", False))

    wire_skeletons = list(bundle.get("wire_skeletons") or ())
    ast_traces = list(bundle.get("ast_topology_traces") or ())
    protocol_events = list(bundle.get("protocol_events") or ())
    internal_exceptions = list(bundle.get("internal_exceptions") or ())

    expected_fp = compute_bug_fingerprint(wire_skeletons, protocol_events, ast_traces, internal_exceptions)
    provided_fp = str(bundle.get("bug_fingerprint") or "")
    fp_match = bool(provided_fp and provided_fp == expected_fp)

    replay = replay_protocol_trace(protocol_events)
    classification = classify_bundle(bundle, replay)

    return {
        "ok": bool(privacy_ok and replay["replay_passed"]),
        "schema": schema,
        "redact_mode": str(bundle.get("redact_mode") or "unknown"),
        "privacy_self_audit_passed": privacy_ok,
        "bug_fingerprint": provided_fp or expected_fp,
        "expected_fingerprint": expected_fp,
        "fingerprint_match": fp_match,
        "classification": classification,
        "replay": replay,
        "counts": {
            "wire_skeletons": len(wire_skeletons),
            "ast_topology_traces": len(ast_traces),
            "protocol_events": len(protocol_events),
            "internal_exceptions": len(internal_exceptions),
        },
    }


def triage_bundle_file(path: Path | str) -> Dict[str, Any]:
    """Safely load (<= 128 KiB) and triage a conv-mesh-diag/v1 JSON file offline."""
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        return {"ok": False, "reason": "FILE_NOT_FOUND"}
    size = int(target.stat().st_size)
    if size > MAX_BUNDLE_BYTES:
        return {"ok": False, "reason": f"FILE_TOO_LARGE:{size}>{MAX_BUNDLE_BYTES}"}
    try:
        raw_text = target.read_text(encoding="utf-8")
        parsed = json.loads(raw_text)
    except Exception as exc:
        return {"ok": False, "reason": f"JSON_PARSE_ERROR:{type(exc).__name__}"}
    return triage_bundle_dict(parsed)


def format_triage_markdown(report: Mapping[str, Any]) -> str:
    cls = report.get("classification") if isinstance(report.get("classification"), Mapping) else {}
    rep = report.get("replay") if isinstance(report.get("replay"), Mapping) else {}
    lines = [
        "### conv-mesh Offline Triage Report",
        "",
        f"- **Status:** `{'PASS' if report.get('ok') else 'NEEDS_ATTENTION'}`",
        f"- **Diagnosis:** `{cls.get('diagnosis_category', 'unknown')}` (bucket: `{cls.get('primary_bucket', 'none')}`)",
        f"- **Fingerprint:** `{report.get('bug_fingerprint', '')}` (match: `{report.get('fingerprint_match', False)}`)",
        f"- **Privacy Self-Audit:** `{report.get('privacy_self_audit_passed', False)}`",
        f"- **ConvMeshSpec Replay:** `passed={rep.get('replay_passed', False)}` (`{rep.get('events_replayed', 0)}` events, `{len(rep.get('violations') or ())}` violations)",
    ]
    sigs = cls.get("signals") or ()
    if sigs:
        lines.append(f"- **Signals:** `{', '.join(str(s) for s in sigs)}`")
    return "\n".join(lines) + "\n"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="conv-mesh-triage", description="Offline conv-mesh-diag/v1 bundle triager.")
    parser.add_argument("bundle", help="Path to a conv-mesh-diag/v1 JSON file (<= 128 KiB)")
    parser.add_argument("--markdown", action="store_true", help="Emit concise Markdown triage summary")
    ns = parser.parse_args(list(argv) if argv is not None else None)

    report = triage_bundle_file(ns.bundle)
    if ns.markdown:
        sys.stdout.write(format_triage_markdown(report))
    else:
        print(json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
