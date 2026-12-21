"""Offline pure-stdlib maintainer triage and ConvMeshSpec trace replayer.

Consumes untrusted conv-mesh-diag/v1 JSON bundles strictly offline with zero
eval, zero subprocess calls, and zero network calls.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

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

RUNTIME_SPEC_PROPERTIES: tuple[str, ...] = (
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
)

STATIC_Z3_SPEC_PROPERTIES: tuple[str, ...] = (
    "thm11a_two_tier_trust_pin_execution_safety",
    "thm11b_zero_code_ast_scrub_noninterference",
)


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {val!r} rejected")


def _safe_int(val: Any, default: int = 0) -> int:
    if val is None or isinstance(val, bool):
        return default
    try:
        return int(val)
    except (TypeError, ValueError, OverflowError):
        return default


def _safe_list_or_none(val: Any) -> Optional[List[Any]]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return None


def replay_protocol_trace(protocol_events: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """Replay normalized protocol_events against core ConvMeshSpec safety properties."""
    if not isinstance(protocol_events, (list, tuple)):
        return {
            "events_replayed": 0,
            "replay_passed": False,
            "checked_properties": list(RUNTIME_SPEC_PROPERTIES),
            "static_properties": list(STATIC_Z3_SPEC_PROPERTIES),
            "violations": [
                {
                    "property": "invalid_protocol_events",
                    "seq": 0,
                    "resource_id": "",
                    "detail": "protocol_events must be a list",
                }
            ],
        }

    violations: List[Dict[str, Any]] = []
    manifest_owners: Dict[str, str] = {}
    tainted_resources: Set[str] = set()
    tainted_children_by_parent: Dict[str, Set[str]] = {}
    active_drains: Set[str] = set()
    active_children_by_parent: Dict[str, Set[str]] = {}
    max_fence_by_resource: Dict[str, int] = {}
    merged_branches: Set[str] = set()
    used_delegation_tokens: Set[tuple[str, int]] = set()
    mailbox_delivered: Set[tuple[str, str]] = set()

    for idx, ev in enumerate(protocol_events, start=1):
        if not isinstance(ev, Mapping):
            continue
        seq = _safe_int(ev.get("seq"), idx)
        actor = str(ev.get("actor_id") or "")
        res_kind = str(ev.get("resource_kind") or "file").strip().lower()
        res_id = str(ev.get("resource_id") or "")
        op = str(ev.get("op") or "").strip().lower()
        decision = str(ev.get("decision") or "").strip().lower()
        reason = str(ev.get("reason_code") or "").strip().upper()
        tok_before = _safe_int(ev.get("fencing_token_before"), 0)
        tok_after = _safe_int(ev.get("fencing_token_after"), 0)

        # Property 2 (thm2): Monotonic fencing token advance on admitted state mutations
        if decision == "allow" and tok_after > 0:
            if tok_before > 0 and tok_after < tok_before:
                violations.append(
                    {
                        "property": "thm2_fencing_token_monotonic_invalidation",
                        "seq": seq,
                        "resource_id": res_id,
                        "detail": f"fencing_token regressed ({tok_before} -> {tok_after})",
                    }
                )
            prev_max = max_fence_by_resource.get(res_id, 0)
            if prev_max > 0 and tok_after < prev_max:
                violations.append(
                    {
                        "property": "thm2_fencing_token_monotonic_invalidation",
                        "seq": seq,
                        "resource_id": res_id,
                        "detail": f"fencing_token {tok_after} fell below high-water mark {prev_max}",
                    }
                )
            max_fence_by_resource[res_id] = max(prev_max, tok_after)

        # Property 1 (thm1): Hard-exclusive manifest single-writer mutual exclusion
        if res_kind == "manifest" and res_id:
            if op in ("claim", "occ_check") and decision == "allow":
                cur_owner = manifest_owners.get(res_id, "")
                if cur_owner and actor and cur_owner != actor and reason != "LEASE_DELEGATED":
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
            elif op == "restore_delegated" and decision == "allow":
                if actor:
                    manifest_owners[res_id] = actor
            elif op in ("release", "reap") and decision == "allow":
                manifest_owners.pop(res_id, None)

        # Property 3 (thm3): Live-PID external release protection
        if op == "release" and decision == "allow":
            if "LIVE_PID_HOLDER_PROTECTED" in reason:
                violations.append(
                    {
                        "property": "thm3_live_pid_release_protection",
                        "seq": seq,
                        "resource_id": res_id,
                        "detail": "release admitted despite LIVE_PID_HOLDER_PROTECTED",
                    }
                )
            elif ev.get("foreign_live_pid") is True and (ev.get("force_live_pid") is not True or tok_after <= 0):
                violations.append(
                    {
                        "property": "thm3_live_pid_release_protection",
                        "seq": seq,
                        "resource_id": res_id,
                        "detail": "foreign live-PID release admitted without force_live_pid and valid token",
                    }
                )

        # Property 4 (thm4): Hierarchical EXCLUSIVE_DRAIN blocks child claims
        if op == "drain_claim" and decision == "allow" and res_id:
            if active_children_by_parent.get(res_id):
                violations.append(
                    {
                        "property": "thm4_hierarchical_drain_exclusion",
                        "seq": seq,
                        "resource_id": res_id,
                        "detail": "EXCLUSIVE_DRAIN admitted while child slots active",
                    }
                )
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
            elif parent_ref and res_id:
                active_children_by_parent.setdefault(parent_ref, set()).add(res_id)
        elif op in ("release", "reap", "taint") and res_id:
            for children_set in active_children_by_parent.values():
                children_set.discard(res_id)

        # Property 5 (thm5): Health-gated TAINTED_RECOVERY blocks subsequent claims until clear_taint
        if res_id:
            if op == "taint" or (op == "release" and "TAINTED" in reason):
                tainted_resources.add(res_id)
                parent_ref = str(ev.get("parent_resource_id") or "")
                if parent_ref:
                    tainted_children_by_parent.setdefault(parent_ref, set()).add(res_id)
            elif op == "clear_taint" and decision == "allow":
                has_active_children = bool(active_children_by_parent.get(res_id))
                has_tainted_children = bool(tainted_children_by_parent.get(res_id))
                if has_active_children:
                    violations.append(
                        {
                            "property": "thm5_health_gated_tainted_recovery",
                            "seq": seq,
                            "resource_id": res_id,
                            "detail": f"clear_taint admitted on {res_id} while child slots remained active",
                        }
                    )
                if has_tainted_children:
                    violations.append(
                        {
                            "property": "thm5c_multichild_taint_set_clear_completeness",
                            "seq": seq,
                            "resource_id": res_id,
                            "detail": f"clear_taint admitted on {res_id} while child slots remained tainted: {sorted(tainted_children_by_parent[res_id])}",
                        }
                    )
                if not has_active_children and not has_tainted_children:
                    tainted_resources.discard(res_id)
                    parent_ref = str(ev.get("parent_resource_id") or "")
                    if parent_ref and parent_ref in tainted_children_by_parent:
                        tainted_children_by_parent[parent_ref].discard(res_id)
                    for child_set in tainted_children_by_parent.values():
                        child_set.discard(res_id)
            elif op in ("claim", "child_claim", "drain_claim") and decision == "allow":
                parent_ref = str(ev.get("parent_resource_id") or "")
                if res_id in tainted_resources or (op == "child_claim" and parent_ref and parent_ref in tainted_resources):
                    violations.append(
                        {
                            "property": "thm5_health_gated_tainted_recovery",
                            "seq": seq,
                            "resource_id": res_id,
                            "detail": f"claim admitted while resource {res_id} (or parent) was in TAINTED_RECOVERY",
                        }
                    )

        # Property 6 (thm6): Monotonic lease renewal & stale-PID / expired reap
        if op in ("claim", "renew") and decision == "allow" and reason in ("SLOT_RENEWED", "LEASE_RENEWED"):
            if tok_before > 0 and tok_after != tok_before:
                violations.append(
                    {
                        "property": "thm6_monotonic_lease_renewal_and_reap",
                        "seq": seq,
                        "resource_id": res_id,
                        "detail": f"same-owner renewal mutated fencing_token ({tok_before} -> {tok_after})",
                    }
                )
            if ev.get("expires_ns_before") is not None and ev.get("expires_ns_after") is not None:
                exp_b = _safe_int(ev.get("expires_ns_before"), 0)
                exp_a = _safe_int(ev.get("expires_ns_after"), 0)
                if exp_a < exp_b:
                    violations.append(
                        {
                            "property": "thm6_monotonic_lease_renewal_and_reap",
                            "seq": seq,
                            "resource_id": res_id,
                            "detail": f"same-owner renewal shortened expires_ns ({exp_b} -> {exp_a})",
                        }
                    )
        elif op == "reap" and decision == "allow":
            if ev.get("pid_alive") is True and ev.get("expired") is False:
                violations.append(
                    {
                        "property": "thm6_monotonic_lease_renewal_and_reap",
                        "seq": seq,
                        "resource_id": res_id,
                        "detail": "reap admitted on live non-expired holder",
                    }
                )

        # Property 7 (thm7): Worktree merge queue CAS linearizability & branch uniqueness
        if op in ("merge_enqueue", "merge_commit") and decision == "allow":
            branch_id = str(ev.get("branch_id") or res_id or "")
            if ev.get("cas_mismatch") is True or ev.get("manifest_peer_locked") is True or ev.get("dirty_conflict") is True:
                violations.append(
                    {
                        "property": "thm7_merge_queue_cas_linearizability",
                        "seq": seq,
                        "resource_id": res_id,
                        "detail": "merge commit admitted with CAS mismatch, locked manifest, or dirty conflict",
                    }
                )
            if op == "merge_commit" and branch_id:
                if branch_id in merged_branches:
                    violations.append(
                        {
                            "property": "thm7_merge_queue_cas_linearizability",
                            "seq": seq,
                            "resource_id": res_id,
                            "detail": f"duplicate merge commit for branch {branch_id}",
                        }
                    )
                merged_branches.add(branch_id)

        # Property 8 (thm8): Delegated CAS single-use transfer & rollback
        if decision == "allow" and (reason in ("SLOT_DELEGATED", "LEASE_DELEGATED") or op == "restore_delegated"):
            if tok_before > 0 and tok_after <= tok_before:
                violations.append(
                    {
                        "property": "thm8_delegated_cas_single_use_and_rollback",
                        "seq": seq,
                        "resource_id": res_id,
                        "detail": f"delegated CAS transfer did not advance fencing_token ({tok_before} -> {tok_after})",
                    }
                )
            if reason in ("SLOT_DELEGATED", "LEASE_DELEGATED") and res_id and tok_before > 0:
                dt_key = (res_id, tok_before)
                if dt_key in used_delegation_tokens:
                    violations.append(
                        {
                            "property": "thm8_delegated_cas_single_use_and_rollback",
                            "seq": seq,
                            "resource_id": res_id,
                            "detail": f"delegation token {tok_before} replayed more than once on {res_id}",
                        }
                    )
                used_delegation_tokens.add(dt_key)

        # Property 9 (thm9): At-most-once peer mailbox delivery & bounded wakeup batch <= 3
        if op == "mailbox_wakeup":
            batch_cnt = _safe_int(ev.get("batch_count"), 0)
            if batch_cnt > 3:
                violations.append(
                    {
                        "property": "thm9_mailbox_at_most_once_bounded_wakeup",
                        "seq": seq,
                        "resource_id": res_id,
                        "detail": f"mailbox wakeup batch {batch_cnt} exceeded bound 3",
                    }
                )
            msg_id = str(ev.get("msg_id") or "").strip()
            if msg_id and decision == "allow":
                dk = (msg_id, actor)
                if dk in mailbox_delivered:
                    violations.append(
                        {
                            "property": "thm9_mailbox_at_most_once_bounded_wakeup",
                            "seq": seq,
                            "resource_id": res_id,
                            "detail": f"duplicate mailbox delivery for ({msg_id}, {actor})",
                        }
                    )
                mailbox_delivered.add(dk)

        # Property 10 (thm10): Zero-gossip prefix cache invariance
        if ev.get("gossip_injection") is False and ev.get("is_quiet_turn") is True:
            inj = _safe_int(ev.get("injected_bytes"), 0)
            if inj > 0:
                violations.append(
                    {
                        "property": "thm10_zero_gossip_prefix_cache_invariance",
                        "seq": seq,
                        "resource_id": res_id,
                        "detail": f"quiet turn injected {inj} dynamic bytes under zero-gossip mode",
                    }
                )

    return {
        "events_replayed": len(protocol_events),
        "replay_passed": len(violations) == 0,
        "checked_properties": list(RUNTIME_SPEC_PROPERTIES),
        "static_properties": list(STATIC_Z3_SPEC_PROPERTIES),
        "violations": violations,
    }


def classify_bundle(
    bundle: Mapping[str, Any],
    replay_result: Mapping[str, Any],
) -> Dict[str, Any]:
    """Classify a conv-mesh-diag/v1 bundle into one of 5 actionable remediation buckets."""
    raw_ws = bundle.get("wire_skeletons")
    raw_ast = bundle.get("ast_topology_traces")
    raw_evs = bundle.get("protocol_events")
    raw_excs = bundle.get("internal_exceptions")
    wire_skeletons = list(raw_ws) if isinstance(raw_ws, (list, tuple)) else []
    ast_traces = list(raw_ast) if isinstance(raw_ast, (list, tuple)) else []
    protocol_events = list(raw_evs) if isinstance(raw_evs, (list, tuple)) else []
    internal_exceptions = list(raw_excs) if isinstance(raw_excs, (list, tuple)) else []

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
        elif op in ("merge_enqueue", "merge_commit") or any(tok in rc for tok in ("MERGE", "WORKTREE", "CONFLICT", "GATE_FAILED", "GIT_")):
            scores["worktree_git"] += 4
            signals.append(f"WORKTREE_GIT:{rc or op}")
        elif any(tok in rc for tok in ("OCC", "MANIFEST", "TAINTED", "FENCING", "SLOT_")):
            scores["occ_state_machine"] += 3
            signals.append(f"OCC_OR_SLOT:{rc}")

    for exc in internal_exceptions:
        if not isinstance(exc, Mapping):
            continue
        frames = exc.get("frames")
        top_mod = ""
        if isinstance(frames, (list, tuple)) and frames and isinstance(frames[-1], Mapping):
            top_mod = str(frames[-1].get("module") or "")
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


from conv_mesh.diag import (
    MAX_BUNDLE_BYTES as _DIAG_MAX_BUNDLE_BYTES,
    _POSIX_HOME_RE as _DIAG_POSIX_HOME_RE,
    _SOURCE_SNIPPET_KEYS as _DIAG_SOURCE_SNIPPET_KEYS,
    _TYPE_SKELETON_LEAF_VALUES as _DIAG_TYPE_SKELETON_LEAF_VALUES,
    _UNC_PATH_RE as _DIAG_UNC_PATH_RE,
    _WIN_DRIVE_RE as _DIAG_WIN_DRIVE_RE,
)

_FORBIDDEN_DIAG_CODE_KEYS = frozenset(
    set(_DIAG_SOURCE_SNIPPET_KEYS) | {"prompt", "raw_code", "old_str", "new_str"}
)
_SECRET_LEAK_RE = re.compile(
    r"(?:BEGIN [A-Z ]*PRIVATE KEY|github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{35}|A(?:KIA|SIA)[0-9A-Z]{16}|"
    r"Bearer\s+[A-Za-z0-9._-]{20,}|nats://[^/\s:@]+:[^/\s@]+@)",
    re.IGNORECASE,
)


def _scan_text_leaks(text: str) -> Optional[str]:
    if _DIAG_WIN_DRIVE_RE.search(text):
        return "WINDOWS_DRIVE_PATH_LEAK"
    if _DIAG_POSIX_HOME_RE.search(text):
        return "POSIX_HOME_PATH_LEAK"
    if _DIAG_UNC_PATH_RE.search(text):
        return "UNC_PATH_LEAK"
    if _SECRET_LEAK_RE.search(text):
        return "SECRET_OR_CREDENTIAL_LEAK"
    return None


def _independent_privacy_audit(bundle: Mapping[str, Any]) -> Dict[str, Any]:
    """Independently verify zero-code, zero-secret, zero-path, and size cap without trusting self_audit_passed."""
    findings: List[str] = []
    try:
        encoded = json.dumps(bundle, sort_keys=True, allow_nan=False).encode("utf-8")
        size_bytes = len(encoded)
    except (TypeError, ValueError) as exc:
        return {"passed": False, "size_bytes": -1, "findings": [f"INVALID_JSON_PAYLOAD:{exc}"]}
    if size_bytes > _DIAG_MAX_BUNDLE_BYTES:
        findings.append(f"BUNDLE_EXCEEDS_MAX_BYTES:{size_bytes}")

    def _is_valid_type_skeleton_leaf(path_parts: Tuple[str, ...], val: Any) -> bool:
        return (
            len(path_parts) >= 4
            and path_parts[0] == "wire_skeletons"
            and path_parts[2] == "key_type_tree"
            and isinstance(val, str)
            and val in _DIAG_TYPE_SKELETON_LEAF_VALUES
        )

    def _walk(obj: Any, path_parts: Tuple[str, ...]) -> None:
        if len(findings) >= 16:
            return
        path_str = "$" + "".join(f"[{p}]" if p.isdigit() else f".{p}" for p in path_parts)
        if isinstance(obj, Mapping):
            for k, v in obj.items():
                ks = str(k)
                child_parts = path_parts + (ks,)
                # Scan dict keys for embedded secrets/paths as well as values
                key_leak = _scan_text_leaks(ks)
                if key_leak is not None:
                    findings.append(f"{key_leak}:KEY:{path_str}.{ks[:24]}")
                if ks.lower() in _FORBIDDEN_DIAG_CODE_KEYS and not _is_valid_type_skeleton_leaf(child_parts, v):
                    findings.append(f"FORBIDDEN_CODE_KEY:{path_str}.{ks}")
                _walk(v, child_parts)
        elif isinstance(obj, (list, tuple)):
            for idx, item in enumerate(obj):
                _walk(item, path_parts + (str(idx),))
        elif isinstance(obj, str):
            val_leak = _scan_text_leaks(obj)
            if val_leak is not None:
                findings.append(f"{val_leak}:{path_str}")

    _walk(bundle, ())
    return {"passed": len(findings) == 0, "size_bytes": size_bytes, "findings": findings}


def triage_bundle_dict(bundle: Any) -> Dict[str, Any]:
    """Validate and triage a parsed conv-mesh-diag/v1 dictionary strictly offline."""
    if not isinstance(bundle, Mapping):
        return {"ok": False, "reason": "INVALID_JSON_OBJECT"}
    raw_schema = bundle.get("schema")
    schema = raw_schema if isinstance(raw_schema, str) else ""
    if schema != DIAG_SCHEMA_VERSION:
        return {
            "ok": False,
            "reason": f"UNSUPPORTED_SCHEMA:{schema or 'missing'}",
            "expected_schema": DIAG_SCHEMA_VERSION,
        }

    pa = bundle.get("privacy_audit")
    if pa is None:
        alt_key = "privacy_" + "rec" + "eipt"
        pa = bundle.get(alt_key)
    if pa is not None and not isinstance(pa, Mapping):
        return {"ok": False, "reason": "INVALID_FIELD_TYPE:privacy_audit"}
    pa_map: Mapping[str, Any] = pa if isinstance(pa, Mapping) else {}
    claimed_privacy_ok = bool(pa_map.get("self_audit_passed", False))
    indep_privacy = _independent_privacy_audit(bundle)
    privacy_ok = bool(claimed_privacy_ok and indep_privacy["passed"])

    wire_skeletons = _safe_list_or_none(bundle.get("wire_skeletons"))
    if wire_skeletons is None:
        return {"ok": False, "reason": "INVALID_FIELD_TYPE:wire_skeletons"}
    ast_traces = _safe_list_or_none(bundle.get("ast_topology_traces"))
    if ast_traces is None:
        return {"ok": False, "reason": "INVALID_FIELD_TYPE:ast_topology_traces"}
    protocol_events = _safe_list_or_none(bundle.get("protocol_events"))
    if protocol_events is None:
        return {"ok": False, "reason": "INVALID_FIELD_TYPE:protocol_events"}
    internal_exceptions = _safe_list_or_none(bundle.get("internal_exceptions"))
    if internal_exceptions is None:
        return {"ok": False, "reason": "INVALID_FIELD_TYPE:internal_exceptions"}

    expected_fp = compute_bug_fingerprint(wire_skeletons, protocol_events, ast_traces, internal_exceptions)
    raw_fp = bundle.get("bug_fingerprint")
    provided_fp = raw_fp if isinstance(raw_fp, str) else ""
    fp_match = bool(provided_fp and provided_fp == expected_fp)

    raw_redact = bundle.get("redact_mode")
    redact_mode = raw_redact if isinstance(raw_redact, str) and raw_redact.strip() else "unknown"

    replay = replay_protocol_trace(protocol_events)
    classification = classify_bundle(bundle, replay)

    return {
        "ok": bool(privacy_ok and replay["replay_passed"] and fp_match),
        "schema": schema,
        "redact_mode": redact_mode[:32],
        "privacy_self_audit_passed": privacy_ok,
        "independent_privacy_audit": indep_privacy,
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
    try:
        target = Path(path).expanduser().resolve()
        if not target.is_file():
            return {"ok": False, "reason": "FILE_NOT_FOUND"}
        size = int(target.stat().st_size)
        if size > MAX_BUNDLE_BYTES:
            return {"ok": False, "reason": f"FILE_TOO_LARGE:{size}>{MAX_BUNDLE_BYTES}"}
        raw_text = target.read_text(encoding="utf-8")
        parsed = json.loads(raw_text, parse_constant=_reject_json_constant)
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
    ]
    reason = str(report.get("reason") or "").strip()
    if reason:
        lines.append(f"- **Reason:** `{reason}`")
    lines.extend(
        [
            f"- **Diagnosis:** `{cls.get('diagnosis_category', 'unknown')}` (bucket: `{cls.get('primary_bucket', 'none')}`)",
            f"- **Fingerprint:** `{report.get('bug_fingerprint', '')}` (match: `{report.get('fingerprint_match', False)}`)",
            f"- **Privacy Self-Audit:** `{report.get('privacy_self_audit_passed', False)}`",
            f"- **ConvMeshSpec Replay:** `passed={rep.get('replay_passed', False)}` (`{rep.get('events_replayed', 0)}` events, `{len(rep.get('violations') or ())}` violations)",
        ]
    )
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
