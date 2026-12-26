"""Pure-stdlib data transfer objects and extension protocols for conv_mesh."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Sequence, runtime_checkable

from .paths import HealthCheckResult, HookContext


@runtime_checkable
class HealthProvider(Protocol):
    def get_local_node_id(self) -> str:
        ...

    def evaluate_slot_release_health(
        self,
        slot_key: str,
        *,
        now_ns: Optional[int] = None,
    ) -> HealthCheckResult:
        ...

    def evaluate_admission(self, project_root: Path) -> Optional[Dict[str, Any]]:
        ...

    def ensure_worker_affinity(self) -> Dict[str, Any]:
        ...


@runtime_checkable
class PreToolPolicy(Protocol):
    def before_lease(self, ctx: HookContext) -> Optional[Dict[str, Any]]:
        ...

    def after_edit_advisory(self, ctx: HookContext, decision_allowed: bool) -> List[str]:
        ...


@runtime_checkable
class PostToolPolicy(Protocol):
    def inspect_post_tool(self, ctx: HookContext) -> Dict[str, Any]:
        ...


@runtime_checkable
class MergeVerifier(Protocol):
    def verify_merge_worktree(
        self,
        verify_path: Path,
        changed_files: Sequence[str],
        *,
        test_targets: Sequence[str] = (),
        run_dual_ffi: bool = True,
        timeout_sec: float = 300.0,
    ) -> Dict[str, Any]:
        ...
