"""Antigravity SDK Sandbox Policy Guard for gGateway Broker Plane.

Enforces `policy.deny_all()` by default with explicit allow-lists so the coding
agent can ONLY write generated adapters/PR bundles inside `adapters/generated/`
and can NEVER touch core certificates, Envoy fail-closed configs, ext_proc code,
or canonical data-plane policies.
"""

from __future__ import annotations

import os
import posixpath
from dataclasses import dataclass
from typing import Any

PROTECTED_PREFIXES = (
    "certs/",
    "data-plane/envoy/",
    "data-plane/ext-proc-rs/",
    "policy/",
    "control-plane/",
    "monitor/",
)

ALLOWED_WRITE_PREFIX = "adapters/generated/"


def normalize_rel_path(path: str) -> str:
    cleaned = path.replace("\\", "/").lstrip("/")
    norm = posixpath.normpath(cleaned)
    return norm


def is_allowed_adapter_path(path: str) -> bool:
    """Return True only for normalized `.py` or `.json` files strictly inside `adapters/generated/`."""
    if not path or ".." in path.replace("\\", "/").split("/"):
        return False
    norm = normalize_rel_path(path)
    if norm.startswith("../") or norm == "..":
        return False
    if not norm.startswith(ALLOWED_WRITE_PREFIX):
        return False
    return norm.endswith(".py") or norm.endswith(".json")


def is_protected_core_path(path: str) -> bool:
    norm = normalize_rel_path(path)
    if norm.startswith("../") or norm == "..":
        return True
    return any(norm == p.rstrip("/") or norm.startswith(p) for p in PROTECTED_PREFIXES)


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    rule: str
    reason: str


class SandboxPolicyGuard:
    """Deterministic local evaluator mirroring Antigravity SDK's priority-based policy engine.

    Precedence (matching google.antigravity.hooks.policy):
      1. Specific Deny (protected core paths, run_command)
      2. Specific Allow (view_file on safe docs/schemas; create_file/edit_file ONLY under adapters/generated/)
      3. Global Wildcard Deny (`policy.deny_all()`)
    """

    def evaluate(self, tool_name: str, args: dict[str, Any]) -> PolicyDecision:
        path = str(args.get("Path") or args.get("path") or "")

        # Priority 1: Specific Deny rules
        if tool_name == "run_command":
            return PolicyDecision(False, "deny_run_command", "shell execution is forbidden for adapter builder")
        if tool_name in ("create_file", "edit_file", "write_file", "delete_file"):
            if is_protected_core_path(path):
                return PolicyDecision(
                    False,
                    "deny_protected_core_path",
                    f"path '{path}' is protected core gateway infrastructure",
                )

        # Priority 2: Specific Allow rules
        if tool_name in ("view_file", "read_file"):
            if not is_protected_core_path(path):
                return PolicyDecision(True, "allow_read_non_core", "read permitted for non-core reference")
            return PolicyDecision(False, "deny_read_core", f"reading protected path '{path}' is denied")

        if tool_name in ("create_file", "edit_file", "write_file"):
            if is_allowed_adapter_path(path):
                return PolicyDecision(True, "allow_generated_adapter_write", "write permitted under adapters/generated/")
            return PolicyDecision(
                False,
                "deny_outside_adapter_sandbox",
                f"path '{path}' is outside allowed prefix '{ALLOWED_WRITE_PREFIX}'",
            )

        # Priority 3: Global Wildcard Deny (policy.deny_all())
        return PolicyDecision(False, "deny_all", f"tool '{tool_name}' denied by default policy.deny_all()")


def build_antigravity_sdk_config(workspace_dir: str, api_key: str | None = None) -> Any:
    """Build a real `google.antigravity.LocalAgentConfig` when the SDK is installed.

    Follows the official deny-by-default pattern from `google.antigravity.hooks.policy`:
      - policy.deny_all()
      - Specific denies on `run_command` and all core gateway paths
      - Specific allows scoped strictly to `adapters/generated/`
    """
    from google.antigravity import CapabilitiesConfig, LocalAgentConfig  # type: ignore
    from google.antigravity.hooks import policy  # type: ignore

    policies = [
        policy.deny_all(),
        policy.deny("run_command", name="deny_shell_exec"),
        policy.deny(
            "create_file",
            when=lambda args: is_protected_core_path(args.get("Path", "")),
            name="deny_core_create",
        ),
        policy.deny(
            "edit_file",
            when=lambda args: is_protected_core_path(args.get("Path", "")),
            name="deny_core_edit",
        ),
        policy.allow(
            "view_file",
            when=lambda args: not is_protected_core_path(args.get("Path", "")),
            name="allow_safe_read",
        ),
        policy.allow(
            "create_file",
            when=lambda args: is_allowed_adapter_path(args.get("Path", "")),
            name="allow_adapter_create",
        ),
        policy.allow(
            "edit_file",
            when=lambda args: is_allowed_adapter_path(args.get("Path", "")),
            name="allow_adapter_edit",
        ),
    ]

    kwargs: dict[str, Any] = {
        "system_instructions": (
            "You are gGateway's sandboxed adapter builder. Write pure Python "
            "aggregation/transformation adapters strictly inside adapters/generated/. "
            "Never output raw PII fields or modify core gateway files."
        ),
        "workspaces": [workspace_dir],
        "capabilities": CapabilitiesConfig(),
        "policies": policies,
    }
    resolved_key = api_key or os.environ.get("GEMINI_API_KEY")
    if resolved_key:
        kwargs["api_key"] = resolved_key

    return LocalAgentConfig(**kwargs)
