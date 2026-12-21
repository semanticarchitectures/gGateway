"""Git-backed PR / Config Bundle Manager for gGateway Broker Plane.

Maintains a real local Git repository where:
  - Sandboxed proposals are committed ONLY to isolated `proposal/<id>` branches.
  - Human one-click approval merges the branch onto `main` (recording the approved commit SHA).
  - Human one-click rollback runs `git revert` on `main`, preserving full immutable Git history
    while immediately removing the adapter from the Enclave A Data Plane.
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
from pathlib import Path

from sandbox_policy import SandboxPolicyGuard


class GitBundleStore:
    def __init__(self, repo_dir: str, policy_guard: SandboxPolicyGuard | None = None) -> None:
        self.repo_dir = Path(repo_dir)
        self.policy_guard = policy_guard or SandboxPolicyGuard()
        self._lock = threading.Lock()
        self._ensure_repo()

    def _git(self, *args: str) -> str:
        proc = subprocess.run(
            ["git", "-C", str(self.repo_dir), *args],
            check=True,
            capture_output=True,
            text=True,
        )
        return proc.stdout.strip()

    def _ensure_repo(self) -> None:
        self.repo_dir.mkdir(parents=True, exist_ok=True)
        if not (self.repo_dir / ".git").exists():
            subprocess.run(["git", "init", "-b", "main", str(self.repo_dir)], check=True, capture_output=True)
            self._git("config", "user.name", "gGateway Broker")
            self._git("config", "user.email", "broker@ggateway.local")
            readme = self.repo_dir / "README.md"
            readme.write_text("# gGateway Approved Adapter Bundles\n", encoding="utf-8")
            self._git("add", "README.md")
            self._git("commit", "-m", "chore: initialize approved adapter bundle repository")

    def main_head_sha(self) -> str:
        with self._lock:
            return self._git("rev-parse", "main")

    def create_proposal_branch(
        self,
        proposal_id: str,
        adapter_id: str,
        code: str,
        manifest: dict,
    ) -> dict:
        code_rel = f"adapters/generated/{adapter_id}.py"
        manifest_rel = f"adapters/generated/{adapter_id}.manifest.json"

        # Enforce SandboxPolicyGuard before ANY file write
        for rel in (code_rel, manifest_rel):
            decision = self.policy_guard.evaluate("create_file", {"Path": rel})
            if not decision.allowed:
                raise PermissionError(f"Sandbox policy denied write to '{rel}': {decision.reason}")

        branch = f"proposal/{proposal_id}"
        with self._lock:
            self._git("checkout", "main")
            self._git("checkout", "-b", branch)
            try:
                code_path = self.repo_dir / code_rel
                manifest_path = self.repo_dir / manifest_rel
                code_path.parent.mkdir(parents=True, exist_ok=True)
                code_path.write_text(code, encoding="utf-8")
                manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

                self._git("add", code_rel, manifest_rel)
                self._git("commit", "-m", f"proposal({proposal_id}): add derived adapter {adapter_id}")
                proposal_sha = self._git("rev-parse", "HEAD")
                diff_text = self._git("diff", "main..HEAD")
            finally:
                # Always return working tree to `main` so unapproved code NEVER lands on `main`.
                self._git("checkout", "main")

            return {
                "branch": branch,
                "proposal_commit_sha": proposal_sha,
                "main_head_sha": self._git("rev-parse", "main"),
                "code_path": code_rel,
                "manifest_path": manifest_rel,
                "diff": diff_text,
            }

    def approve_and_merge(self, proposal_id: str, approver: str) -> str:
        branch = f"proposal/{proposal_id}"
        with self._lock:
            self._git("checkout", "main")
            self._git(
                "merge",
                "--no-ff",
                branch,
                "-m",
                f"approve({proposal_id}): promoted to Data Plane by {approver}",
            )
            return self._git("rev-parse", "main")

    def rollback_merge(self, merge_commit_sha: str, proposal_id: str, operator: str) -> str:
        with self._lock:
            self._git("checkout", "main")
            self._git("revert", "--no-edit", "-m", "1", merge_commit_sha)
            # Amend revert message with operator attribution for auditability
            self._git(
                "commit",
                "--amend",
                "-m",
                f"rollback({proposal_id}): reverted {merge_commit_sha[:12]} by {operator}",
            )
            return self._git("rev-parse", "main")


def load_approved_adapter_from_main(repo_dir: str, adapter_id: str) -> tuple[str, dict, str] | None:
    """Read an adapter strictly from `main` in a read-only Git repository mount.

    Returns `(python_code, manifest_dict, main_commit_sha)` or `None` if not deployed on `main`.
    """
    git_dir = Path(repo_dir)
    if not (git_dir / ".git").exists():
        return None
    env = {**os.environ, "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "*"}

    def _show(ref_path: str) -> str | None:
        proc = subprocess.run(
            ["git", "-C", str(git_dir), "show", ref_path],
            capture_output=True,
            text=True,
            env=env,
        )
        if proc.returncode != 0:
            return None
        return proc.stdout

    code = _show(f"main:adapters/generated/{adapter_id}.py")
    manifest_raw = _show(f"main:adapters/generated/{adapter_id}.manifest.json")
    if code is None or manifest_raw is None:
        return None
    sha_proc = subprocess.run(
        ["git", "-C", str(git_dir), "rev-parse", "main"],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    return code, json.loads(manifest_raw), sha_proc.stdout.strip()
