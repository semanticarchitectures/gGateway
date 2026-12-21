"""Unit tests for gGateway Phase 3 Broker Plane."""

import tempfile
import unittest

from adapter_builder import (
    run_masked_unit_tests,
    synthesize_adapter_code,
    validate_adapter_ast,
)
from approval import mint_scoped_token, verify_scoped_token
from app import BrokerState
from git_bundle import load_approved_adapter_from_main
from registry import SemanticRegistry
from sandbox_policy import SandboxPolicyGuard


class BrokerPlaneTests(unittest.TestCase):
    def test_sandbox_policy_deny_all_and_core_protection(self) -> None:
        guard = SandboxPolicyGuard()
        # Allowed adapter writes
        self.assertTrue(guard.evaluate("create_file", {"Path": "adapters/generated/regional_order_totals.py"}).allowed)
        self.assertTrue(guard.evaluate("edit_file", {"Path": "adapters/generated/regional_order_totals.manifest.json"}).allowed)
        # Core gateway infrastructure MUST be denied
        self.assertFalse(guard.evaluate("create_file", {"Path": "certs/ca.key"}).allowed)
        self.assertFalse(guard.evaluate("edit_file", {"Path": "data-plane/envoy/gateway-a.yaml"}).allowed)
        self.assertFalse(guard.evaluate("edit_file", {"Path": "data-plane/ext-proc-rs/src/main.rs"}).allowed)
        self.assertFalse(guard.evaluate("edit_file", {"Path": "policy/policy_v1.json"}).allowed)
        # Path traversal MUST be denied
        self.assertFalse(guard.evaluate("create_file", {"Path": "adapters/generated/../../certs/evil.py"}).allowed)
        # Shell execution and unknown tools MUST be denied by policy.deny_all()
        self.assertFalse(guard.evaluate("run_command", {"CommandLine": "ls"}).allowed)
        self.assertFalse(guard.evaluate("unknown_tool", {}).allowed)

    def test_semantic_registry_discovery(self) -> None:
        reg = SemanticRegistry()
        hits = reg.discover("regional revenue orders customer")
        self.assertGreaterEqual(len(hits), 1)
        self.assertEqual(hits[0]["product_id"], "customer_summary")

    def test_scoped_hmac_token_roundtrip(self) -> None:
        secret = "test-secret-123"
        token, _ = mint_scoped_token(secret, "consumer-b", "customer_summary", "regional_order_totals", "analytics", ttl_seconds=60)
        ok, _, claims = verify_scoped_token(secret, token, "regional_order_totals")
        self.assertTrue(ok)
        self.assertEqual(claims["consumer_id"], "consumer-b")

        ok_wrong_scope, _, _ = verify_scoped_token(secret, token, "other_adapter")
        self.assertFalse(ok_wrong_scope)

        ok_bad_sig, _, _ = verify_scoped_token("wrong-secret", token, "regional_order_totals")
        self.assertFalse(ok_bad_sig)

    def test_adapter_ast_rejects_unsafe_code(self) -> None:
        bad = "import os\ndef transform(records):\n    return {'x': os.listdir('.')}\n"
        errs = validate_adapter_ast(bad)
        self.assertTrue(any("forbidden import" in e for e in errs))

    def test_adapter_synthesis_and_masked_tests(self) -> None:
        adapter_id, code = synthesize_adapter_code("regional_order_totals", "customer_summary")
        res = run_masked_unit_tests(adapter_id, code)
        self.assertTrue(res.passed, msg=f"unexpected errors: {res.errors}")
        self.assertTrue(res.zero_pii_leak)
        self.assertEqual(res.sample_output["grand_total_order_value"], 351.0)

    def test_git_proposal_hitl_approve_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = BrokerState(repo_dir=tmp, token_secret="unit-secret")
            prop = state.create_proposal("enclave-b", "customer_summary", "regional_order_totals", "analytics")
            self.assertEqual(prop["status"], "pending_human_approval")
            # Before human approval, adapter MUST NOT exist on `main`!
            self.assertIsNone(load_approved_adapter_from_main(tmp, "regional_order_totals"))

            # One-click human approval promotes to `main` and mints token
            approved = state.approve_proposal(prop["proposal_id"], "alice@ops")
            self.assertEqual(approved["status"], "approved")
            self.assertTrue(approved["token"])
            loaded = load_approved_adapter_from_main(tmp, "regional_order_totals")
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded[2], approved["approved_commit_sha"])

            # One-click Git rollback removes adapter from `main` cleanly
            rolled = state.rollback_proposal(prop["proposal_id"], "alice@ops")
            self.assertEqual(rolled["status"], "rolled_back")
            self.assertIsNone(load_approved_adapter_from_main(tmp, "regional_order_totals"))


if __name__ == "__main__":
    unittest.main()
