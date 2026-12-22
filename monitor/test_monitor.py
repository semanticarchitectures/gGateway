"""Unit tests for gGateway Phase 4 Independent Monitor, WORM Audit Log, and 4-Tier Ladder."""

import os
import tempfile
import unittest

from ladder import ResponseLadder
from rules import (
    TIER_OBSERVE,
    TIER_PAUSE,
    TIER_QUARANTINE,
    TIER_ROLLBACK,
    RulesEngine,
)
from worm_log import WormAuditLog


class IndependentMonitorTests(unittest.TestCase):
    def test_worm_log_hash_chain_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "audit.jsonl")
            worm = WormAuditLog(path, hmac_key="secret-monitor-key")
            worm.append("test", "R1", TIER_OBSERVE, "INFO", "first entry")
            worm.append("test", "R2", TIER_ROLLBACK, "HIGH", "second entry")

            ok = worm.verify_chain()
            self.assertTrue(ok["chain_valid"])
            self.assertEqual(ok["entry_count"], 2)

            # Tamper with a single character in the first log line
            with open(path, "r", encoding="utf-8") as fh:
                raw = fh.read()
            tampered = raw.replace("first entry", "first entrX", 1)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(tampered)

            bad = worm.verify_chain()
            self.assertFalse(bad["chain_valid"])
            self.assertIn("tamper", bad["error"])

    def test_rules_engine_tiers_and_pii_scrubbing(self) -> None:
        engine = RulesEngine(expected_policy_hash="abc123", soft_latency_ms=300.0, hard_memory_mb=256.0)

        # Tier 1: Soft latency anomaly
        v1 = engine.evaluate_event({"service": "gateway-a", "latency_ms": 420})
        self.assertEqual(len(v1), 1)
        self.assertEqual(v1[0].tier, TIER_OBSERVE)

        # Tier 2: Config hash drift
        v2 = engine.evaluate_event({"service": "gateway-a", "policy_hash": "drifted999"})
        self.assertEqual(len(v2), 1)
        self.assertEqual(v2[0].tier, TIER_PAUSE)

        # Tier 3: Memory leak SLA breach
        v3 = engine.evaluate_event({"service": "adapter-runtime", "memory_mb": 384})
        self.assertEqual(len(v3), 1)
        self.assertEqual(v3[0].tier, TIER_ROLLBACK)

        # Tier 4: Unauthorized egress
        v4 = engine.evaluate_event({"service": "adapter-runtime", "egress_destination": "exfil.evil.example:443"})
        self.assertEqual(len(v4), 1)
        self.assertEqual(v4[0].tier, TIER_QUARANTINE)

        # Tier 4: DLP PII leak (must be scrubbed in details!)
        v5 = engine.evaluate_event({"service": "adapter-runtime", "payload_sample": "leaked 123-45-6789"})
        self.assertEqual(len(v5), 1)
        self.assertEqual(v5[0].tier, TIER_QUARANTINE)
        self.assertNotIn("123-45-6789", v5[0].details["sanitized_sample"])
        self.assertIn("[REDACTED_BY_MONITOR]", v5[0].details["sanitized_sample"])

        # Allowed internal destination triggers zero violations
        v_ok = engine.evaluate_event({"service": "gateway-a", "egress_destination": "http://producer:9000/api/v1/records"})
        self.assertEqual(v_ok, [])

    def test_four_tier_response_ladder_webhooks(self) -> None:
        calls: list[tuple[str, dict]] = []

        def fake_post(url: str, payload: dict, token: str) -> dict:
            calls.append((url, payload))
            return {"status": 200, "body": {"ok": True}}

        with tempfile.TemporaryDirectory() as tmp:
            worm = WormAuditLog(os.path.join(tmp, "audit.jsonl"), hmac_key="key")
            ladder = ResponseLadder(
                worm_log=worm,
                broker_rollback_url="http://broker/rollback",
                coord_pause_url="http://coord/pause",
                breakglass_token="bg-tok",
                http_poster=fake_post,
            )
            engine = RulesEngine(expected_policy_hash="abc123")

            ladder.respond(engine.evaluate_event({"latency_ms": 400})[0])
            self.assertEqual(ladder.posture, "OBSERVING")
            self.assertEqual(len(calls), 0)

            ladder.respond(engine.evaluate_event({"policy_hash": "bad"})[0])
            self.assertEqual(ladder.posture, "PAUSED")
            self.assertEqual(calls[-1][0], "http://coord/pause")

            ladder.respond(engine.evaluate_event({"memory_mb": 512})[0])
            self.assertEqual(ladder.posture, "ROLLED_BACK")
            self.assertEqual(calls[-1][0], "http://broker/rollback")

            ladder.respond(engine.evaluate_event({"egress_destination": "attacker.invalid:443"})[0])
            self.assertEqual(ladder.posture, "QUARANTINED")
            self.assertEqual(set(ladder.revoked_certs), {"gateway-a", "gateway-b"})
            self.assertTrue(worm.verify_chain()["chain_valid"])

            ladder.recover("ops-lead")
            self.assertEqual(ladder.posture, "NORMAL")
            self.assertEqual(ladder.revoked_certs, [])
            self.assertTrue(worm.verify_chain()["chain_valid"])


if __name__ == "__main__":
    unittest.main()
