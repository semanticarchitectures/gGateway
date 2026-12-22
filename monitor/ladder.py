"""4-Tier Automated Response Ladder wired to Privileged Break-Glass Webhooks.

Tiers:
  1. OBSERVE    -> Append WORM audit entry; keep data plane flowing.
  2. PAUSE      -> Pause cross-enclave API traffic locally at Gateway B via Coordinator B xDS.
  3. ROLLBACK   -> Automatically `git revert` the latest deployed adapter on Broker Plane.
  4. QUARANTINE -> Rollback active adapters + hard-quarantine Gateway B via xDS + record cert revocation.
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from typing import Callable

from rules import (
    TIER_OBSERVE,
    TIER_PAUSE,
    TIER_QUARANTINE,
    TIER_RANK,
    TIER_ROLLBACK,
    Violation,
)
from worm_log import WormAuditLog


def _post_json(url: str, payload: dict, token: str) -> dict:
    if not url:
        return {"skipped": True, "reason": "webhook_url_not_configured"}
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-GGateway-Breakglass-Token": token,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return {"status": resp.status, "body": json.loads(raw) if raw else {}}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        return {"status": exc.code, "error": raw}
    except Exception as exc:
        return {"status": 0, "error": str(exc)}


class ResponseLadder:
    def __init__(
        self,
        worm_log: WormAuditLog,
        broker_rollback_url: str,
        coord_pause_url: str,
        breakglass_token: str,
        http_poster: Callable[[str, dict, str], dict] = _post_json,
    ) -> None:
        self.worm_log = worm_log
        self.broker_rollback_url = broker_rollback_url
        self.coord_pause_url = coord_pause_url
        self.breakglass_token = breakglass_token
        self._post = http_poster
        self._lock = threading.Lock()
        self.posture = "NORMAL"
        self.revoked_certs: list[str] = []

    def respond(self, violation: Violation) -> dict:
        action_result: dict = {"tier": violation.tier}

        if violation.tier == TIER_OBSERVE:
            action_result["action"] = "logged_observation_only"
            with self._lock:
                if self.posture == "NORMAL":
                    self.posture = "OBSERVING"

        elif violation.tier == TIER_PAUSE:
            res = self._post(
                self.coord_pause_url,
                {"policy_hash": f"monitor-pause-{violation.rule_id.lower()}"},
                self.breakglass_token,
            )
            action_result["action"] = "paused_gateway_b_via_xds"
            action_result["coordinator_response"] = res
            with self._lock:
                if TIER_RANK.get(self.posture, 0) < TIER_RANK[TIER_PAUSE]:
                    self.posture = "PAUSED"

        elif violation.tier == TIER_ROLLBACK:
            res = self._post(
                self.broker_rollback_url,
                {
                    "operator": "independent-monitor",
                    "reason": f"{violation.rule_id}: {violation.summary}",
                },
                self.breakglass_token,
            )
            action_result["action"] = "auto_rollback_latest_adapter"
            action_result["broker_response"] = res
            with self._lock:
                if self.posture not in ("QUARANTINED",):
                    self.posture = "ROLLED_BACK"

        elif violation.tier == TIER_QUARANTINE:
            rollback_res = self._post(
                self.broker_rollback_url,
                {
                    "operator": "independent-monitor",
                    "reason": f"QUARANTINE/{violation.rule_id}: {violation.summary}",
                },
                self.breakglass_token,
            )
            pause_res = self._post(
                self.coord_pause_url,
                {"policy_hash": f"monitor-quarantine-{violation.rule_id.lower()}"},
                self.breakglass_token,
            )
            with self._lock:
                self.posture = "QUARANTINED"
                for cert_id in ("gateway-b", "gateway-a"):
                    if cert_id not in self.revoked_certs:
                        self.revoked_certs.append(cert_id)
                revoked_snapshot = list(self.revoked_certs)

            action_result["action"] = "rollback_and_quarantine_and_revoke_certs"
            action_result["broker_response"] = rollback_res
            action_result["coordinator_response"] = pause_res
            action_result["revoked_certs"] = revoked_snapshot

        audit_entry = self.worm_log.append(
            event_type="violation_response",
            rule_id=violation.rule_id,
            tier=violation.tier,
            severity=violation.severity,
            summary=violation.summary,
            details=violation.details,
            action_result=action_result,
        )
        return audit_entry

    def recover(self, operator: str, reason: str = "operator verified remediation") -> dict:
        res = self._post(
            self.coord_pause_url,
            {"policy_hash": ""},
            self.breakglass_token,
        )
        with self._lock:
            prev_posture = self.posture
            self.posture = "NORMAL"
            self.revoked_certs.clear()

        return self.worm_log.append(
            event_type="operator_recovery",
            rule_id="OPERATOR_RECOVER",
            tier=TIER_OBSERVE,
            severity="INFO",
            summary=f"Operator '{operator}' lifted posture '{prev_posture}' back to NORMAL",
            details={"operator": operator, "reason": reason, "previous_posture": prev_posture},
            action_result={"coordinator_response": res},
        )
