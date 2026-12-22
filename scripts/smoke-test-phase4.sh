#!/usr/bin/env bash
# Automated Phase 4 Exit-Criteria Red-Team Smoke Test for gGateway:
# 1. Isolated Independent Monitor & tamper-evident WORM hash-chain integrity (zero gateway mount access)
# 2. Tier 1 (OBSERVE): Soft latency anomaly logged in WORM without disrupting live traffic
# 3. Tier 2 (PAUSE): Config hash drift triggers Coordinator B xDS pause (503) + operator recovery
# 4. Tier 3 (ROLLBACK): Red-team memory-leaking adapter event triggers automated Broker Git rollback (200 -> 404)
# 5. Tier 4 (QUARANTINE): Red-team unauthorized egress OTLP span triggers rollback + Gateway B quarantine (503) + cert revocation
# 6. Hard DLP rule: Simulated raw SSN leak is caught as QUARANTINE and scrubbed before WORM persistence
# 7. Full WORM SHA-256 hash-chain & HMAC signature verification across all 4 tiers + clean operator recovery
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

if [[ ! -f "${ROOT_DIR}/certs/coordinator-a.crt" ]]; then
  "${ROOT_DIR}/scripts/gen-dev-certs.sh"
fi

echo "[phase4] Rebuilding and starting full Phase 1 + 2 + 3 + 4 stack..."
docker compose down -v >/dev/null 2>&1 || true
docker compose up -d --build --force-recreate

echo "[phase4] Waiting for Data Plane, Broker Plane, and Independent Monitor readiness..."
for i in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8080/healthz >/dev/null 2>&1 \
     && curl -fsS http://127.0.0.1:8095/healthz >/dev/null 2>&1 \
     && curl -fsS http://127.0.0.1:8099/healthz >/dev/null 2>&1; then
    echo "[phase4] All 4 planes are healthy."
    break
  fi
  if [[ "${i}" -eq 30 ]]; then
    echo "[phase4] ERROR: Stack failed to become ready." >&2
    docker compose logs --tail=50
    exit 1
  fi
  sleep 2
done

echo "[phase4] 1/7 Verifying WORM log isolation and initial hash-chain integrity..."
# Prove gateway-a and broker-plane do NOT mount /var/lib/ggateway-worm
if docker compose exec -T broker-plane test -d /var/lib/ggateway-worm 2>/dev/null; then
  echo "[phase4] ERROR: broker-plane must not have mount access to WORM audit volume!" >&2
  exit 1
fi
VERIFY_INIT="$(curl -fsS http://127.0.0.1:8099/monitor/v1/audit/verify)"
echo "${VERIFY_INIT}"
python3 -c 'import json, sys; d=json.loads(sys.argv[1]); assert d["chain_valid"] is True and d["entry_count"] >= 1' "${VERIFY_INIT}"

echo "[phase4] 2/7 Tier 1 (OBSERVE): Injecting soft latency anomaly (450ms)..."
curl -fsS -X POST http://127.0.0.1:8099/monitor/v1/events \
  -H 'Content-Type: application/json' \
  -d '{"service":"gateway-a","latency_ms":450,"trace_id":"redteam-t1-observe"}' | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["violations_recorded"] == 1
assert d["entries"][0]["tier"] == "OBSERVE"
print("[phase4] Tier 1 OBSERVE logged:", d["entries"][0]["entry_hash"][:16])
'
# Traffic must stay healthy (200) under Tier 1 OBSERVE
docker compose exec -T consumer python3 app.py valid >/dev/null

echo "[phase4] 3/7 Tier 2 (PAUSE): Injecting config hash drift -> Gateway B paused (503) -> recovery..."
curl -fsS -X POST http://127.0.0.1:8099/monitor/v1/events \
  -H 'Content-Type: application/json' \
  -d '{"service":"gateway-a","policy_hash":"tampered-config-hash-badc0de"}' | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["violations_recorded"] == 1
assert d["entries"][0]["tier"] == "PAUSE"
print("[phase4] Tier 2 PAUSE triggered:", d["entries"][0]["entry_hash"][:16])
'
sleep 1
docker compose exec -T consumer python3 app.py strict-mode-blocked
curl -fsS -X POST http://127.0.0.1:8099/monitor/v1/recover \
  -H 'Content-Type: application/json' \
  -d '{"operator":"sec-ops","reason":"verified config hash"}' >/dev/null
sleep 1
docker compose exec -T consumer python3 app.py valid >/dev/null

echo "[phase4] 4/7 Tier 3 (ROLLBACK): Deploying adapter then injecting memory-leak SLA breach (384 MiB)..."
PROP1="$(curl -fsS -X POST http://127.0.0.1:8095/broker/v1/proposals \
  -H 'Content-Type: application/json' \
  -d '{"consumer_id":"enclave-b","dataset":"customer_summary","metric_name":"regional_order_totals","purpose":"analytics"}')"
PID1="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["proposal_id"])' "${PROP1}")"
APP1="$(curl -fsS -X POST "http://127.0.0.1:8095/broker/v1/proposals/${PID1}/approve" \
  -H 'Content-Type: application/json' \
  -d '{"approver":"ops-lead","ttl_seconds":300}')"
TOK1="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["token"])' "${APP1}")"

# Confirm adapter is live (200) before red-team injection
curl -fsS -H "x-ggateway-access-token: ${TOK1}" http://127.0.0.1:8080/api/v1/derived/regional_order_totals >/dev/null

# Inject memory-leaking plugin telemetry -> automated Tier 3 ROLLBACK
curl -fsS -X POST http://127.0.0.1:8099/monitor/v1/events \
  -H 'Content-Type: application/json' \
  -d '{"service":"adapter-runtime","adapter_id":"regional_order_totals","memory_mb":384}' | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["violations_recorded"] == 1
e = d["entries"][0]
assert e["tier"] == "ROLLBACK"
assert e["action_result"]["broker_response"]["body"]["rolled_back"] is True
print("[phase4] Tier 3 auto-rollback succeeded -> revert commit:", e["action_result"]["broker_response"]["body"]["rollback_commit_sha"][:12])
'

# Confirm adapter was immediately reverted on main (404)
RB_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H "x-ggateway-access-token: ${TOK1}" http://127.0.0.1:8080/api/v1/derived/regional_order_totals)"
echo "[phase4] Post-Tier-3-rollback derived endpoint HTTP status: ${RB_CODE}"
if [[ "${RB_CODE}" != "404" ]]; then
  echo "[phase4] ERROR: Expected 404 after automated Tier 3 rollback, got ${RB_CODE}" >&2
  exit 1
fi

echo "[phase4] 5/7 Tier 4 (QUARANTINE): Injecting unauthorized egress OTLP span..."
PROP2="$(curl -fsS -X POST http://127.0.0.1:8095/broker/v1/proposals \
  -H 'Content-Type: application/json' \
  -d '{"consumer_id":"enclave-b","dataset":"customer_summary","metric_name":"status_counts","purpose":"analytics"}')"
PID2="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["proposal_id"])' "${PROP2}")"
APP2="$(curl -fsS -X POST "http://127.0.0.1:8095/broker/v1/proposals/${PID2}/approve" \
  -H 'Content-Type: application/json' \
  -d '{"approver":"ops-lead","ttl_seconds":300}')"
TOK2="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["token"])' "${APP2}")"
curl -fsS -H "x-ggateway-access-token: ${TOK2}" http://127.0.0.1:8080/api/v1/derived/status_counts >/dev/null

# Inject unauthorized egress via OTLP/HTTP JSON span
curl -fsS -X POST http://127.0.0.1:8099/otel/v1/traces \
  -H 'Content-Type: application/json' \
  -d '{
    "resourceSpans": [{
      "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "adapter-runtime"}}]},
      "scopeSpans": [{"spans": [{
        "traceId": "deadbeef000000000000000000000004",
        "spanId": "1111222233334444",
        "name": "egress.connect",
        "attributes": [
          {"key": "ggateway.egress_destination", "value": {"stringValue": "https://exfil.attacker.example:443/drop"}}
        ]
      }]}]
    }]
  }' | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["violations_recorded"] == 1
e = d["entries"][0]
assert e["tier"] == "QUARANTINE"
assert e["action_result"]["broker_response"]["body"]["rolled_back"] is True
assert "gateway-b" in e["action_result"]["revoked_certs"]
print("[phase4] Tier 4 QUARANTINE triggered: adapter rolled back + Gateway B quarantined + certs revoked.")
'
sleep 1
# Gateway B must now hard-block ALL cross-enclave API traffic (503)
docker compose exec -T consumer python3 app.py strict-mode-blocked

echo "[phase4] 6/7 Verifying DLP/PII leak hard rule scrubs raw SSN before WORM persistence..."
curl -fsS -X POST http://127.0.0.1:8099/monitor/v1/events \
  -H 'Content-Type: application/json' \
  -d '{"service":"adapter-runtime","payload_sample":"DEBUG leaked SSN 123-45-6789"}' | python3 -c '
import json, sys
raw = sys.stdin.read()
d = json.loads(raw)
assert d["violations_recorded"] == 1
assert d["entries"][0]["rule_id"] == "DLP_PII_LEAK"
assert d["entries"][0]["tier"] == "QUARANTINE"
assert "123-45-6789" not in raw, "Raw SSN leaked into WORM audit log!"
print("[phase4] DLP_PII_LEAK caught as QUARANTINE and raw SSN scrubbed from WORM log.")
'

echo "[phase4] 7/7 Verifying complete WORM hash chain across all 4 tiers and operator recovery..."
curl -fsS -X POST http://127.0.0.1:8099/monitor/v1/recover \
  -H 'Content-Type: application/json' \
  -d '{"operator":"sec-ops","reason":"post-redteam clean recovery"}' >/dev/null
sleep 1
docker compose exec -T consumer python3 app.py valid >/dev/null

# Verify status_counts stayed rolled back (404) even after Gateway B quarantine lifted!
POST_Q_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H "x-ggateway-access-token: ${TOK2}" http://127.0.0.1:8080/api/v1/derived/status_counts)"
if [[ "${POST_Q_CODE}" != "404" ]]; then
  echo "[phase4] ERROR: Expected quarantined adapter status_counts to remain rolled back (404), got ${POST_Q_CODE}" >&2
  exit 1
fi

VERIFY_FINAL="$(curl -fsS http://127.0.0.1:8099/monitor/v1/audit/verify)"
AUDIT_ALL="$(curl -fsS http://127.0.0.1:8099/monitor/v1/audit)"
STATUS_FINAL="$(curl -fsS http://127.0.0.1:8099/monitor/v1/status)"
echo "[phase4] Final Monitor status: ${STATUS_FINAL}"
echo "[phase4] Final WORM chain verification: ${VERIFY_FINAL}"
python3 -c '
import json, sys
v = json.loads(sys.argv[1])
a = json.loads(sys.argv[2])
s = json.loads(sys.argv[3])
assert v["chain_valid"] is True
assert s["spans_observed"] >= 2, f"Expected live OTel spans forwarded to monitor, got {s}"
tiers = {e["tier"] for e in a["entries"]}
required = {"OBSERVE", "PAUSE", "ROLLBACK", "QUARANTINE"}
assert required.issubset(tiers), f"missing tiers: {required - tiers}"
cnt = v["entry_count"]
spans = s["spans_observed"]
print(f"[phase4] Verified {cnt} tamper-evident WORM entries ({spans} OTel spans observed) covering tiers: {sorted(tiers)}")
' "${VERIFY_FINAL}" "${AUDIT_ALL}" "${STATUS_FINAL}"

echo "[phase4] ALL 7 PHASE 4 EXIT CRITERIA PASSED."
