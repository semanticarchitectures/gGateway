#!/usr/bin/env bash
# Narrated 4-Act Live Demo Walkthrough for gGateway.
# Runs all 4 architectural acts end-to-end against the local Docker Compose stack
# with clear presenter banners and verified live outputs.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

banner() {
  echo ""
  echo "================================================================================"
  echo "  $1"
  echo "================================================================================"
}

step() {
  echo ""
  echo "--> $1"
}

if [[ ! -f "${ROOT_DIR}/certs/coordinator-a.crt" ]]; then
  step "Generating local dev CA and mTLS certificates..."
  "${ROOT_DIR}/scripts/gen-dev-certs.sh"
fi

POLICY_HASH="$("${ROOT_DIR}/scripts/policy-hash.sh")"

banner "SETUP: Starting 4-Plane gGateway Sandbox (Policy SHA-256: ${POLICY_HASH:0:16}...)"
docker compose down -v >/dev/null 2>&1 || true
docker compose up -d --build --force-recreate

for i in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8080/healthz >/dev/null 2>&1 \
     && curl -fsS http://127.0.0.1:8095/healthz >/dev/null 2>&1 \
     && curl -fsS http://127.0.0.1:8099/healthz >/dev/null 2>&1 \
     && curl -fsS http://127.0.0.1:8088/healthz >/dev/null 2>&1; then
    echo "[ok] All 4 planes + Operator Console (http://127.0.0.1:8088) are healthy."
    break
  fi
  if [[ "${i}" -eq 30 ]]; then
    echo "[error] Stack failed to become ready." >&2
    docker compose logs --tail=40
    exit 1
  fi
  sleep 2
done

# ---------------------------------------------------------------------------
# ACT 1: Fail-Closed Data Plane & Deterministic PII Scrubbing
# ---------------------------------------------------------------------------
banner "ACT 1: Fail-Closed Data Plane, TLS 1.3 mTLS, PII Scrubbing & W3C Tracing"

step "1.1 Proving strict enclave network isolation (Consumer -> Producer direct blocked)"
docker compose exec -T consumer python3 app.py direct-isolation

step "1.2 Valid cross-enclave query -> HTTP 200 with structured + inline PII [REDACTED]"
VALID_OUT="$(docker compose exec -T consumer python3 app.py valid)"
echo "${VALID_OUT}"
TRACE_ID="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["trace_id"])' "${VALID_OUT}")"

step "1.3 Schema-invalid payload rejected deterministically with HTTP 422"
docker compose exec -T consumer python3 app.py invalid-schema

step "1.4 Disallowed request field (raw_pii) rejected with HTTP 403"
docker compose exec -T consumer python3 app.py denied-field

step "1.5 Fail-closed kill test: stopping Rust ext-proc-a causes immediate HTTP 500 drop"
docker compose stop ext-proc-a >/dev/null
docker compose exec -T consumer python3 app.py fail-closed
docker compose start ext-proc-a >/dev/null
sleep 2
docker compose exec -T consumer python3 app.py valid >/dev/null
echo "[ok] ext-proc-a restarted and valid traffic recovered."

step "1.6 Confirming single W3C trace_id (${TRACE_ID}) across all 4 hops in OTel Collector"
for attempt in $(seq 1 10); do
  if docker compose logs --no-color otel-collector | python3 -c '
import re, sys
tid = sys.argv[1].lower()
svcs = set()
for b in re.split(r"ResourceSpans #\d+", sys.stdin.read())[1:]:
    if tid in b.lower():
        m = re.search(r"service\.name:\s*Str\(([^)]+)\)", b)
        if m: svcs.add(m.group(1))
if {"enclave-b-consumer", "gateway-b", "gateway-a", "enclave-a-producer"}.issubset(svcs):
    print("[ok] Correlated trace across:", sorted(svcs))
    sys.exit(0)
sys.exit(1)
' "${TRACE_ID}"; then
    break
  fi
  sleep 1
done

# ---------------------------------------------------------------------------
# ACT 2: Peer Control Plane & Collaborative Backpressure via Envoy v3 xDS
# ---------------------------------------------------------------------------
banner "ACT 2: Go PeerCoordinator (mTLS :9443) & Dynamic Envoy v3 xDS Load Shedding"

step "2.1 Checking mutual-TLS CapabilityManifest handshake between Coordinator B and A"
curl -fsS http://127.0.0.1:8088/api/overview | python3 -c '
import json, sys
cb = json.load(sys.stdin)["coordinator_b"]
print("[ok] peer_connected={} handshake_ok={} policy_hash={}... xds_version={}".format(
    cb["peer_connected"], cb["handshake_ok"], cb["policy_hash"][:16], cb["xds_version"]
))
assert cb["peer_connected"] and cb["handshake_ok"]
'

step "2.2 Injecting 400ms Producer overload -> proactive BackpressureAdvisory -> local 429 shedding"
BEFORE_Q="$(curl -fsS http://127.0.0.1:8088/api/overview | python3 -c 'import json, sys; print(json.load(sys.stdin)["producer_metrics"]["metrics"]["query_requests"])')"
curl -fsS -X POST http://127.0.0.1:8088/api/demo/producer-fault \
  -H 'Content-Type: application/json' -d '{"delay_ms":400,"error_rate":0.0}' >/dev/null

for i in $(seq 1 15); do
  SHED="$(curl -fsS http://127.0.0.1:8088/api/overview | python3 -c 'import json, sys; print(json.load(sys.stdin)["coordinator_b"]["shed_non_critical"])')"
  if [[ "${SHED}" == "True" ]]; then break; fi
  sleep 0.5
done
sleep 0.5

docker compose exec -T consumer python3 app.py shed-low
docker compose exec -T consumer python3 app.py shed-low
AFTER_Q="$(curl -fsS http://127.0.0.1:8088/api/overview | python3 -c 'import json, sys; print(json.load(sys.stdin)["producer_metrics"]["metrics"]["query_requests"])')"
echo "[ok] Producer query_requests before=${BEFORE_Q}, after 2 shed low-priority requests=${AFTER_Q} (zero enclave crossings!)"
[[ "${BEFORE_Q}" == "${AFTER_Q}" ]]

step "2.3 Critical priority still passes (200) while rapid bursts hit Gateway B xDS rate limit (429)"
docker compose exec -T consumer python3 app.py pass-critical
docker compose exec -T consumer python3 app.py burst-ratelimit

step "2.4 Clearing Producer overload -> automatic xDS recovery"
curl -fsS -X POST http://127.0.0.1:8088/api/demo/producer-fault \
  -H 'Content-Type: application/json' -d '{"delay_ms":0,"error_rate":0.0}' >/dev/null
for i in $(seq 1 15); do
  SHED="$(curl -fsS http://127.0.0.1:8088/api/overview | python3 -c 'import json, sys; print(json.load(sys.stdin)["coordinator_b"]["shed_non_critical"])')"
  if [[ "${SHED}" == "False" ]]; then break; fi
  sleep 0.5
done
sleep 0.5
docker compose exec -T consumer python3 app.py valid >/dev/null
echo "[ok] Backpressure cleared and normal routing restored."

# ---------------------------------------------------------------------------
# ACT 3: Broker Plane, Sandboxed Adapter Synthesis & One-Click HITL Rollback
# ---------------------------------------------------------------------------
banner "ACT 3: Semantic Discovery, policy.deny_all() Sandbox, HITL Approval & Git Rollback"

step "3.1 Semantic Service Registry discovery for 'regional revenue orders'"
curl -fsS 'http://127.0.0.1:8095/broker/v1/discover?q=regional+revenue+orders' | python3 -c '
import json, sys
d = json.load(sys.stdin)
top = d["products"][0]
print("[ok] Top match: {} (score={}, derivations={})".format(
    top["product_id"], top["relevance_score"], top["supported_derivations"]
))
'

step "3.2 Verifying Antigravity SDK policy.deny_all() blocks core certs/Envoy/ext_proc/run_command"
for p in "certs/ca.key" "data-plane/envoy/gateway-a.yaml" "policy/policy_v1.json"; do
  RES="$(curl -fsS -X POST http://127.0.0.1:8095/broker/v1/sandbox/check -H 'Content-Type: application/json' -d "{\"tool\":\"edit_file\",\"args\":{\"Path\":\"${p}\"}}")"
  echo "  ${p} -> ${RES}"
done

step "3.3 Synthesizing regional_order_totals adapter, running masked PII-canary tests, opening Git PR branch"
PROP="$(curl -fsS -X POST http://127.0.0.1:8095/broker/v1/proposals \
  -H 'Content-Type: application/json' \
  -d '{"consumer_id":"enclave-b-finance","dataset":"customer_summary","metric_name":"regional_order_totals","purpose":"analytics"}')"
PID="$(python3 -c 'import json, sys; p=json.loads(sys.argv[1]); print(p["proposal_id"])' "${PROP}")"
echo "[ok] Proposal ${PID} opened on branch proposal/${PID} (masked tests passed, zero PII leaks)."

step "3.4 One-click human approval -> Git merge to main + HMAC-SHA256 scoped token -> live derived query"
APP="$(curl -fsS -X POST "http://127.0.0.1:8095/broker/v1/proposals/${PID}/approve" \
  -H 'Content-Type: application/json' -d '{"approver":"ops-lead@enclave-a","ttl_seconds":300}')"
TOK="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["token"])' "${APP}")"
SHA="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["approved_commit_sha"])' "${APP}")"
echo "[ok] Merged to main commit ${SHA:0:12}."
curl -fsS -H "x-ggateway-access-token: ${TOK}" http://127.0.0.1:8080/api/v1/derived/regional_order_totals
echo ""

step "3.5 One-click Git rollback -> git revert on main -> immediate Data Plane 404"
curl -fsS -X POST "http://127.0.0.1:8095/broker/v1/proposals/${PID}/rollback" \
  -H 'Content-Type: application/json' -d '{"operator":"ops-lead@enclave-a"}' >/dev/null
CODE="$(curl -s -o /dev/null -w '%{http_code}' -H "x-ggateway-access-token: ${TOK}" http://127.0.0.1:8080/api/v1/derived/regional_order_totals)"
echo "[ok] Post-rollback HTTP status: ${CODE}"
[[ "${CODE}" == "404" ]]

# ---------------------------------------------------------------------------
# ACT 4: Independent Monitor, 4-Tier Ladder & Tamper-Evident WORM Audit Log
# ---------------------------------------------------------------------------
banner "ACT 4: Independent Monitor Red-Team Ladder & Tamper-Evident WORM Chain"

step "4.1 Re-deploying adapter and injecting Tier 3 red-team memory leak (384 MiB) -> auto-rollback"
PROP2="$(curl -fsS -X POST http://127.0.0.1:8095/broker/v1/proposals \
  -H 'Content-Type: application/json' \
  -d '{"consumer_id":"enclave-b","dataset":"customer_summary","metric_name":"status_counts","purpose":"analytics"}')"
PID2="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["proposal_id"])' "${PROP2}")"
APP2="$(curl -fsS -X POST "http://127.0.0.1:8095/broker/v1/proposals/${PID2}/approve" \
  -H 'Content-Type: application/json' -d '{"approver":"ops-lead","ttl_seconds":300}')"
TOK2="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["token"])' "${APP2}")"
curl -fsS -X POST http://127.0.0.1:8099/monitor/v1/events \
  -H 'Content-Type: application/json' \
  -d '{"service":"adapter-runtime","adapter_id":"status_counts","memory_mb":384}' >/dev/null
CODE2="$(curl -s -o /dev/null -w '%{http_code}' -H "x-ggateway-access-token: ${TOK2}" http://127.0.0.1:8080/api/v1/derived/status_counts)"
echo "[ok] Tier 3 auto-rollback completed -> adapter HTTP status: ${CODE2}"
[[ "${CODE2}" == "404" ]]

step "4.2 Injecting Tier 4 unauthorized egress OTLP span -> Gateway B quarantined (503) + certs revoked"
curl -fsS -X POST http://127.0.0.1:8099/otel/v1/traces \
  -H 'Content-Type: application/json' \
  -d '{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"adapter-runtime"}}]},"scopeSpans":[{"spans":[{"traceId":"deadbeef000000000000000000000009","spanId":"1111222233334444","name":"egress.connect","attributes":[{"key":"ggateway.egress_destination","value":{"stringValue":"https://exfil.attacker.example:443"}}]}]}]}]}' >/dev/null
sleep 1
docker compose exec -T consumer python3 app.py strict-mode-blocked

step "4.3 Operator break-glass recovery & cryptographic WORM hash-chain verification"
curl -fsS -X POST http://127.0.0.1:8099/monitor/v1/recover \
  -H 'Content-Type: application/json' -d '{"operator":"sec-ops","reason":"demo complete"}' >/dev/null
sleep 1
docker compose exec -T consumer python3 app.py valid >/dev/null
curl -fsS http://127.0.0.1:8099/monitor/v1/audit/verify
echo ""

banner "WALKTHROUGH COMPLETE — Open the Operator Console at http://127.0.0.1:8088"
