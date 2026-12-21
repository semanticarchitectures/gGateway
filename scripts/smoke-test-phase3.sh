#!/usr/bin/env bash
# Automated Phase 3 Exit-Criteria Smoke Test for gGateway:
# 1. Semantic Service Registry discovery
# 2. Antigravity SDK SandboxPolicyGuard (policy.deny_all() blocks core certs/Envoy/ext_proc/policy/run_command)
# 3. Unapproved derived-metric access is fail-closed rejected (403) at Rust ext_proc
# 4. Sandboxed adapter builder generates regional_order_totals, passes masked-data unit tests, opens Git PR branch
# 5. One-click human approval merges PR to `main`, deploys to Enclave A Data Plane, and mints scoped HMAC token -> 200 derived metric with zero PII
# 6. Token scope mismatch against another derived endpoint is rejected (403) at Rust ext_proc
# 7. One-click Git rollback (`git revert` on `main`) immediately removes adapter from Data Plane (404)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

if [[ ! -f "${ROOT_DIR}/certs/coordinator-a.crt" ]]; then
  "${ROOT_DIR}/scripts/gen-dev-certs.sh"
fi

echo "[phase3] Rebuilding and starting clean Phase 1 + 2 + 3 stack..."
docker compose down -v >/dev/null 2>&1 || true
docker compose up -d --build --force-recreate

echo "[phase3] Waiting for Gateway B and Broker Plane readiness..."
for i in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8080/healthz >/dev/null 2>&1 \
     && curl -fsS http://127.0.0.1:8095/healthz >/dev/null 2>&1; then
    echo "[phase3] Data plane and Broker plane are healthy."
    break
  fi
  if [[ "${i}" -eq 30 ]]; then
    echo "[phase3] ERROR: Stack failed to become ready." >&2
    docker compose logs --tail=50
    exit 1
  fi
  sleep 2
done

echo "[phase3] 1/7 Testing Semantic Service Registry discovery..."
DISC="$(curl -fsS 'http://127.0.0.1:8095/broker/v1/discover?q=regional+revenue+orders')"
echo "${DISC}"
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
assert d["count"] >= 1, "expected at least one semantic match"
assert d["products"][0]["product_id"] == "customer_summary", f"unexpected top hit: {d}"
' "${DISC}"

echo "[phase3] 2/7 Verifying policy.deny_all() sandbox boundaries..."
python3 -c '
import json, urllib.request
def check(tool, args):
    req = urllib.request.Request(
        "http://127.0.0.1:8095/broker/v1/sandbox/check",
        data=json.dumps({"tool": tool, "args": args}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    return json.loads(urllib.request.urlopen(req).read().decode())

assert check("create_file", {"Path": "adapters/generated/regional_order_totals.py"})["allowed"] is True
for tool, args in [
    ("create_file", {"Path": "certs/ca.key"}),
    ("edit_file", {"Path": "data-plane/envoy/gateway-a.yaml"}),
    ("edit_file", {"Path": "data-plane/ext-proc-rs/src/main.rs"}),
    ("edit_file", {"Path": "policy/policy_v1.json"}),
    ("run_command", {"CommandLine": "cat /etc/passwd"}),
]:
    res = check(tool, args)
    assert res["allowed"] is False, f"expected deny for {tool} {args}, got {res}"
print("[phase3] Sandbox policy checks passed (all core paths and shell exec denied).")
'

echo "[phase3] 3/7 Verifying unapproved derived-metric request is fail-closed rejected (403)..."
UNAUTH_CODE="$(curl -s -o /tmp/p3_unauth.json -w '%{http_code}' http://127.0.0.1:8080/api/v1/derived/regional_order_totals)"
echo "HTTP ${UNAUTH_CODE}: $(cat /tmp/p3_unauth.json)"
if [[ "${UNAUTH_CODE}" != "403" ]]; then
  echo "[phase3] ERROR: Expected 403 for unapproved derived request, got ${UNAUTH_CODE}" >&2
  exit 1
fi

echo "[phase3] 4/7 Submitting sandboxed adapter proposal (synthesis + masked unit tests + Git PR branch)..."
PROP_JSON="$(curl -fsS -X POST http://127.0.0.1:8095/broker/v1/proposals \
  -H 'Content-Type: application/json' \
  -d '{"consumer_id":"enclave-b-finance","dataset":"customer_summary","metric_name":"regional_order_totals","purpose":"analytics"}')"
PROPOSAL_ID="$(python3 -c '
import json, sys
p = json.loads(sys.argv[1])
assert p["status"] == "pending_human_approval"
assert p["webhook_dispatched"] is True
assert p["test_report"]["passed"] is True
assert p["test_report"]["zero_pii_leak"] is True
assert "def transform(records):" in p["git"]["diff"]
print(p["proposal_id"])
' "${PROP_JSON}")"
echo "[phase3] Created proposal ${PROPOSAL_ID} (masked unit tests passed, Git PR branch opened)."

echo "[phase3] 5/7 Performing one-click human approval -> Data Plane deployment -> verified derived query..."
APPROVE_JSON="$(curl -fsS -X POST "http://127.0.0.1:8095/broker/v1/proposals/${PROPOSAL_ID}/approve" \
  -H 'Content-Type: application/json' \
  -d '{"approver":"ops-lead@enclave-a","ttl_seconds":300}')"
TOKEN="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["token"])' "${APPROVE_JSON}")"
APPROVED_SHA="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["approved_commit_sha"])' "${APPROVE_JSON}")"
echo "[phase3] Approved & merged to main commit ${APPROVED_SHA}."

DERIVED_OUT="$(curl -fsS -H "x-ggateway-access-token: ${TOKEN}" http://127.0.0.1:8080/api/v1/derived/regional_order_totals)"
echo "${DERIVED_OUT}"
python3 -c '
import json, sys
raw = sys.argv[1]
expected_sha = sys.argv[2]
doc = json.loads(raw)
assert doc["adapter_id"] == "regional_order_totals"
assert doc["approved_commit_sha"] == expected_sha
res = doc["result"]
assert res["total_records"] == 2
assert res["grand_total_order_value"] == 2315.5
for pii in ("123-45-6789", "alice.johnson@example.com", "4532-1111-2222-3333", "ACCT-99887766"):
    assert pii not in raw, f"PII leak detected in derived response: {pii}"
' "${DERIVED_OUT}" "${APPROVED_SHA}"

echo "[phase3] 6/7 Verifying scoped token cannot access another derived endpoint (403)..."
WRONG_SCOPE_CODE="$(curl -s -o /tmp/p3_scope.json -w '%{http_code}' \
  -H "x-ggateway-access-token: ${TOKEN}" \
  http://127.0.0.1:8080/api/v1/derived/status_counts)"
echo "HTTP ${WRONG_SCOPE_CODE}: $(cat /tmp/p3_scope.json)"
if [[ "${WRONG_SCOPE_CODE}" != "403" ]]; then
  echo "[phase3] ERROR: Expected 403 for wrong-scope token, got ${WRONG_SCOPE_CODE}" >&2
  exit 1
fi

echo "[phase3] 7/7 Performing one-click Git rollback and verifying immediate Data Plane removal..."
ROLLBACK_JSON="$(curl -fsS -X POST "http://127.0.0.1:8095/broker/v1/proposals/${PROPOSAL_ID}/rollback" \
  -H 'Content-Type: application/json' \
  -d '{"operator":"ops-lead@enclave-a"}')"
ROLLBACK_SHA="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["rollback_commit_sha"])' "${ROLLBACK_JSON}")"
echo "[phase3] Rolled back on main to revert commit ${ROLLBACK_SHA}."

POST_ROLLBACK_CODE="$(curl -s -o /tmp/p3_rollback.json -w '%{http_code}' \
  -H "x-ggateway-access-token: ${TOKEN}" \
  http://127.0.0.1:8080/api/v1/derived/regional_order_totals)"
echo "HTTP ${POST_ROLLBACK_CODE}: $(cat /tmp/p3_rollback.json)"
if [[ "${POST_ROLLBACK_CODE}" != "404" ]]; then
  echo "[phase3] ERROR: Expected 404 after Git rollback, got ${POST_ROLLBACK_CODE}" >&2
  exit 1
fi

rm -f /tmp/p3_unauth.json /tmp/p3_scope.json /tmp/p3_rollback.json
echo "[phase3] ALL 7 PHASE 3 EXIT CRITERIA PASSED."
