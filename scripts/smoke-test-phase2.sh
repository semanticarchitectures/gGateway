#!/usr/bin/env bash
# Automated Phase 2 Exit-Criteria Smoke Test for gGateway:
# 1. Mutual TLS PeerCoordinator handshake (gateway.peer.v1 over :9443) + canonical policy hash match
# 2. Baseline valid request passes via dynamic Envoy xDS RDS
# 3. Simulated Enclave A Producer latency triggers BackpressureAdvisory -> Gateway B sheds non-critical
#    traffic locally (429) with ZERO requests reaching Enclave A Producer
# 4. Critical traffic still passes under backpressure while bursts hit Gateway B's lowered xDS rate limit (429)
# 5. Clearing Producer fault automatically recovers normal routing
# 6. Divergent policy hashes trigger PolicySyncRequest(enter_strict_mode=true) -> Gateway B blocks API traffic (503)
#    until policy hashes converge again
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

if [[ ! -f "${ROOT_DIR}/certs/coordinator-a.crt" ]]; then
  "${ROOT_DIR}/scripts/gen-dev-certs.sh"
fi

EXPECTED_HASH="$("${ROOT_DIR}/scripts/policy-hash.sh")"
echo "[phase2] Canonical policy hash: ${EXPECTED_HASH}"

echo "[phase2] Building and starting Phase 1 + Phase 2 stack..."
docker compose up -d --build --force-recreate

echo "[phase2] Waiting for data plane & xDS routes to become ready..."
for i in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8080/healthz >/dev/null 2>&1; then
    echo "[phase2] Data plane is healthy."
    break
  fi
  if [[ "${i}" -eq 30 ]]; then
    echo "[phase2] ERROR: Data plane failed to become ready." >&2
    docker compose logs --tail=50
    exit 1
  fi
  sleep 2
done

coord_b_status() {
  docker compose exec -T consumer python3 -c 'import urllib.request; print(urllib.request.urlopen("http://coordinator-b:8090/status").read().decode())'
}

producer_metrics() {
  docker compose exec -T producer python3 -c 'import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:9000/admin/metrics").read().decode())'
}

set_producer_fault() {
  local payload="$1"
  docker compose exec -T producer python3 -c '
import sys, urllib.request
req = urllib.request.Request("http://127.0.0.1:9000/admin/fault", data=sys.argv[1].encode(), headers={"Content-Type": "application/json"}, method="POST")
print(urllib.request.urlopen(req).read().decode())
' "${payload}"
}

set_policy_override() {
  local payload="$1"
  docker compose exec -T consumer python3 -c '
import sys, urllib.request
req = urllib.request.Request("http://coordinator-b:8090/admin/policy-override", data=sys.argv[1].encode(), headers={"Content-Type": "application/json"}, method="POST")
print(urllib.request.urlopen(req).read().decode())
' "${payload}"
}

wait_coord_b() {
  local expr="$1"
  local label="$2"
  for i in $(seq 1 20); do
    local st
    st="$(coord_b_status)"
    if python3 -c "import json, sys; s=json.loads(sys.argv[1]); sys.exit(0 if (${expr}) else 1)" "${st}"; then
      echo "[phase2] ${label}: ${st}"
      return 0
    fi
    sleep 0.5
  done
  echo "[phase2] ERROR: Timed out waiting for ${label}. Last status: $(coord_b_status)" >&2
  docker compose logs --tail=40 coordinator-a coordinator-b
  exit 1
}

echo "[phase2] 1/6 Verifying mTLS PeerCoordinator CapabilityManifest handshake..."
wait_coord_b "s['peer_connected'] and s['handshake_ok'] and not s['strict_mode'] and s['policy_hash'] == '${EXPECTED_HASH}'" "mTLS handshake"

echo "[phase2] 2/6 Verifying baseline valid request through dynamic xDS RDS..."
docker compose exec -T consumer python3 app.py valid >/dev/null

echo "[phase2] 3/6 Injecting 400ms Producer overload and verifying local load shedding..."
BEFORE_COUNT="$(producer_metrics | python3 -c 'import json, sys; print(json.load(sys.stdin)["metrics"]["query_requests"])')"
set_producer_fault '{"delay_ms": 400, "error_rate": 0.0}' >/dev/null
wait_coord_b "s['shed_non_critical'] and s['max_rps'] == 2" "backpressure advisory + xDS push"
sleep 0.5

for n in 1 2 3; do
  docker compose exec -T consumer python3 app.py shed-low
done

AFTER_SHED_COUNT="$(producer_metrics | python3 -c 'import json, sys; print(json.load(sys.stdin)["metrics"]["query_requests"])')"
echo "[phase2] Producer query_requests before=${BEFORE_COUNT}, after 3 shed low-priority requests=${AFTER_SHED_COUNT}"
if [[ "${AFTER_SHED_COUNT}" != "${BEFORE_COUNT}" ]]; then
  echo "[phase2] ERROR: Non-critical traffic crossed the enclave boundary during backpressure!" >&2
  exit 1
fi

echo "[phase2] 4/6 Verifying critical traffic passes and burst hits dynamically lowered xDS rate limit..."
docker compose exec -T consumer python3 app.py pass-critical
docker compose exec -T consumer python3 app.py burst-ratelimit

echo "[phase2] 5/6 Clearing Producer overload and verifying automatic recovery..."
set_producer_fault '{"delay_ms": 0, "error_rate": 0.0}' >/dev/null
wait_coord_b "not s['shed_non_critical'] and s['max_rps'] == 100" "backpressure recovery"
sleep 0.5
docker compose exec -T consumer python3 app.py valid >/dev/null

echo "[phase2] 6/6 Simulating policy hash divergence -> strict mode -> convergence..."
set_policy_override '{"policy_hash": "drifted-policy-hash-deadbeef"}' >/dev/null
wait_coord_b "s['strict_mode'] and not s['handshake_ok']" "strict mode activated"
sleep 0.5
docker compose exec -T consumer python3 app.py strict-mode-blocked
curl -fsS http://127.0.0.1:8080/healthz >/dev/null

set_policy_override '{"policy_hash": ""}' >/dev/null
wait_coord_b "not s['strict_mode'] and s['handshake_ok']" "strict mode cleared"
sleep 0.5
docker compose exec -T consumer python3 app.py valid >/dev/null

echo "[phase2] ALL 6 PHASE 2 EXIT CRITERIA PASSED."
