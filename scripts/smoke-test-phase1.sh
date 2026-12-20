#!/usr/bin/env bash
# Automated Phase 1 Exit-Criteria Smoke Test for gGateway:
# 1. Enclave network isolation (Enclave B cannot reach Producer directly)
# 2. Valid request succeeds (200), redacts PII, and carries canonical policy hash
# 3. Malformed/schema-invalid payload returns 422
# 4. Disallowed field returns 403
# 5. W3C traceparent propagates end-to-end to OpenTelemetry Collector
# 6. Stopping ext-proc-a triggers immediate fail-closed rejection (5xx)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

if [[ ! -f "${ROOT_DIR}/certs/ca.crt" ]]; then
  "${ROOT_DIR}/scripts/gen-dev-certs.sh"
fi

EXPECTED_HASH="$("${ROOT_DIR}/scripts/policy-hash.sh")"
echo "[smoke] Canonical policy bundle hash: ${EXPECTED_HASH}"

echo "[smoke] Starting Phase 1 Docker Compose stack..."
docker compose up -d --build --force-recreate

echo "[smoke] Waiting for Gateway B -> Gateway A -> ext_proc -> Producer readiness..."
for i in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8080/healthz >/dev/null 2>&1; then
    echo "[smoke] Data plane is healthy."
    break
  fi
  if [[ "${i}" -eq 30 ]]; then
    echo "[smoke] ERROR: Data plane failed to become ready." >&2
    docker compose logs --tail=50
    exit 1
  fi
  sleep 2
done

echo "[smoke] 1/6 Checking enclave network isolation..."
docker compose exec -T consumer python3 app.py direct-isolation

echo "[smoke] 2/6 Checking valid request, PII redaction, and policy hash..."
VALID_OUT="$(docker compose exec -T consumer python3 app.py valid)"
echo "${VALID_OUT}"
TRACE_ID="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["trace_id"])' "${VALID_OUT}")"
RESP_HASH="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1]).get("policy_hash") or "")' "${VALID_OUT}")"
if [[ "${RESP_HASH}" != "${EXPECTED_HASH}" ]]; then
  echo "[smoke] ERROR: Policy hash mismatch: got '${RESP_HASH}', expected '${EXPECTED_HASH}'" >&2
  exit 1
fi

echo "[smoke] 3/6 Checking schema-invalid payload rejection (422)..."
docker compose exec -T consumer python3 app.py invalid-schema

echo "[smoke] 4/6 Checking disallowed request field rejection (403)..."
docker compose exec -T consumer python3 app.py denied-field

echo "[smoke] 5/6 Checking end-to-end W3C traceparent propagation for trace ${TRACE_ID}..."
TRACE_OK=0
for attempt in $(seq 1 12); do
  if docker compose logs --no-color otel-collector | python3 -c '
import re, sys
trace_id = sys.argv[1].lower()
text = sys.stdin.read()
services = set()
blocks = re.split(r"ResourceSpans #\d+", text)
for block in blocks[1:]:
    if trace_id in block.lower():
        m = re.search(r"service\.name:\s*Str\(([^)]+)\)", block)
        if m:
            services.add(m.group(1))
required = {"enclave-b-consumer", "gateway-b", "gateway-a", "enclave-a-producer"}
missing = required - services
if not missing:
    print(f"[smoke] Observed trace {trace_id} across all services: {sorted(services)}")
    sys.exit(0)
if sys.argv[2] == "final":
    print(f"[smoke] Observed trace {trace_id} across services: {sorted(services)}")
    print(f"[smoke] ERROR: Missing services in distributed trace: {sorted(missing)}", file=sys.stderr)
sys.exit(1)
' "${TRACE_ID}" "$([[ "${attempt}" -eq 12 ]] && echo final || echo retry)"; then
    TRACE_OK=1
    break
  fi
  sleep 1
done
if [[ "${TRACE_OK}" -ne 1 ]]; then
  exit 1
fi

echo "[smoke] 6/6 Checking fail-closed behavior when ext-proc-a is stopped..."
docker compose stop ext-proc-a
docker compose exec -T consumer python3 app.py fail-closed
echo "[smoke] Restarting ext-proc-a and confirming recovery..."
docker compose start ext-proc-a
sleep 2
docker compose exec -T consumer python3 app.py valid >/dev/null

echo "[smoke] ALL 6 PHASE 1 EXIT CRITERIA PASSED."
