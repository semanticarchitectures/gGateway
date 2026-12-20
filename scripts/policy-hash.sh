#!/usr/bin/env bash
# Compute canonical SHA-256 hash of a gGateway policy bundle.
set -euo pipefail

POLICY_FILE="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/policy/policy_v1.json}"
python3 -c '
import hashlib, json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
print(hashlib.sha256(canonical).hexdigest())
' "${POLICY_FILE}"
