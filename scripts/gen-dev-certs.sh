#!/usr/bin/env bash
# Generate local development CA and mTLS certificates for gGateway Phase 1 PoC.
# All generated keys/certs live in ./certs (gitignored).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT_DIR="${ROOT_DIR}/certs"
mkdir -p "${CERT_DIR}"

echo "[certs] Generating local test CA in ${CERT_DIR}..."
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "${CERT_DIR}/ca.key" \
  -out "${CERT_DIR}/ca.crt" \
  -days 365 \
  -subj "/CN=gGateway-Dev-CA/O=semanticarchitectures" 2>/dev/null

gen_leaf() {
  local name="$1"
  local san="$2"
  local ext_file="${CERT_DIR}/${name}.ext"

  cat > "${ext_file}" <<EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = ${san}
EOF

  openssl req -newkey rsa:2048 -nodes \
    -keyout "${CERT_DIR}/${name}.key" \
    -out "${CERT_DIR}/${name}.csr" \
    -subj "/CN=${name}/O=semanticarchitectures" 2>/dev/null

  openssl x509 -req \
    -in "${CERT_DIR}/${name}.csr" \
    -CA "${CERT_DIR}/ca.crt" \
    -CAkey "${CERT_DIR}/ca.key" \
    -CAcreateserial \
    -out "${CERT_DIR}/${name}.crt" \
    -days 365 \
    -extfile "${ext_file}" 2>/dev/null

  rm -f "${CERT_DIR}/${name}.csr" "${ext_file}"
  chmod 644 "${CERT_DIR}/${name}.crt" "${CERT_DIR}/${name}.key"
  echo "[certs] Issued ${name}.crt (SAN: ${san})"
}

gen_leaf "gateway-a" "DNS:gateway-a,DNS:localhost,IP:127.0.0.1"
gen_leaf "gateway-b" "DNS:gateway-b,DNS:localhost,IP:127.0.0.1"
gen_leaf "coordinator-a" "DNS:coordinator-a,DNS:localhost,IP:127.0.0.1"
gen_leaf "coordinator-b" "DNS:coordinator-b,DNS:localhost,IP:127.0.0.1"

# Generate an untrusted self-signed cert for negative mTLS tests
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "${CERT_DIR}/rogue.key" \
  -out "${CERT_DIR}/rogue.crt" \
  -days 30 \
  -subj "/CN=rogue-client/O=untrusted" 2>/dev/null
chmod 644 "${CERT_DIR}/rogue.crt" "${CERT_DIR}/rogue.key"
chmod 644 "${CERT_DIR}/ca.crt"

echo "[certs] Done. Generated CA, gateway-a, gateway-b, and rogue test certs."
