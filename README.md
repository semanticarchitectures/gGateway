# gGateway

An intelligent, self-aware cross-enclave gateway and information broker PoC built with Envoy, Rust (`ext_proc`), Go, OpenTelemetry, and Google Antigravity on Google Cloud.

## Key Documents
- [`ARCHITECTURE.md`](./ARCHITECTURE.md) — Data plane, control plane, broker plane, and independent monitoring design.
- [`DEVELOPMENT_PLAN.md`](./DEVELOPMENT_PLAN.md) — 6-week, 4-phase PoC roadmap and GCP/Antigravity cost estimate.
- [`DEMO_GUIDE.md`](./DEMO_GUIDE.md) — Detailed technical and presenter walkthrough of the 4-Act live demo and Operator Console.
- [`proto/peer_v1.proto`](./proto/peer_v1.proto) — Peer-negotiation gRPC contract.

## Quick Vision
- **Simple firewall -> Intelligent broker:** Mediates cross-enclave information flows, negotiates access approvals, and synthesizes derived data on demand.
- **Fail-closed data plane:** Fast, deterministic inspection via Envoy + Rust `ext_proc` (`failure_mode_allow: false`).
- **Human-in-the-loop self-configuration:** Coding agent generates adapters/PRs in a sandbox; humans approve before promotion.
- **Independent oversight:** Out-of-band monitor with immutable WORM audit logs and automated rollback/quarantine.

## Local PoC Quickstart (Docker Compose)
```bash
# 1. Generate local dev CA and mTLS certificates (stored in gitignored ./certs)
./scripts/gen-dev-certs.sh

# 2. Phase 1: Verify fail-closed cross-enclave data plane, PII redaction, and OTel tracing
./scripts/smoke-test-phase1.sh

# 3. Phase 2: Verify Go PeerCoordinator mTLS handshake, xDS local load shedding, and strict mode
./scripts/smoke-test-phase2.sh

# 4. Phase 3: Verify Broker Plane semantic discovery, sandboxed adapter synthesis, HITL approve & Git rollback
./scripts/smoke-test-phase3.sh

# 5. Phase 4: Verify Independent Monitor WORM audit log, 4-tier ladder & red-team auto-rollback/quarantine
./scripts/smoke-test-phase4.sh

# 6. Run the narrated 4-Act live demo walkthrough & launch Operator Console (http://127.0.0.1:8088)
./scripts/demo-walkthrough.sh

# 7. Inspect canonical policy bundle SHA-256 hash
./scripts/policy-hash.sh
```
