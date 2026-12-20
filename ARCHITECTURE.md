# gGateway Reference Architecture

## Core Design Principle: Strict Plane Separation
1. **Data Plane (Hot Path):** Envoy Proxy (mTLS via SPIFFE/SPIRE or test CA) + Rust (`tonic`) `ext_proc` filter (`failure_mode_allow: false`) for deterministic schema validation, PII scrubbing, and audit logging.
2. **Control Plane (Peer Coordinator):** Go daemon maintaining a bidirectional mTLS gRPC stream (`gateway.peer.v1`) for capability handshakes, policy hash sync, and proactive backpressure advisories pushed to Envoy via xDS.
3. **Broker & Synthesis Plane:** Semantic service registry + proxied access approval workflow + sandboxed coding agent (Antigravity SDK with `policy.deny_all()` and explicit allow-lists) that writes new adapters/transformers as Git-backed PRs.
4. **Independent Monitoring Plane:** Out-of-band observer with read-only access to sanitized OpenTelemetry streams and an append-only WORM audit log (Cloud Storage Bucket Lock). Enforces hard rules (config hash drift, DLP leaks, unauthorized egress) and soft anomalies with a 4-tier response ladder (Observe -> Pause -> Rollback -> Quarantine).

## Repository Layout
```text
gGateway/
├── ARCHITECTURE.md
├── DEVELOPMENT_PLAN.md
├── proto/
│   └── peer_v1.proto
├── data-plane/
│   ├── envoy.yaml
│   └── ext-proc-rs/
├── control-plane/
│   └── coordinator-go/
├── broker-plane/
├── monitor/
└── telemetry/
    └── otel-collector.yaml
```

## Local vs. Cloud Run Transport Topology
- **Local PoC Sandbox (Docker Compose):** Three isolated bridge networks (`enclave_a_net`, `cross_enclave_net`, `enclave_b_net`) enforce network separation so Enclave B can only reach Enclave A through the `Gateway B --mTLS--> Gateway A` path. Envoy terminates and originates mutual TLS directly using a local test CA.
- **Google Cloud (Cloud Run):** Because standard Cloud Run HTTPS ingress terminates TLS at Google Front End (GFE), production-like Cloud Run deployments run Envoy + `ext_proc` as a multi-container service (communicating over `127.0.0.1` or Unix domain sockets) with internal Direct VPC egress for peer mTLS (`gateway.peer.v1`) and inter-enclave traffic, or promote to GKE Autopilot when direct L4 mTLS/eBPF tapping is required.
