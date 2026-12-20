# gGateway

An intelligent, self-aware cross-enclave gateway and information broker PoC built with Envoy, Rust (`ext_proc`), Go, OpenTelemetry, and Google Antigravity on Google Cloud.

## Key Documents
- [`ARCHITECTURE.md`](./ARCHITECTURE.md) — Data plane, control plane, broker plane, and independent monitoring design.
- [`DEVELOPMENT_PLAN.md`](./DEVELOPMENT_PLAN.md) — 6-week, 4-phase PoC roadmap and GCP/Antigravity cost estimate.
- [`proto/peer_v1.proto`](./proto/peer_v1.proto) — Peer-negotiation gRPC contract.

## Quick Vision
- **Simple firewall -> Intelligent broker:** Mediates cross-enclave information flows, negotiates access approvals, and synthesizes derived data on demand.
- **Fail-closed data plane:** Fast, deterministic inspection via Envoy + Rust `ext_proc` (`failure_mode_allow: false`).
- **Human-in-the-loop self-configuration:** Coding agent generates adapters/PRs in a sandbox; humans approve before promotion.
- **Independent oversight:** Out-of-band monitor with immutable WORM audit logs and automated rollback/quarantine.