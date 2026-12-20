# gGateway Development Plan (6-Week PoC)

A 4-phase, layered proof-of-concept plan built with **Google Antigravity** and **Google Cloud** (Cloud Run by default to keep idle costs near zero). Each phase produces a runnable, testable milestone.

---

## Phase 1: Foundation & Fail-Closed Data Plane (Weeks 1–2)
**Goal:** Establish two isolated enclaves communicating through a deterministic, fail-closed Envoy gateway pair.

- **Build:**
  - Enclave A (mock Producer API with allowed and sensitive fields) and Enclave B (mock Consumer client)
  - Envoy Proxy instances at each edge terminating mTLS with test certs
  - Rust (`tonic`) `ext_proc` service wired to Envoy with `failure_mode_allow: false` for JSON schema validation and PII redaction
  - OpenTelemetry Collector forwarding spans with W3C `traceparent` propagation
- **Antigravity Workflow:** Use `/swarm` to scaffold `envoy.yaml`, `ext-proc-rs`, and mock services in parallel Git worktrees inside the terminal sandbox.
- **GCP Services:** Cloud Run (4 small services), Secret Manager (mTLS certs), Cloud Trace.
- **Exit Criteria:** Valid requests pass with minimal overhead; disallowed/malformed payloads return `403/422`; killing `ext_proc` causes Envoy to immediately drop traffic (fail-closed).

## Phase 2: Peer Control Plane & Collaborative Backpressure (Week 3)
**Goal:** Turn two isolated firewalls into cooperating peers.

- **Build:**
  - Go `PeerCoordinator` implementing the `gateway.peer.v1` bidirectional gRPC stream over a separate mTLS port
  - Startup `CapabilityManifest` handshake (divergent policy hashes trigger restricted mode)
  - Proactive `BackpressureAdvisory`: artificial latency on Enclave A causes Gateway B to dynamically lower Envoy rate limits via xDS
- **Antigravity Workflow:** Use `/run-workflow` to execute deterministic latency-injection and load-shedding tests.
- **GCP Services:** Cloud Run (internal gRPC ingress with Direct VPC egress), Cloud Monitoring, VPC Service Controls (dry-run perimeter).
- **Exit Criteria:** Under simulated producer overload, Gateway B sheds non-critical traffic locally before it crosses the enclave boundary.

## Phase 3: Broker Plane & Sandboxed Self-Configuration (Weeks 4–5)
**Goal:** Demonstrate on-demand discovery, proxied access approval, and agent-generated adapter code with human-in-the-loop (HITL) oversight.

- **Build:**
  - Lightweight Semantic Service Registry indexing mock data products
  - Proxied approval flow (unapproved request -> approval webhook -> short-lived scoped token -> active route)
  - Sandboxed agent builder that writes a small transformation/aggregation adapter for a derived metric, runs unit tests against masked data, and opens a Git-backed PR / Config Bundle for one-click human approval
- **Antigravity Workflow:** Embed the Antigravity SDK with `policy.deny_all()` and explicit `policy.allow(...)` rules so the agent can only write adapters/PRs—never touch core certs or Envoy's fail-closed base config.
- **GCP Services:** Cloud Build (sandboxed compile/test runner), Artifact Registry, Firestore (registry), Pub/Sub (approval queue).
- **Exit Criteria:** A human operator approves an agent-generated adapter in one click, deploying it to the Data Plane with one-click Git rollback.

## Phase 4: Independent Monitor & Break-Glass Oversight (Week 6)
**Goal:** Prove the gateway cannot tamper with its own oversight and automatically reverts bad configurations.

- **Build:**
  - Isolated Independent Monitor daemon with read-only access to sanitized OpenTelemetry streams and an append-only WORM audit log
  - Deterministic violation rules: config hash matches last human-approved Git commit, zero DLP/PII leaks, memory/latency within SLA
  - 4-tier automated response ladder (Observe -> Pause -> Rollback -> Quarantine) wired to a privileged break-glass webhook
- **Antigravity Workflow:** Run `/teamwork` Auditor/Critic gates to red-team the gateway with deliberately buggy or policy-violating adapters.
- **GCP Services:** Cloud Logging, Cloud Storage with Bucket Lock (WORM), Cloud Run Job (Monitor daemon), IAM / Secret Manager (cert revocation).
- **Exit Criteria:** Injecting an unauthorized egress attempt or memory-leaking plugin triggers automated rollback within seconds and logs a tamper-evident audit entry.

---

## Explicitly Deferred (Post-PoC)
- Production SPIFFE/SPIRE deployment (use local/Secret Manager test CA for PoC)
- Kernel-level eBPF/Cilium packet tapping (upgrade Data Plane to GKE Autopilot later)
- Multi-tenant billing, marketplaces, and complex RBAC

---

## Estimated 6-Week Non-Labor Budget
| Scenario | GCP Infra | Antigravity / AI | Total (6 Weeks) |
| :--- | :--- | :--- | :--- |
| **Lean PoC** (1 dev, Cloud Run, AI Pro/Ultra 5x) | $25 – $60 | $30 – $150 | **$55 – $210** |
| **Standard PoC** (2 devs, Cloud Run + Org billing) | $50 – $115 | $300 – $500 | **$350 – $615** |
| **Production-Like PoC** (2 devs, GKE Autopilot) | $150 – $365 | $400 – $800 | **$550 – $1,165** |