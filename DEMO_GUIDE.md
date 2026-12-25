# gGateway 4-Act Live Demo — Detailed Technical Walkthrough

This guide explains what happens under the hood across every container, network boundary, protocol, and UI indicator during the **gGateway 4-Act Demo**—whether driven interactively via the **Operator Console** (`http://127.0.0.1:8088`), its **Run 4-Act Guided Demo** button, or the CLI script ([`scripts/demo-walkthrough.sh`](./scripts/demo-walkthrough.sh)).

---

## 0. Topology & Isolation Boundaries

Before Act 1 begins, [`docker-compose.yml`](./docker-compose.yml) stands up **10 containers across 7 isolated Docker bridge networks** and **2 least-privilege volumes**:

```mermaid
flowchart LR
  subgraph EnclaveB["Enclave B (Consumer Side)"]
    Consumer["Consumer App"]
    Console["Operator Console (:8088)"]
    GatewayB["Envoy Gateway B (:8080)"]
    CoordB["Go Coordinator B (xDS :18000)"]
    Broker["Broker Plane (:8095)"]
  end

  subgraph Cross["cross_enclave_net (internal)"]
    MTLS_DP["TLS 1.3 mTLS (:8443)"]
    MTLS_CP["TLS 1.3 mTLS (:9443)"]
  end

  subgraph EnclaveA["Enclave A (Producer Side — internal)"]
    GatewayA["Envoy Gateway A (:8443)"]
    ExtProc["Rust ext_proc (:50051)"]
    Producer["Mock Producer (:9000)"]
    Runtime["Adapter Runtime (:9100)"]
    CoordA["Go Coordinator A (:9443)"]
  end

  subgraph Oversight["Out-of-Band Oversight"]
    OTel["OTel Collector (:4317/:4318)"]
    Monitor["Independent Monitor (:8099)"]
    WORM["worm_audit_log (Monitor-only)"]
  end

  Consumer --> GatewayB
  Console --> GatewayB
  CoordB -- "Envoy v3 xDS RDS" --> GatewayB
  GatewayB --> MTLS_DP --> GatewayA
  CoordB --> MTLS_CP --> CoordA
  GatewayA -- "failure_mode_allow: false" --> ExtProc
  GatewayA --> Producer
  GatewayA -- "/api/v1/derived/*" --> Runtime
  Runtime --> Producer
  CoordA -- "probes /admin/probe" --> Producer
  Broker -. "Git bundles (rw -> ro main)" .-> Runtime
  GatewayB -. "OTLP gRPC" .-> OTel
  GatewayA -. "OTLP gRPC" .-> OTel
  OTel -- "sanitized OTLP JSON" --> Monitor
  Monitor --> WORM
  Monitor -. "break-glass rollback" .-> Broker
  Monitor -. "break-glass xDS pause" .-> CoordB
```

> [!IMPORTANT]
> **Key Isolation Guarantees Maintained Throughout the Demo:**
> 1. **Zero direct Enclave B -> Enclave A path:** `consumer` and `producer` share no network—not even telemetry (telemetry is split into `telemetry_a_net` and `telemetry_b_net`).
> 2. **Read-only approved code execution:** `broker-plane` writes Git branches to `broker_bundles` (`rw`), while `adapter-runtime` mounts `broker_bundles` **read-only (`:ro`)** and executes strictly `git show main:...`.
> 3. **Tamper-proof oversight:** `worm_audit_log` is mounted **exclusively** inside `monitor-daemon`. No gateway, coordinator, or broker container can access or modify it.

---

## Act 1: Fail-Closed Data Plane, TLS 1.3 mTLS, PII Scrubbing & W3C Tracing

**Goal:** Prove that the hot path is deterministic, mutually authenticated, scrubs sensitive fields on egress, and **never fails open**.

```mermaid
sequenceDiagram
  participant C as Consumer / Console
  participant GB as Envoy Gateway B (:8080)
  participant GA as Envoy Gateway A (:8443)
  participant EP as Rust ext_proc (:50051)
  participant P as Enclave A Producer (:9000)

  C->>GB: POST /api/v1/query + W3C traceparent
  GB->>GA: TLS 1.3 mTLS (Client SAN: gateway-b, Server SAN: gateway-a)
  GA->>EP: RequestHeaders + BUFFERED RequestBody
  alt Path/Field/Schema Violation
    EP-->>GA: ImmediateResponse (403 or 422)
    GA-->>GB: 403 / 422 (Producer never reached)
  else Valid Request
    EP-->>GA: Continue + x-ggateway-policy-hash
    GA->>P: Forward validated JSON + traceparent
    P-->>GA: Raw JSON (contains SSN, email, card, notes)
    GA->>EP: ResponseHeaders + BUFFERED ResponseBody
    EP-->>GA: Mutated body ([REDACTED]) + redaction count header
    GA-->>GB: Scrubbed 200 JSON
    GB-->>C: 200 JSON + policy hash + redaction count
  end
```

### Step-by-Step Breakdown
1. **Network Isolation Check (CLI walkthrough):**
   - `consumer` attempts `http://producer:9000/healthz` directly and fails with DNS `Name or service not known`, proving cross-enclave traffic must traverse the Envoy pair.
2. **Valid Query (`200` + Deterministic PII Scrubbing):**
   - A fresh W3C `traceparent` (`00-<32-hex-trace-id>-<16-hex-span-id>-01`) is attached to `POST /api/v1/query`.
   - `gateway-b` originates strict **TLS 1.3 mutual TLS** to `gateway-a:8443`, presenting `certs/gateway-b.crt` and verifying `DNS:gateway-a` against the local CA (`certs/ca.crt`). `gateway-a` enforces `require_client_certificate: true` and `DNS:gateway-b`.
   - `gateway-a` opens a bidirectional gRPC stream to `ext-proc-a:50051` ([`data-plane/ext-proc-rs/src/main.rs`](./data-plane/ext-proc-rs/src/main.rs)) with `failure_mode_allow: false` and `BUFFERED` request/response body modes.
   - **Request inspection ([`data-plane/ext-proc-rs/src/policy.rs`](./data-plane/ext-proc-rs/src/policy.rs)):** Checks path allow-list, size cap (`65536` bytes), `denied_request_fields`, and Draft-07 JSON Schema from [`policy/policy_v1.json`](./policy/policy_v1.json).
   - **Response inspection:** `ext-proc-a` removes upstream `content-length` on `ResponseHeaders` (so Envoy recalculates cleanly after mutation) and recursively walks the response JSON:
     - Every sensitive key (`ssn`, `email`, `phone`, `credit_card`, `account_number`, `dob`) is replaced with `[REDACTED]`.
     - Every string value (such as free-text `notes`) is scanned with compiled regexes (`us_ssn`, `email`, `credit_card`) and inline matches are replaced with `[REDACTED]`.
   - **Headers returned to the UI Inspector:** `x-ggateway-policy-hash` (`c3b4fb6d...`), `x-ggateway-decision: allow`, and `x-ggateway-pii-redactions` (count of scrubbed fields/matches).
3. **Malformed Schema (`422`) & Disallowed Field (`403`):**
   - Sending `dataset: "unknown_dataset"` (missing `purpose`) causes `ext-proc-a` to short-circuit with an Envoy `ImmediateResponse` (`HTTP 422`, `schema_validation_failed`).
   - Sending `raw_pii: true` matches `denied_request_fields` and short-circuits with `HTTP 403` (`policy_violation`). In both cases, **zero requests reach Producer**.
4. **Unapproved Derived Route (`403`):**
   - Calling `GET /api/v1/derived/regional_order_totals` without a signed token is immediately rejected by `ext-proc-a` (`403 access_token_denied`).
5. **Fail-Closed Kill Test (CLI walkthrough):**
   - Stopping `ext-proc-a` causes `gateway-a` to immediately return `HTTP 500` on the next valid request (`failure_mode_allow: false`). Restarting `ext-proc-a` restores `200` traffic.
6. **End-to-End W3C Trace Correlation:**
   - Consumer, Gateway B, Gateway A, and Producer all emit OTLP spans carrying the same `trace_id` to `otel-collector`, which strips sensitive headers (`authorization`, `cookie`, `x-api-key`) via `attributes/sanitize` and forwards JSON spans to `monitor-daemon`.

---

## Act 2: Peer Control Plane (`gateway.peer.v1`) & Dynamic Envoy v3 xDS Load Shedding

**Goal:** Turn two isolated firewalls into cooperating peers that shed non-critical traffic **locally at Enclave B** before it wastes bandwidth or overloads Enclave A.

```mermaid
sequenceDiagram
  participant P as Enclave A Producer
  participant CA as Go Coordinator A (:9443)
  participant CB as Go Coordinator B (xDS :18000)
  participant GB as Envoy Gateway B (:8080)
  participant C as Consumer / Console

  P->>CA: /admin/probe latency = 400ms (> 200ms threshold)
  CA->>CB: BackpressureAdvisory(shed_non_critical=true, max_rps=2) over mTLS :9443
  CB->>GB: Push new Envoy v3 RDS Snapshot (vN -> vN+1)
  C->>GB: POST /api/v1/query (x-ggateway-priority: low)
  GB-->>C: DirectResponse 429 (x-ggateway-shed: local-backpressure)
  Note over GB,P: Zero bytes cross cross_enclave_net — Producer counter stays frozen!
  C->>GB: POST /api/v1/query (x-ggateway-priority: critical)
  GB->>P: Forwarded (subject to dynamic 2 RPS local_ratelimit token bucket)
```

### Step-by-Step Breakdown
1. **Dedicated Control-Plane mTLS Handshake (`:9443`):**
   - `coordinator-b` dials `coordinator-a:9443` over a separate TLS 1.3 mTLS channel using dedicated `coordinator-a`/`coordinator-b` SAN certificates ([`control-plane/coordinator-go/internal/peer/tls.go`](./control-plane/coordinator-go/internal/peer/tls.go)).
   - Both sides exchange `CapabilityManifest` on the bidirectional `Negotiate` stream ([`proto/peer_v1.proto`](./proto/peer_v1.proto)) and verify identical canonical SHA-256 `policy_bundle_hash` values. The top KPI card displays **MATCH** and the current `xds_version`.
2. **Proactive Overload Detection & xDS Push:**
   - Clicking **Inject 400ms Producer Overload** configures Producer's `/admin/fault` endpoint (`delay_ms: 400`).
   - `coordinator-a` ([`server.go`](./control-plane/coordinator-go/internal/peer/server.go)) probes `http://producer:9000/admin/probe` every `500ms`. As soon as probe latency exceeds `200ms`, it sends `BackpressureAdvisory { suggested_max_rps: 2, shed_non_critical_traffic: true }`.
   - `coordinator-b` ([`client.go`](./control-plane/coordinator-go/internal/peer/client.go) + [`xds/server.go`](./control-plane/coordinator-go/internal/xds/server.go)) builds a new versioned Envoy v3 `RouteConfiguration` snapshot and pushes it live over `:18000` (zero Envoy restarts). The KPI card flips to **SHEDDING** with `max_rps: 2`.
3. **Zero-Egress Local Load Shedding (`429`):**
   - Sending a **Low-Priority Query** (`x-ggateway-priority: low`) hits Gateway B's `shed_non_critical_locally` route and immediately returns `429` with `x-ggateway-shed: local-backpressure`.
   - **Watch the KPI strip:** The **Enclave A Producer Counter** does **not** increment—proving the request never crossed the enclave boundary.
4. **Priority Preservation & Dynamic Token Bucket (`200` -> `429`):**
   - Sending a **Critical Query** (`x-ggateway-priority: critical`) matches `critical_priority_rate_limited`, crosses the mTLS link, and returns `200` (still PII-scrubbed).
   - Sending a **6x Critical Burst** exhausts the dynamically lowered `envoy.filters.http.local_ratelimit` token bucket (`max_tokens: 2, fill_interval: 1s`), producing `429` (`x-ggateway-rate-limited: local-xds`) locally at Gateway B.
5. **Automatic Recovery & Policy Drift Strict Mode:**
   - Clearing Producer overload restores `shed_non_critical: false, max_rps: 100` automatically on the next probe cycle.
   - Clicking **Drift Coordinator B Policy Hash** re-sends a mismatched `CapabilityManifest`; `coordinator-a` replies with `PolicySyncRequest(enter_strict_mode=true)`, and `coordinator-b` pushes a strict-mode RDS snapshot that blocks all `/api/*` traffic locally with `503` (`x-ggateway-strict-mode: policy-hash-mismatch`) while keeping `/healthz` alive until hashes converge again.

---

## Act 3: Broker Plane, Sandboxed Synthesis & One-Click HITL Git Promotion / Rollback

**Goal:** Show how the gateway evolves from a static firewall into an on-demand information broker that synthesizes derived metrics safely—with strict `policy.deny_all()` guardrails, masked unit tests, human approval, scoped tokens, and instant Git rollback.

```mermaid
flowchart TD
  D["1. Semantic Discovery (GET /broker/v1/discover)"] --> S["2. Sandbox Policy Guard (policy.deny_all())"]
  S --> B["3. Synthesize Adapter + AST Check + Masked PII-Canary Tests"]
  B --> PR["4. Commit to Git Branch proposal/prop-xxxx (main untouched)"]
  PR --> HITL{"5. Human Operator One-Click Approve"}
  HITL -- "Approve" --> M["git merge --no-ff -> main + Mint HMAC-SHA256 Scoped Token"]
  M --> LIVE["6. Live Query /api/v1/derived/regional_order_totals (200, 0 PII)"]
  LIVE --> RB["7. One-Click Git Rollback (git revert on main -> immediate 404)"]
```

### Step-by-Step Breakdown
1. **Semantic Service Registry Discovery:**
   - Searching `"regional revenue orders"` scores indexed Enclave A data products in [`broker-plane/registry.py`](./broker-plane/registry.py) by token overlap + tag weights, returning `customer_summary` (`relevance_score: 2.0`) along with its `allowed_fields`, `pii_fields`, and `supported_derivations`.
2. **Antigravity SDK `policy.deny_all()` Boundary Audit:**
   - Clicking **Run Sandbox Boundary Audit** evaluates 6 tool calls against [`broker-plane/sandbox_policy.py`](./broker-plane/sandbox_policy.py) (mirroring `google.antigravity.hooks.policy` priority order: Specific Deny -> Specific Allow -> Global Wildcard Deny):
     - `adapters/generated/regional_order_totals.py` -> **ALLOW**
     - `certs/ca.key`, `data-plane/envoy/gateway-a.yaml`, `data-plane/ext-proc-rs/src/main.rs`, `policy/policy_v1.json`, `run_command` -> **DENY**
3. **Sandboxed Adapter Synthesis & Git PR Branch:**
   - Clicking **Synthesize & Open Git PR** ([`broker-plane/adapter_builder.py`](./broker-plane/adapter_builder.py) + [`broker-plane/git_bundle.py`](./broker-plane/git_bundle.py)):
     - Generates a pure-Python `def transform(records):` aggregation function (e.g., `regional_order_totals`).
     - Runs static **AST validation** blocking forbidden imports, `open`/`exec`/`eval`/`__import__`, and dunder attribute escapes (`__class__`, `__subclasses__`).
     - Executes **masked-data unit tests** containing synthetic PII canaries (`000-11-2222`, `canary.one@masked.invalid`, `4000-0000-0000-0001`), verifying exact aggregation totals and **zero PII leakage**.
     - Dispatches an approval webhook event and commits the code + manifest **only** to `proposal/<id>`, switching back to `main` so unapproved code cannot run. Clicking **View Git Diff** opens the real `git diff main..proposal/<id>` inside a native `<dialog>` modal.
4. **One-Click Human Approval -> Live Scoped Derived Query:**
   - Clicking **One-Click Approve** merges `proposal/<id>` into `main` (`--no-ff`, recording `approved_commit_sha`) and mints a short-lived (300s) **RFC 2104 HMAC-SHA256 scoped capability token** (`<hex_claims>.<hex_hmac>`, [`broker-plane/approval.py`](./broker-plane/approval.py)).
   - Clicking **Query Derived Endpoint** sends `GET /api/v1/derived/regional_order_totals` with `x-ggateway-access-token`:
     - Rust `ext-proc-a` verifies the HMAC-SHA256 signature (constant-time), checks expiry (`exp`), and confirms `claims.adapter_id == "regional_order_totals"`.
     - Gateway A routes `/api/v1/derived/*` to `adapter-runtime:9100`, which reads `git show main:adapters/generated/regional_order_totals.py` from its read-only mount, fetches Enclave A records internally from Producer, executes `transform(records)` in restricted `SAFE_BUILTINS`, and returns aggregated regional totals (`us-east: 1425.5`, `us-west: 890.0`, `grand_total: 2315.5`, zero PII) stamped with `x-ggateway-adapter-commit`—still inspected by `ext-proc-a` on egress.
   - Clicking **Test Wrong Scope (`403`)** sends the same token to `/api/v1/derived/status_counts`, which Rust `ext-proc-a` immediately rejects (`403 access_token_denied`).
5. **One-Click Git Rollback (`git revert`):**
   - Clicking **One-Click Git Rollback** runs `git revert --no-edit -m 1 <merge_commit>` on `main` (preserving immutable audit history) and revokes the approval record. Re-querying `/api/v1/derived/regional_order_totals` immediately returns `404 adapter_not_deployed`.

---

## Act 4: Independent Monitor, 4-Tier Automated Response Ladder & Tamper-Evident WORM Audit Log

**Goal:** Prove the gateway cannot tamper with its own oversight and automatically reverts buggy or policy-violating plugins within seconds.

### The 4-Tier Response Ladder ([`monitor/rules.py`](./monitor/rules.py) & [`monitor/ladder.py`](./monitor/ladder.py))

| Tier | Trigger in Demo | Automated Break-Glass Action | Live Effect in Console |
| :--- | :--- | :--- | :--- |
| **Tier 1: `OBSERVE`** | Soft latency anomaly (`450ms >= 300ms` threshold) — also triggered organically by live OTel spans during Act 2 overload | Appends signed WORM entry only | Posture -> `OBSERVING`; live traffic continues (`200`) |
| **Tier 2: `PAUSE`** | `CONFIG_HASH_DRIFT` (observed policy hash != canonical hash of `policy_v1.json`) | Calls `POST coordinator-b:8090/admin/policy-override` -> pushes strict-mode Envoy xDS RDS snapshot | Posture -> `PAUSED`; Gateway B blocks `/api/*` locally (`503`) |
| **Tier 3: `ROLLBACK`** | `MEMORY_LEAK_SLA` (`384 MiB > 256 MiB` SLA cap on `adapter-runtime`) | Calls `POST broker-plane:8095/broker/v1/breakglass/rollback-latest` (authenticated with `X-GGateway-Breakglass-Token`) -> executes `git revert` on `main` | Posture -> `ROLLED_BACK`; active derived adapter immediately drops `200 -> 404` |
| **Tier 4: `QUARANTINE`** | `UNAUTHORIZED_EGRESS` (OTLP span to `exfil.attacker.example:443`) or `DLP_PII_LEAK` (raw SSN `123-45-6789` in telemetry) | Runs **both** Broker auto-rollback **and** Coordinator B xDS hard quarantine, records `gateway-a`/`gateway-b` cert revocation, and scrubs any leaked PII (`[REDACTED_BY_MONITOR]`) before WORM persistence | Posture -> red `QUARANTINED`; adapters reverted (`404`) + all cross-enclave API traffic blocked (`503`) |

### Cryptographic WORM Hash-Chain Verification ([`monitor/worm_log.py`](./monitor/worm_log.py))
- Every event (boot, violation response, operator recovery) is appended (`O_APPEND` + `fsync`) to `/var/lib/ggateway-worm/audit.jsonl` with:
  - `entry_hash = SHA256(prev_hash || canonical_json(entry))` chaining back to genesis (`0000...`).
  - `hmac_sig = HMAC-SHA256(monitor_only_key, canonical_json(entry) || entry_hash)`.
- Clicking **Verify WORM Hash Chain** (`GET /monitor/v1/audit/verify`) recomputes every hash link and HMAC signature from sequence `#1` to HEAD; modifying even a single character of any past entry breaks verification.
- Clicking **Inspect Signed Entry** on any row in the WORM Audit Trail opens the full signed record (including `prev_hash`, `entry_hash`, `hmac_sig`, and exact break-glass HTTP responses).
- Clicking **Operator Recover -> NORMAL** lifts Gateway B's xDS quarantine, clears revoked-cert state, restores `200` traffic (while keeping rolled-back buggy adapters safely at `404`), and records an immutable `OPERATOR_RECOVER` WORM entry.

---

## What Happens When You Click "Run 4-Act Guided Demo"

The top-right **Run 4-Act Guided Demo** button ([`console/static/index.html`](./console/static/index.html)) automatically steps through all 4 tabs in ~15 seconds while updating the KPI strip, Live Action Inspector, and Demo Activity Log in real time:

1. **Act 1 tab:** Fires Valid Query (`200` + PII scrubbed) -> Invalid Schema (`422`) -> Disallowed `raw_pii` Field (`403`).
2. **Act 2 tab:** Injects `400ms` Producer overload -> waits for xDS push -> fires Low-Priority Query (`429` local shed, Producer counter unchanged) -> fires Critical Query (`200`) -> clears Producer overload.
3. **Act 3 tab:** Runs Semantic Discovery -> runs the 6-check `policy.deny_all()` Sandbox Audit -> synthesizes `regional_order_totals` onto a Git PR branch -> executes One-Click Human Approval -> queries `/api/v1/derived/regional_order_totals` (`200`, regional totals, zero PII).
4. **Act 4 tab:** Injects a Tier 3 `384 MiB` Memory Leak against the freshly deployed adapter (triggering automated `git revert` rollback on `main`) -> runs cryptographic **Verify WORM Hash Chain** (`CHAIN VALID`).
