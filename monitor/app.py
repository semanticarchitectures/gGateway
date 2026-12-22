"""gGateway Phase 4 Independent Monitor Daemon (:8099).

Out-of-band observer with:
  - Read-only access to sanitized OpenTelemetry trace streams and canonical policy/Git state
  - Exclusive write ownership of an append-only tamper-evident WORM audit log
  - Outbound privileged break-glass hooks to pause Gateway B (xDS) and auto-rollback Broker adapters
"""

from __future__ import annotations

import gzip
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from ladder import ResponseLadder
from rules import RulesEngine, compute_canonical_policy_hash
from worm_log import WormAuditLog

PORT = int(os.environ.get("PORT", "8099"))
POLICY_PATH = os.environ.get("POLICY_PATH", "/etc/ggateway/policy_v1.json")
WORM_LOG_PATH = os.environ.get("WORM_LOG_PATH", "/var/lib/ggateway-worm/audit.jsonl")
WORM_HMAC_KEY = os.environ.get("WORM_HMAC_KEY", "ggateway-monitor-only-worm-hmac-key")
BREAKGLASS_TOKEN = os.environ.get("GGATEWAY_BREAKGLASS_TOKEN", "ggateway-dev-breakglass-token-phase4")
BROKER_ROLLBACK_URL = os.environ.get("BROKER_ROLLBACK_URL", "http://broker-plane:8095/broker/v1/breakglass/rollback-latest")
COORD_PAUSE_URL = os.environ.get("COORD_PAUSE_URL", "http://coordinator-b:8090/admin/policy-override")
SOFT_LATENCY_MS = float(os.environ.get("SOFT_LATENCY_MS", "300"))
HARD_MEMORY_MB = float(os.environ.get("HARD_MEMORY_MB", "256"))


class MonitorDaemon:
    def __init__(
        self,
        expected_policy_hash: str,
        worm_log: WormAuditLog,
        ladder: ResponseLadder,
        soft_latency_ms: float = 300.0,
        hard_memory_mb: float = 256.0,
    ) -> None:
        self.rules = RulesEngine(
            expected_policy_hash=expected_policy_hash,
            soft_latency_ms=soft_latency_ms,
            hard_memory_mb=hard_memory_mb,
        )
        self.worm_log = worm_log
        self.ladder = ladder
        self._lock = threading.Lock()
        self.spans_observed = 0
        self.events_evaluated = 0
        self.violations_triggered = 0

    def process_event(self, event: dict) -> list[dict]:
        with self._lock:
            self.events_evaluated += 1
        violations = self.rules.evaluate_event(event)
        entries: list[dict] = []
        for v in violations:
            entry = self.ladder.respond(v)
            entries.append(entry)
            with self._lock:
                self.violations_triggered += 1
        return entries

    def process_otlp(self, otlp_payload: dict) -> list[dict]:
        events = self.rules.parse_otlp_traces(otlp_payload)
        with self._lock:
            self.spans_observed += len(events)
        entries: list[dict] = []
        for ev in events:
            entries.extend(self.process_event(ev))
        return entries

    def status(self) -> dict:
        chain = self.worm_log.verify_chain()
        with self._lock:
            return {
                "status": "ok",
                "posture": self.ladder.posture,
                "revoked_certs": list(self.ladder.revoked_certs),
                "expected_policy_hash": self.rules.expected_policy_hash,
                "spans_observed": self.spans_observed,
                "events_evaluated": self.events_evaluated,
                "violations_triggered": self.violations_triggered,
                "worm_chain": chain,
            }


def _send_json(handler: BaseHTTPRequestHandler, status: int, body: dict) -> None:
    encoded = json.dumps(body).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(encoded)))
    handler.end_headers()
    handler.wfile.write(encoded)


def _read_json(handler: BaseHTTPRequestHandler) -> dict:
    length = int(handler.headers.get("Content-Length", "0"))
    raw = handler.rfile.read(length) if length > 0 else b"{}"
    if handler.headers.get("Content-Encoding", "").lower() == "gzip":
        raw = gzip.decompress(raw)
    return json.loads(raw.decode("utf-8"))


def make_handler(daemon: MonitorDaemon):
    class MonitorHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == "/healthz":
                _send_json(self, 200, {"status": "ok", "role": "independent-monitor"})
                return
            if path == "/monitor/v1/status":
                _send_json(self, 200, daemon.status())
                return
            if path == "/monitor/v1/audit":
                _send_json(self, 200, {"entries": daemon.worm_log.read_all()})
                return
            if path == "/monitor/v1/audit/verify":
                _send_json(self, 200, daemon.worm_log.verify_chain())
                return
            _send_json(self, 404, {"error": "not_found", "path": path})

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            try:
                data = _read_json(self)
            except json.JSONDecodeError:
                _send_json(self, 400, {"error": "invalid_json"})
                return

            if path == "/otel/v1/traces":
                entries = daemon.process_otlp(data)
                _send_json(self, 200, {"accepted": True, "violations_recorded": len(entries), "entries": entries})
                return

            if path == "/monitor/v1/events":
                entries = daemon.process_event(data)
                _send_json(self, 200, {"evaluated": True, "violations_recorded": len(entries), "entries": entries})
                return

            if path == "/monitor/v1/recover":
                operator = str(data.get("operator", "human-operator"))
                reason = str(data.get("reason", "operator verified remediation"))
                entry = daemon.ladder.recover(operator, reason)
                _send_json(self, 200, {"posture": daemon.ladder.posture, "audit_entry": entry})
                return

            _send_json(self, 404, {"error": "not_found", "path": path})

        def log_message(self, fmt: str, *args) -> None:
            print(f"[monitor] {self.address_string()} - {fmt % args}", flush=True)

    return MonitorHandler


if __name__ == "__main__":
    expected_hash = compute_canonical_policy_hash(POLICY_PATH)
    worm = WormAuditLog(WORM_LOG_PATH, WORM_HMAC_KEY)
    ladder = ResponseLadder(
        worm_log=worm,
        broker_rollback_url=BROKER_ROLLBACK_URL,
        coord_pause_url=COORD_PAUSE_URL,
        breakglass_token=BREAKGLASS_TOKEN,
    )
    daemon = MonitorDaemon(
        expected_policy_hash=expected_hash,
        worm_log=worm,
        ladder=ladder,
        soft_latency_ms=SOFT_LATENCY_MS,
        hard_memory_mb=HARD_MEMORY_MB,
    )
    worm.append(
        event_type="monitor_boot",
        rule_id="MONITOR_INIT",
        tier="OBSERVE",
        severity="INFO",
        summary="Independent Monitor daemon initialized with WORM audit chain",
        details={"expected_policy_hash": expected_hash},
    )
    print(f"[monitor] Independent Monitor listening on :{PORT} (policy_hash={expected_hash[:12]}...)", flush=True)
    server = ThreadingHTTPServer(("0.0.0.0", PORT), make_handler(daemon))
    server.serve_forever()
