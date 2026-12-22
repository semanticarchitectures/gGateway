"""gGateway Single-Page Demo & Operator Console BFF (:8088).

Serves the static single-page HTML console and provides clean same-origin /api/*
proxies to Gateway B, Coordinator B, Broker Plane, Independent Monitor, and
(over an isolated demo-only admin network) Producer fault/metrics controls.
"""

from __future__ import annotations

import json
import os
import secrets
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

PORT = int(os.environ.get("PORT", "8088"))
GATEWAY_B_URL = os.environ.get("GATEWAY_B_URL", "http://gateway-b:8080")
COORD_B_URL = os.environ.get("COORD_B_URL", "http://coordinator-b:8090")
BROKER_URL = os.environ.get("BROKER_URL", "http://broker-plane:8095")
MONITOR_URL = os.environ.get("MONITOR_URL", "http://monitor-daemon:8099")
PRODUCER_ADMIN_URL = os.environ.get("PRODUCER_ADMIN_URL", "http://producer:9000")
STATIC_INDEX = Path(__file__).parent / "static" / "index.html"


def _http_json(
    url: str,
    method: str = "GET",
    payload: dict | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 4.0,
) -> tuple[int, dict | str, dict[str, str], float]:
    req_headers = dict(headers or {})
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            raw = resp.read().decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        status = exc.code
        raw = exc.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in exc.headers.items()}
    except Exception as exc:
        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        return 502, {"error": "upstream_unreachable", "message": str(exc), "url": url}, {}, elapsed

    elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
    try:
        parsed = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        parsed = raw
    return status, parsed, resp_headers, elapsed


def _safe_get(url: str) -> dict:
    status, body, _, _ = _http_json(url, timeout=2.0)
    if status == 200 and isinstance(body, dict):
        return body
    return {"error": f"HTTP {status}", "body": body}


def _new_traceparent() -> tuple[str, str]:
    tid = secrets.token_hex(16)
    sid = secrets.token_hex(8)
    return f"00-{tid}-{sid}-01", tid


class ConsoleHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, obj: object) -> None:
        self._send(status, json.dumps(obj).encode("utf-8"), "application/json; charset=utf-8")

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/healthz":
            self._send_json(200, {"status": "ok", "role": "console"})
            return

        if path in ("/", "/index.html"):
            html = STATIC_INDEX.read_bytes()
            self._send(200, html, "text/html; charset=utf-8")
            return

        if path == "/api/overview":
            gw_status, _, _, gw_ms = _http_json(f"{GATEWAY_B_URL}/healthz", timeout=2.0)
            broker_health = _safe_get(f"{BROKER_URL}/healthz")
            coord_b = _safe_get(f"{COORD_B_URL}/status")
            producer_metrics = _safe_get(f"{PRODUCER_ADMIN_URL}/admin/metrics")
            proposals = _safe_get(f"{BROKER_URL}/broker/v1/proposals")
            monitor_status = _safe_get(f"{MONITOR_URL}/monitor/v1/status")
            audit = _safe_get(f"{MONITOR_URL}/monitor/v1/audit")

            self._send_json(
                200,
                {
                    "timestamp": int(time.time()),
                    "planes": {
                        "data_plane_healthy": gw_status == 200,
                        "data_plane_latency_ms": gw_ms,
                        "control_plane_connected": bool(coord_b.get("peer_connected")),
                        "broker_plane_healthy": broker_health.get("status") == "ok",
                        "broker_main_commit": broker_health.get("main_commit", ""),
                        "monitor_healthy": monitor_status.get("status") == "ok",
                    },
                    "coordinator_b": coord_b,
                    "producer_metrics": producer_metrics,
                    "proposals": proposals.get("proposals", []),
                    "monitor": monitor_status,
                    "audit_entries": list(reversed(audit.get("entries", [])))[:25],
                },
            )
            return

        if path == "/api/broker/discover":
            q = qs.get("q", [""])[0]
            status, body, _, elapsed = _http_json(f"{BROKER_URL}/broker/v1/discover?{urlencode({'q': q})}")
            self._send_json(status, {"latency_ms": elapsed, **(body if isinstance(body, dict) else {"body": body})})
            return

        if path == "/api/monitor/audit/verify":
            status, body, _, _ = _http_json(f"{MONITOR_URL}/monitor/v1/audit/verify")
            self._send_json(status, body)
            return

        self._send_json(404, {"error": "not_found", "path": path})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            data = self._read_json()
        except json.JSONDecodeError:
            self._send_json(400, {"error": "invalid_json"})
            return

        if path == "/api/dataplane/query":
            target_path = str(data.get("path", "/api/v1/query"))
            method = str(data.get("method", "POST")).upper()
            priority = str(data.get("priority", "")).strip()
            token = str(data.get("token", "")).strip()
            payload = data.get("payload") if method in ("POST", "PUT") else None

            tp, tid = _new_traceparent()
            hdrs = {"traceparent": tp}
            if priority:
                hdrs["x-ggateway-priority"] = priority
            if token:
                hdrs["x-ggateway-access-token"] = token

            status, body, resp_hdrs, elapsed = _http_json(
                f"{GATEWAY_B_URL}{target_path}",
                method=method,
                payload=payload,
                headers=hdrs,
                timeout=6.0,
            )
            self._send_json(
                200,
                {
                    "http_status": status,
                    "latency_ms": elapsed,
                    "trace_id": tid,
                    "headers": {
                        k: resp_hdrs[k]
                        for k in (
                            "x-ggateway-policy-hash",
                            "x-ggateway-decision",
                            "x-ggateway-pii-redactions",
                            "x-ggateway-shed",
                            "x-ggateway-strict-mode",
                            "x-ggateway-rate-limited",
                            "x-ggateway-max-rps",
                            "x-ggateway-adapter-commit",
                        )
                        if k in resp_hdrs
                    },
                    "body": body,
                },
            )
            return

        if path == "/api/dataplane/burst":
            count = min(12, max(2, int(data.get("count", 6))))
            priority = str(data.get("priority", "critical"))
            results = []
            for _ in range(count):
                tp, _ = _new_traceparent()
                st, _, rh, ms = _http_json(
                    f"{GATEWAY_B_URL}/api/v1/query",
                    method="POST",
                    payload={
                        "consumer_id": "console-burst",
                        "dataset": "customer_summary",
                        "purpose": "operations",
                    },
                    headers={"traceparent": tp, "x-ggateway-priority": priority},
                    timeout=5.0,
                )
                results.append({"status": st, "latency_ms": ms, "rate_limited": rh.get("x-ggateway-rate-limited", "")})
            self._send_json(200, {"count": count, "priority": priority, "results": results})
            return

        if path == "/api/demo/producer-fault":
            status, body, _, _ = _http_json(f"{PRODUCER_ADMIN_URL}/admin/fault", method="POST", payload=data)
            self._send_json(status, body)
            return

        if path == "/api/control/policy-override":
            status, body, _, _ = _http_json(f"{COORD_B_URL}/admin/policy-override", method="POST", payload=data)
            self._send_json(status, body)
            return

        if path == "/api/broker/sandbox-check":
            status, body, _, _ = _http_json(f"{BROKER_URL}/broker/v1/sandbox/check", method="POST", payload=data)
            self._send_json(status, body)
            return

        if path == "/api/broker/proposals":
            status, body, _, _ = _http_json(f"{BROKER_URL}/broker/v1/proposals", method="POST", payload=data)
            self._send_json(status, body)
            return

        if path.startswith("/api/broker/proposals/") and path.endswith("/approve"):
            pid = path.split("/")[4]
            status, body, _, _ = _http_json(f"{BROKER_URL}/broker/v1/proposals/{pid}/approve", method="POST", payload=data)
            self._send_json(status, body)
            return

        if path.startswith("/api/broker/proposals/") and path.endswith("/rollback"):
            pid = path.split("/")[4]
            status, body, _, _ = _http_json(f"{BROKER_URL}/broker/v1/proposals/{pid}/rollback", method="POST", payload=data)
            self._send_json(status, body)
            return

        if path == "/api/monitor/event":
            status, body, _, _ = _http_json(f"{MONITOR_URL}/monitor/v1/events", method="POST", payload=data)
            self._send_json(status, body)
            return

        if path == "/api/monitor/egress-attack":
            dest = str(data.get("destination", "https://exfil.attacker.example:443/drop"))
            otlp = {
                "resourceSpans": [
                    {
                        "resource": {
                            "attributes": [
                                {"key": "service.name", "value": {"stringValue": "adapter-runtime"}},
                            ]
                        },
                        "scopeSpans": [
                            {
                                "spans": [
                                    {
                                        "traceId": secrets.token_hex(16),
                                        "spanId": secrets.token_hex(8),
                                        "name": "egress.connect",
                                        "attributes": [
                                            {
                                                "key": "ggateway.egress_destination",
                                                "value": {"stringValue": dest},
                                            }
                                        ],
                                    }
                                ]
                            }
                        ],
                    }
                ]
            }
            status, body, _, _ = _http_json(f"{MONITOR_URL}/otel/v1/traces", method="POST", payload=otlp)
            self._send_json(status, body)
            return

        if path == "/api/monitor/recover":
            status, body, _, _ = _http_json(f"{MONITOR_URL}/monitor/v1/recover", method="POST", payload=data)
            self._send_json(status, body)
            return

        self._send_json(404, {"error": "not_found", "path": path})

    def log_message(self, fmt: str, *args) -> None:
        print(f"[console] {self.address_string()} - {fmt % args}", flush=True)


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), ConsoleHandler)
    print(f"[console] gGateway Operator & Demo Console listening on :{PORT}", flush=True)
    server.serve_forever()
