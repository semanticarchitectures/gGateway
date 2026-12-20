"""Enclave A Mock Producer API.

Returns structured JSON records containing both allowed business metrics and
sensitive PII fields so gGateway's Rust ext_proc can deterministically scrub
PII before responses leave Enclave A.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import time
import urllib.request

PORT = int(os.environ.get("PORT", "9000"))
OTEL_ENDPOINT = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "")

SAMPLE_RECORDS = [
    {
        "record_id": "rec-1001",
        "region": "us-east",
        "order_total": 1425.50,
        "status": "settled",
        "ssn": "123-45-6789",
        "email": "alice.johnson@example.com",
        "phone": "555-019-2834",
        "notes": "Escalated by bob.smith@corp.example regarding SSN 987-65-4321.",
    },
    {
        "record_id": "rec-1002",
        "region": "us-west",
        "order_total": 890.00,
        "status": "pending",
        "account_number": "ACCT-99887766",
        "credit_card": "4532-1111-2222-3333",
        "dob": "1984-07-19",
        "notes": "Backup card 4111-2222-3333-4444 on file.",
    },
]


def parse_traceparent(header_value: str | None) -> tuple[str, str]:
    if header_value:
        parts = header_value.strip().split("-")
        if len(parts) == 4 and len(parts[1]) == 32 and len(parts[2]) == 16:
            return parts[1], parts[2]
    return secrets.token_hex(16), ""


def emit_otel_span(name: str, trace_id: str, parent_span_id: str, start_ns: int, end_ns: int, path: str, status: int) -> None:
    if not OTEL_ENDPOINT:
        return
    span = {
        "traceId": trace_id,
        "spanId": secrets.token_hex(8),
        "name": name,
        "kind": 2,  # SERVER
        "startTimeUnixNano": str(start_ns),
        "endTimeUnixNano": str(end_ns),
        "attributes": [
            {"key": "http.target", "value": {"stringValue": path}},
            {"key": "http.status_code", "value": {"intValue": str(status)}},
            {"key": "enclave.id", "value": {"stringValue": "enclave-a"}},
        ],
    }
    if parent_span_id:
        span["parentSpanId"] = parent_span_id

    payload = {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "enclave-a-producer"}},
                    ]
                },
                "scopeSpans": [{"scope": {"name": "ggateway.producer"}, "spans": [span]}],
            }
        ]
    }
    req = urllib.request.Request(
        OTEL_ENDPOINT,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=1.0):
            pass
    except Exception:
        pass


class ProducerHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send_json(self, status: int, body: dict, traceparent: str | None = None) -> None:
        encoded = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        if traceparent:
            self.send_header("traceparent", traceparent)
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:
        start_ns = time.time_ns()
        tp = self.headers.get("traceparent")
        trace_id, parent_span_id = parse_traceparent(tp)

        if self.path == "/healthz":
            self._send_json(200, {"status": "ok", "enclave": "A"}, tp)
            return

        if self.path == "/api/v1/records":
            status = 200
            self._send_json(
                status,
                {"enclave": "A", "dataset": "customer_summary", "records": SAMPLE_RECORDS},
                tp,
            )
            emit_otel_span("GET /api/v1/records", trace_id, parent_span_id, start_ns, time.time_ns(), self.path, status)
            return

        self._send_json(404, {"error": "not_found", "path": self.path}, tp)

    def do_POST(self) -> None:
        start_ns = time.time_ns()
        tp = self.headers.get("traceparent")
        trace_id, parent_span_id = parse_traceparent(tp)

        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            self._send_json(400, {"error": "invalid_json"}, tp)
            return

        if self.path == "/api/v1/query":
            limit = int(data.get("limit", len(SAMPLE_RECORDS)))
            resp = {
                "enclave": "A",
                "consumer_id": data.get("consumer_id"),
                "dataset": data.get("dataset"),
                "purpose": data.get("purpose"),
                "trace_id": trace_id,
                "records": SAMPLE_RECORDS[:limit],
            }
            self._send_json(200, resp, tp)
            emit_otel_span("POST /api/v1/query", trace_id, parent_span_id, start_ns, time.time_ns(), self.path, 200)
            return

        self._send_json(404, {"error": "not_found", "path": self.path}, tp)

    def log_message(self, fmt: str, *args) -> None:
        print(f"[producer] {self.address_string()} - {fmt % args}", flush=True)


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), ProducerHandler)
    print(f"[producer] Enclave A mock producer listening on :{PORT}", flush=True)
    server.serve_forever()
