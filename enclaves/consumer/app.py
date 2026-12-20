"""Enclave B Mock Consumer client and verification harness.

Runs inside Enclave B (isolated from Enclave A) and sends requests exclusively
through Gateway B with W3C traceparent headers.
"""

import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request

GATEWAY_B_URL = os.environ.get("GATEWAY_B_URL", "http://gateway-b:8080")
PRODUCER_DIRECT_URL = os.environ.get("PRODUCER_DIRECT_URL", "http://producer:9000")
OTEL_ENDPOINT = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "")


def new_traceparent() -> tuple[str, str, str]:
    trace_id = secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    return f"00-{trace_id}-{span_id}-01", trace_id, span_id


def emit_otel_span(name: str, trace_id: str, span_id: str, start_ns: int, end_ns: int, status: int) -> None:
    if not OTEL_ENDPOINT:
        return
    payload = {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "enclave-b-consumer"}},
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "ggateway.consumer"},
                        "spans": [
                            {
                                "traceId": trace_id,
                                "spanId": span_id,
                                "name": name,
                                "kind": 3,  # CLIENT
                                "startTimeUnixNano": str(start_ns),
                                "endTimeUnixNano": str(end_ns),
                                "attributes": [
                                    {"key": "http.status_code", "value": {"intValue": str(status)}},
                                    {"key": "enclave.id", "value": {"stringValue": "enclave-b"}},
                                ],
                            }
                        ],
                    }
                ],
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


def send_query(payload: dict, path: str = "/api/v1/query") -> tuple[int, str, dict, str]:
    tp, trace_id, span_id = new_traceparent()
    start_ns = time.time_ns()
    req = urllib.request.Request(
        f"{GATEWAY_B_URL}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "traceparent": tp},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            status = resp.status
            body = resp.read().decode("utf-8")
            headers = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as e:
        status = e.code
        body = e.read().decode("utf-8", errors="replace")
        headers = {k.lower(): v for k, v in e.headers.items()}
    emit_otel_span(f"POST {path}", trace_id, span_id, start_ns, time.time_ns(), status)
    return status, body, headers, trace_id


def check_valid() -> int:
    status, body, headers, trace_id = send_query(
        {
            "consumer_id": "enclave-b-analytics",
            "dataset": "customer_summary",
            "purpose": "analytics",
            "limit": 2,
        }
    )
    print(json.dumps({"check": "valid", "status": status, "trace_id": trace_id, "policy_hash": headers.get("x-ggateway-policy-hash"), "body": body}))
    assert status == 200, f"Expected 200, got {status}: {body}"
    for leaked in ("123-45-6789", "987-65-4321", "alice.johnson@example.com", "bob.smith@corp.example", "4532-1111-2222-3333", "4111-2222-3333-4444", "ACCT-99887766"):
        assert leaked not in body, f"PII leak detected: {leaked}"
    assert "[REDACTED]" in body, "Expected [REDACTED] markers in response"
    return 0


def check_invalid_schema() -> int:
    status, body, _, trace_id = send_query({"consumer_id": "enclave-b", "dataset": "unknown_dataset"})
    print(json.dumps({"check": "invalid-schema", "status": status, "trace_id": trace_id, "body": body}))
    assert status == 422, f"Expected 422, got {status}: {body}"
    return 0


def check_denied_field() -> int:
    status, body, _, trace_id = send_query(
        {
            "consumer_id": "enclave-b-analytics",
            "dataset": "customer_summary",
            "purpose": "analytics",
            "raw_pii": True,
        }
    )
    print(json.dumps({"check": "denied-field", "status": status, "trace_id": trace_id, "body": body}))
    assert status == 403, f"Expected 403, got {status}: {body}"
    return 0


def check_direct_isolation() -> int:
    try:
        urllib.request.urlopen(f"{PRODUCER_DIRECT_URL}/healthz", timeout=2.0)
        print(json.dumps({"check": "direct-isolation", "isolated": False}))
        return 1
    except Exception as exc:
        print(json.dumps({"check": "direct-isolation", "isolated": True, "error": str(exc)}))
        return 0


def check_fail_closed() -> int:
    status, body, _, trace_id = send_query(
        {
            "consumer_id": "enclave-b-analytics",
            "dataset": "customer_summary",
            "purpose": "analytics",
        }
    )
    print(json.dumps({"check": "fail-closed", "status": status, "trace_id": trace_id, "body": body}))
    assert status >= 500, f"Expected 5xx fail-closed response when ext_proc is down, got {status}: {body}"
    return 0


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "idle"
    handlers = {
        "valid": check_valid,
        "invalid-schema": check_invalid_schema,
        "denied-field": check_denied_field,
        "direct-isolation": check_direct_isolation,
        "fail-closed": check_fail_closed,
    }
    if mode == "idle":
        print("[consumer] Enclave B mock consumer ready (idle).", flush=True)
        while True:
            time.sleep(3600)
    if mode not in handlers:
        print(f"Unknown mode: {mode}. Choose from: {', '.join(handlers)}", file=sys.stderr)
        sys.exit(2)
    sys.exit(handlers[mode]())
