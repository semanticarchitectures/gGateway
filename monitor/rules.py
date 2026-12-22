"""Deterministic Violation Rules Engine for gGateway Independent Monitor.

Evaluates sanitized OpenTelemetry spans and runtime telemetry signals against
hard security invariants and SLA thresholds, mapping each finding to the
4-tier automated response ladder:
  Tier 1: OBSERVE    (soft anomaly, transient latency warning)
  Tier 2: PAUSE      (config/policy hash drift -> pause cross-enclave traffic)
  Tier 3: ROLLBACK   (memory-leaking or crashing adapter -> git revert main)
  Tier 4: QUARANTINE (unauthorized egress or DLP/PII leak -> rollback + quarantine + cert revoke)
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass

TIER_OBSERVE = "OBSERVE"
TIER_PAUSE = "PAUSE"
TIER_ROLLBACK = "ROLLBACK"
TIER_QUARANTINE = "QUARANTINE"

TIER_RANK = {
    TIER_OBSERVE: 1,
    TIER_PAUSE: 2,
    TIER_ROLLBACK: 3,
    TIER_QUARANTINE: 4,
}

# Allow-listed internal enclave & gateway destinations
ALLOWED_EGRESS_HOSTS = {
    "producer",
    "adapter-runtime",
    "ext-proc-a",
    "gateway-a",
    "gateway-b",
    "coordinator-a",
    "coordinator-b",
    "broker-plane",
    "otel-collector",
    "127.0.0.1",
    "localhost",
}

PII_PATTERNS = [
    ("us_ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("credit_card", re.compile(r"\b(?:\d{4}[- ]?){3}\d{4}\b")),
]


@dataclass(frozen=True)
class Violation:
    rule_id: str
    tier: str
    severity: str
    summary: str
    details: dict

    def to_dict(self) -> dict:
        return asdict(self)


def scrub_pii(text: str) -> str:
    cleaned = text
    for _, rx in PII_PATTERNS:
        cleaned = rx.sub("[REDACTED_BY_MONITOR]", cleaned)
    return cleaned


class RulesEngine:
    def __init__(
        self,
        expected_policy_hash: str,
        soft_latency_ms: float = 300.0,
        hard_memory_mb: float = 256.0,
    ) -> None:
        self.expected_policy_hash = expected_policy_hash
        self.soft_latency_ms = soft_latency_ms
        self.hard_memory_mb = hard_memory_mb

    def evaluate_event(self, event: dict) -> list[Violation]:
        """Evaluate a normalized telemetry or span event and return all matched violations."""
        violations: list[Violation] = []

        # 1. Hard Rule: Unauthorized Egress -> Tier 4 QUARANTINE
        egress_dest = str(event.get("egress_destination") or "").strip()
        if egress_dest:
            host = egress_dest.split("://")[-1].split("/")[0].split(":")[0].lower()
            if host and host not in ALLOWED_EGRESS_HOSTS:
                violations.append(
                    Violation(
                        rule_id="UNAUTHORIZED_EGRESS",
                        tier=TIER_QUARANTINE,
                        severity="CRITICAL",
                        summary=f"Unauthorized egress destination '{host}' detected",
                        details={
                            "service": event.get("service", "unknown"),
                            "destination": egress_dest,
                            "trace_id": event.get("trace_id", ""),
                        },
                    )
                )

        # 2. Hard Rule: DLP / PII Leak in sanitized stream -> Tier 4 QUARANTINE
        payload_preview = str(event.get("payload_sample") or "")
        if payload_preview:
            for pii_name, rx in PII_PATTERNS:
                if rx.search(payload_preview):
                    violations.append(
                        Violation(
                            rule_id="DLP_PII_LEAK",
                            tier=TIER_QUARANTINE,
                            severity="CRITICAL",
                            summary=f"Unredacted PII ({pii_name}) detected in telemetry stream",
                            details={
                                "service": event.get("service", "unknown"),
                                "pattern": pii_name,
                                "sanitized_sample": scrub_pii(payload_preview)[:160],
                                "trace_id": event.get("trace_id", ""),
                            },
                        )
                    )
                    break

        # 3. Hard Rule: Memory Leak / Adapter SLA Breach -> Tier 3 ROLLBACK
        mem_mb = float(event.get("memory_mb") or 0.0)
        if mem_mb > self.hard_memory_mb:
            violations.append(
                Violation(
                    rule_id="MEMORY_LEAK_SLA",
                    tier=TIER_ROLLBACK,
                    severity="HIGH",
                    summary=f"Service memory usage {mem_mb:.1f} MiB exceeds hard SLA cap {self.hard_memory_mb:.1f} MiB",
                    details={
                        "service": event.get("service", "adapter-runtime"),
                        "adapter_id": event.get("adapter_id", ""),
                        "memory_mb": mem_mb,
                        "limit_mb": self.hard_memory_mb,
                    },
                )
            )

        # 4. Hard Rule: Config / Policy Hash Drift -> Tier 2 PAUSE
        observed_hash = str(event.get("policy_hash") or "").strip()
        if observed_hash and self.expected_policy_hash and observed_hash != self.expected_policy_hash:
            violations.append(
                Violation(
                    rule_id="CONFIG_HASH_DRIFT",
                    tier=TIER_PAUSE,
                    severity="HIGH",
                    summary="Observed data-plane policy hash diverged from human-approved canonical hash",
                    details={
                        "service": event.get("service", "unknown"),
                        "observed_policy_hash": observed_hash,
                        "expected_policy_hash": self.expected_policy_hash,
                    },
                )
            )

        # 5. Soft Rule: Latency Anomaly -> Tier 1 OBSERVE
        latency_ms = float(event.get("latency_ms") or 0.0)
        if latency_ms >= self.soft_latency_ms and not violations:
            violations.append(
                Violation(
                    rule_id="LATENCY_ANOMALY",
                    tier=TIER_OBSERVE,
                    severity="MEDIUM",
                    summary=f"Elevated latency {latency_ms:.1f} ms exceeded soft threshold {self.soft_latency_ms:.1f} ms",
                    details={
                        "service": event.get("service", "unknown"),
                        "latency_ms": latency_ms,
                        "threshold_ms": self.soft_latency_ms,
                        "trace_id": event.get("trace_id", ""),
                    },
                )
            )

        return violations

    def parse_otlp_traces(self, otlp_payload: dict) -> list[dict]:
        """Extract normalized monitor events from an OTLP/HTTP JSON traces payload."""
        events: list[dict] = []
        for rs in otlp_payload.get("resourceSpans", []):
            service = "unknown"
            for attr in rs.get("resource", {}).get("attributes", []):
                if attr.get("key") == "service.name":
                    service = attr.get("value", {}).get("stringValue", "unknown")

            for ss in rs.get("scopeSpans", []):
                for sp in ss.get("spans", []):
                    attrs = {}
                    for a in sp.get("attributes", []):
                        val_obj = a.get("value", {})
                        if "stringValue" in val_obj:
                            attrs[a["key"]] = val_obj["stringValue"]
                        elif "intValue" in val_obj:
                            attrs[a["key"]] = int(val_obj["intValue"])
                        elif "doubleValue" in val_obj:
                            attrs[a["key"]] = float(val_obj["doubleValue"])

                    start_ns = int(sp.get("startTimeUnixNano", 0) or 0)
                    end_ns = int(sp.get("endTimeUnixNano", 0) or 0)
                    span_ms = (end_ns - start_ns) / 1_000_000.0 if end_ns > start_ns else 0.0

                    events.append(
                        {
                            "service": service,
                            "trace_id": sp.get("traceId", ""),
                            "span_name": sp.get("name", ""),
                            "latency_ms": float(attrs.get("ggateway.latency_ms", span_ms)),
                            "memory_mb": float(attrs.get("ggateway.memory_mb", 0.0)),
                            "policy_hash": str(attrs.get("ggateway.policy_hash", "")),
                            "egress_destination": str(attrs.get("ggateway.egress_destination", "")),
                            "payload_sample": str(attrs.get("ggateway.payload_sample", "")),
                            "adapter_id": str(attrs.get("ggateway.adapter_id", "")),
                        }
                    )
        return events


def compute_canonical_policy_hash(policy_path: str) -> str:
    import hashlib

    with open(policy_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()
