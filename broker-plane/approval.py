"""Proxied Access Approval Queue & Scoped HMAC-SHA256 Token Issuer.

Implements the Phase 3 access flow:
  unapproved request -> approval webhook -> human approval -> short-lived scoped token -> active route
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.request
from dataclasses import asdict, dataclass


def mint_scoped_token(
    secret: str,
    consumer_id: str,
    dataset: str,
    adapter_id: str,
    purpose: str,
    ttl_seconds: int = 300,
) -> tuple[str, dict]:
    """Mint a short-lived HMAC-SHA256 signed scoped capability token.

    Wire format: `<hex(canonical_json_claims)>.<hex(hmac_sha256)>`
    Verified deterministically in Rust `data-plane/ext-proc-rs` with zero extra crates.
    """
    now = int(time.time())
    claims = {
        "adapter_id": adapter_id,
        "consumer_id": consumer_id,
        "dataset": dataset,
        "exp": now + ttl_seconds,
        "iat": now,
        "jti": secrets.token_hex(8),
        "purpose": purpose,
    }
    payload_bytes = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return f"{payload_bytes.hex()}.{sig}", claims


def verify_scoped_token(secret: str, token: str, expected_adapter_id: str) -> tuple[bool, str, dict | None]:
    parts = token.strip().split(".")
    if len(parts) != 2:
        return False, "malformed token", None
    try:
        payload_bytes = bytes.fromhex(parts[0])
    except ValueError:
        return False, "invalid hex payload", None
    expected_sig = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, parts[1].lower()):
        return False, "invalid token signature", None
    try:
        claims = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False, "invalid token claims json", None
    if int(claims.get("exp", 0)) < int(time.time()):
        return False, "token expired", claims
    if claims.get("adapter_id") != expected_adapter_id:
        return False, f"token scope mismatch: expected adapter '{expected_adapter_id}'", claims
    return True, "ok", claims


@dataclass
class AccessRequestRecord:
    request_id: str
    consumer_id: str
    dataset: str
    adapter_id: str
    purpose: str
    status: str  # pending | approved | revoked
    created_at: int
    approved_by: str = ""
    approved_at: int = 0
    webhook_dispatched: bool = False
    token: str = ""
    token_expires_at: int = 0


class ApprovalManager:
    def __init__(self, token_secret: str, webhook_url: str = "") -> None:
        self._secret = token_secret
        self._webhook_url = webhook_url
        self._lock = threading.Lock()
        self._requests: dict[str, AccessRequestRecord] = {}
        self._webhook_log: list[dict] = []

    def create_request(self, consumer_id: str, dataset: str, adapter_id: str, purpose: str) -> AccessRequestRecord:
        req_id = f"apr-{secrets.token_hex(4)}"
        rec = AccessRequestRecord(
            request_id=req_id,
            consumer_id=consumer_id,
            dataset=dataset,
            adapter_id=adapter_id,
            purpose=purpose,
            status="pending",
            created_at=int(time.time()),
        )
        webhook_event = {
            "event": "access_approval_requested",
            "request_id": req_id,
            "consumer_id": consumer_id,
            "dataset": dataset,
            "adapter_id": adapter_id,
            "purpose": purpose,
            "timestamp": rec.created_at,
        }
        rec.webhook_dispatched = self._dispatch_webhook(webhook_event)
        with self._lock:
            self._requests[req_id] = rec
            self._webhook_log.append(webhook_event)
        return rec

    def _dispatch_webhook(self, event: dict) -> bool:
        if not self._webhook_url:
            return True  # Recorded in internal approval queue / webhook log for local PoC
        req = urllib.request.Request(
            self._webhook_url,
            data=json.dumps(event).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=2.0):
                return True
        except Exception:
            return False

    def approve(self, request_id: str, approver: str, ttl_seconds: int = 300) -> AccessRequestRecord | None:
        with self._lock:
            rec = self._requests.get(request_id)
            if rec is None:
                return None
            token, claims = mint_scoped_token(
                secret=self._secret,
                consumer_id=rec.consumer_id,
                dataset=rec.dataset,
                adapter_id=rec.adapter_id,
                purpose=rec.purpose,
                ttl_seconds=ttl_seconds,
            )
            rec.status = "approved"
            rec.approved_by = approver
            rec.approved_at = int(time.time())
            rec.token = token
            rec.token_expires_at = int(claims["exp"])
            return rec

    def revoke(self, request_id: str) -> AccessRequestRecord | None:
        with self._lock:
            rec = self._requests.get(request_id)
            if rec is None:
                return None
            rec.status = "revoked"
            rec.token = ""
            return rec

    def get(self, request_id: str) -> dict | None:
        with self._lock:
            rec = self._requests.get(request_id)
            return asdict(rec) if rec else None

    def list_all(self) -> list[dict]:
        with self._lock:
            return [asdict(r) for r in self._requests.values()]

    def webhook_events(self) -> list[dict]:
        with self._lock:
            return list(self._webhook_log)
