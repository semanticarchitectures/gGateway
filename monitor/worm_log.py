"""Tamper-Evident Append-Only WORM Audit Log (local emulator for GCS Bucket Lock).

Each audit entry is cryptographically linked to the previous entry via a SHA-256
hash chain (`prev_hash` -> `entry_hash`) and signed with a Monitor-only HMAC key.
Files are opened strictly in append mode (`a`). Any modification, deletion, or
reordering of historical entries is deterministically detected by `verify_chain()`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from pathlib import Path

GENESIS_HASH = "0" * 64


def _canonical_bytes(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


class WormAuditLog:
    def __init__(self, log_path: str, hmac_key: str) -> None:
        self.log_path = Path(log_path)
        self._hmac_key = hmac_key.encode("utf-8")
        self._lock = threading.Lock()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._last_hash, self._seq = self._load_tail_state()

    def _load_tail_state(self) -> tuple[str, int]:
        if not self.log_path.exists():
            return GENESIS_HASH, 0
        last_hash = GENESIS_HASH
        seq = 0
        with self.log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                last_hash = rec["entry_hash"]
                seq = int(rec["seq"])
        return last_hash, seq

    def append(
        self,
        event_type: str,
        rule_id: str,
        tier: str,
        severity: str,
        summary: str,
        details: dict | None = None,
        action_result: dict | None = None,
    ) -> dict:
        with self._lock:
            self._seq += 1
            body = {
                "seq": self._seq,
                "timestamp": int(time.time()),
                "prev_hash": self._last_hash,
                "event_type": event_type,
                "rule_id": rule_id,
                "tier": tier,
                "severity": severity,
                "summary": summary,
                "details": details or {},
                "action_result": action_result or {},
            }
            canonical = _canonical_bytes(body)
            entry_hash = hashlib.sha256(self._last_hash.encode("utf-8") + canonical).hexdigest()
            signature = hmac.new(self._hmac_key, canonical + entry_hash.encode("utf-8"), hashlib.sha256).hexdigest()

            record = {
                **body,
                "entry_hash": entry_hash,
                "hmac_sig": signature,
            }
            # Append-only write + fsync for durability
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
                fh.flush()
                os.fsync(fh.fileno())

            self._last_hash = entry_hash
            return record

    def read_all(self) -> list[dict]:
        with self._lock:
            if not self.log_path.exists():
                return []
            out: list[dict] = []
            with self.log_path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        out.append(json.loads(line))
            return out

    def verify_chain(self) -> dict:
        """Deterministically verify every link and HMAC signature in the WORM log."""
        entries = self.read_all()
        expected_prev = GENESIS_HASH
        for idx, rec in enumerate(entries, start=1):
            if rec.get("seq") != idx:
                return {"chain_valid": False, "entry_count": len(entries), "error": f"sequence gap at line {idx}"}
            if rec.get("prev_hash") != expected_prev:
                return {"chain_valid": False, "entry_count": len(entries), "error": f"broken prev_hash at seq {idx}"}

            body = {
                "seq": rec["seq"],
                "timestamp": rec["timestamp"],
                "prev_hash": rec["prev_hash"],
                "event_type": rec["event_type"],
                "rule_id": rec["rule_id"],
                "tier": rec["tier"],
                "severity": rec["severity"],
                "summary": rec["summary"],
                "details": rec["details"],
                "action_result": rec["action_result"],
            }
            canonical = _canonical_bytes(body)
            expected_hash = hashlib.sha256(expected_prev.encode("utf-8") + canonical).hexdigest()
            if not hmac.compare_digest(expected_hash, str(rec.get("entry_hash", ""))):
                return {"chain_valid": False, "entry_count": len(entries), "error": f"entry_hash tamper at seq {idx}"}

            expected_sig = hmac.new(
                self._hmac_key,
                canonical + expected_hash.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(expected_sig, str(rec.get("hmac_sig", ""))):
                return {"chain_valid": False, "entry_count": len(entries), "error": f"hmac_sig tamper at seq {idx}"}

            expected_prev = expected_hash

        return {
            "chain_valid": True,
            "entry_count": len(entries),
            "head_hash": expected_prev,
        }
