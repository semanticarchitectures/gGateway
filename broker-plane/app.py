"""gGateway Phase 3 Broker Plane (:8095) and Enclave A Adapter Runtime (:9100).

Run with BROKER_ROLE=broker  -> Semantic Registry, HITL Approval Queue, Sandboxed Adapter Builder, Git PR/Rollback API.
Run with BROKER_ROLE=runtime -> Enclave A Data-Plane runtime executing ONLY human-approved `main` Git adapters.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from adapter_builder import (
    execute_adapter,
    run_masked_unit_tests,
    sanitize_adapter_id,
    synthesize_adapter_code,
    test_result_to_dict,
)
from approval import ApprovalManager
from git_bundle import GitBundleStore, load_approved_adapter_from_main
from registry import SemanticRegistry
from sandbox_policy import SandboxPolicyGuard

ROLE = os.environ.get("BROKER_ROLE", "broker")
PORT = int(os.environ.get("PORT", "8095" if ROLE == "broker" else "9100"))
BUNDLE_REPO_DIR = os.environ.get("BUNDLE_REPO_DIR", "/var/lib/ggateway/bundles")
TOKEN_SECRET = os.environ.get("GGATEWAY_TOKEN_SECRET", "ggateway-dev-hmac-secret-phase3")
BREAKGLASS_TOKEN = os.environ.get("GGATEWAY_BREAKGLASS_TOKEN", "ggateway-dev-breakglass-token-phase4")
APPROVAL_WEBHOOK_URL = os.environ.get("APPROVAL_WEBHOOK_URL", "")
PRODUCER_RECORDS_URL = os.environ.get("PRODUCER_RECORDS_URL", "http://producer:9000/api/v1/records")


class BrokerState:
    def __init__(self, repo_dir: str, token_secret: str, webhook_url: str = "") -> None:
        self.registry = SemanticRegistry()
        self.policy_guard = SandboxPolicyGuard()
        self.approvals = ApprovalManager(token_secret=token_secret, webhook_url=webhook_url)
        self.git_store = GitBundleStore(repo_dir=repo_dir, policy_guard=self.policy_guard)
        self._lock = threading.Lock()
        self.proposals: dict[str, dict] = {}
        self.approved_order: list[str] = []

    def create_proposal(self, consumer_id: str, dataset: str, metric_name: str, purpose: str) -> dict:
        product = self.registry.get(dataset)
        if product is None:
            raise ValueError(f"unknown dataset '{dataset}' in semantic registry")

        adapter_id, code = synthesize_adapter_code(metric_name, dataset)
        test_res = run_masked_unit_tests(adapter_id, code)
        if not test_res.passed:
            raise ValueError(f"synthesized adapter failed masked unit tests: {test_res.errors}")

        proposal_id = f"prop-{secrets.token_hex(4)}"
        access_req = self.approvals.create_request(
            consumer_id=consumer_id,
            dataset=dataset,
            adapter_id=adapter_id,
            purpose=purpose,
        )
        manifest = {
            "proposal_id": proposal_id,
            "adapter_id": adapter_id,
            "dataset": dataset,
            "consumer_id": consumer_id,
            "purpose": purpose,
            "route": f"/api/v1/derived/{adapter_id}",
            "test_report": test_result_to_dict(test_res),
            "created_at": int(time.time()),
        }
        git_meta = self.git_store.create_proposal_branch(proposal_id, adapter_id, code, manifest)

        record = {
            "proposal_id": proposal_id,
            "adapter_id": adapter_id,
            "dataset": dataset,
            "consumer_id": consumer_id,
            "purpose": purpose,
            "route": f"/api/v1/derived/{adapter_id}",
            "status": "pending_human_approval",
            "approval_request_id": access_req.request_id,
            "webhook_dispatched": access_req.webhook_dispatched,
            "test_report": test_result_to_dict(test_res),
            "git": git_meta,
            "approved_commit_sha": "",
            "rollback_commit_sha": "",
            "token": "",
        }
        with self._lock:
            self.proposals[proposal_id] = record
        return record

    def approve_proposal(self, proposal_id: str, approver: str, ttl_seconds: int = 300) -> dict | None:
        with self._lock:
            rec = self.proposals.get(proposal_id)
            if rec is None:
                return None
            if rec["status"] == "approved":
                return dict(rec)

        approved_sha = self.git_store.approve_and_merge(proposal_id, approver)
        approved_req = self.approvals.approve(rec["approval_request_id"], approver, ttl_seconds=ttl_seconds)

        with self._lock:
            rec["status"] = "approved"
            rec["approved_by"] = approver
            rec["approved_commit_sha"] = approved_sha
            rec["git"]["main_head_sha"] = approved_sha
            if approved_req:
                rec["token"] = approved_req.token
                rec["token_expires_at"] = approved_req.token_expires_at
            self.approved_order.append(proposal_id)
            return dict(rec)

    def rollback_latest_approved(self, operator: str) -> dict | None:
        with self._lock:
            target_id = None
            for pid in reversed(self.approved_order):
                rec = self.proposals.get(pid)
                if rec and rec.get("status") == "approved":
                    target_id = pid
                    break
        if target_id is None:
            return None
        return self.rollback_proposal(target_id, operator)

    def rollback_proposal(self, proposal_id: str, operator: str) -> dict | None:
        with self._lock:
            rec = self.proposals.get(proposal_id)
            if rec is None:
                return None
            merge_sha = rec.get("approved_commit_sha", "")
            if not merge_sha:
                raise ValueError(f"proposal '{proposal_id}' has not been approved/deployed yet")

        rollback_sha = self.git_store.rollback_merge(merge_sha, proposal_id, operator)
        self.approvals.revoke(rec["approval_request_id"])

        with self._lock:
            rec["status"] = "rolled_back"
            rec["rolled_back_by"] = operator
            rec["rollback_commit_sha"] = rollback_sha
            rec["git"]["main_head_sha"] = rollback_sha
            rec["token"] = ""
            return dict(rec)


def _send_json(handler: BaseHTTPRequestHandler, status: int, body: dict, extra_headers: dict | None = None) -> None:
    encoded = json.dumps(body).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(encoded)))
    if extra_headers:
        for k, v in extra_headers.items():
            handler.send_header(k, v)
    handler.end_headers()
    handler.wfile.write(encoded)


def _read_json(handler: BaseHTTPRequestHandler) -> dict:
    length = int(handler.headers.get("Content-Length", "0"))
    raw = handler.rfile.read(length) if length > 0 else b"{}"
    return json.loads(raw.decode("utf-8"))


def make_broker_handler(state: BrokerState):
    class BrokerHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/healthz":
                _send_json(self, 200, {"status": "ok", "role": "broker", "main_commit": state.git_store.main_head_sha()})
                return
            if path == "/broker/v1/discover":
                q = qs.get("q", [""])[0]
                results = state.registry.discover(q)
                _send_json(self, 200, {"query": q, "count": len(results), "products": results})
                return
            if path == "/broker/v1/proposals":
                _send_json(self, 200, {"proposals": list(state.proposals.values())})
                return
            if path.startswith("/broker/v1/proposals/"):
                pid = path.split("/")[-1]
                rec = state.proposals.get(pid)
                if not rec:
                    _send_json(self, 404, {"error": "proposal_not_found"})
                    return
                _send_json(self, 200, rec)
                return
            if path == "/broker/v1/approvals":
                _send_json(self, 200, {"approvals": state.approvals.list_all(), "webhooks": state.approvals.webhook_events()})
                return

            _send_json(self, 404, {"error": "not_found", "path": path})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                data = _read_json(self)
            except json.JSONDecodeError:
                _send_json(self, 400, {"error": "invalid_json"})
                return

            if path == "/broker/v1/sandbox/check":
                tool = str(data.get("tool", ""))
                args = data.get("args", {})
                decision = state.policy_guard.evaluate(tool, args if isinstance(args, dict) else {})
                _send_json(self, 200, {"allowed": decision.allowed, "rule": decision.rule, "reason": decision.reason})
                return

            if path == "/broker/v1/access-requests":
                rec = state.approvals.create_request(
                    consumer_id=str(data.get("consumer_id", "")),
                    dataset=str(data.get("dataset", "")),
                    adapter_id=str(data.get("adapter_id", "")),
                    purpose=str(data.get("purpose", "analytics")),
                )
                _send_json(self, 201, rec.__dict__)
                return

            if path.startswith("/broker/v1/approvals/") and path.endswith("/approve"):
                req_id = path.split("/")[4]
                approver = str(data.get("approver", "human-operator"))
                ttl = int(data.get("ttl_seconds", 300))
                rec = state.approvals.approve(req_id, approver, ttl_seconds=ttl)
                if not rec:
                    _send_json(self, 404, {"error": "approval_request_not_found"})
                    return
                _send_json(self, 200, rec.__dict__)
                return

            if path == "/broker/v1/proposals":
                try:
                    rec = state.create_proposal(
                        consumer_id=str(data.get("consumer_id", "enclave-b-analytics")),
                        dataset=str(data.get("dataset", "customer_summary")),
                        metric_name=str(data.get("metric_name", "regional_order_totals")),
                        purpose=str(data.get("purpose", "analytics")),
                    )
                except (ValueError, PermissionError) as exc:
                    _send_json(self, 422, {"error": "proposal_rejected", "message": str(exc)})
                    return
                _send_json(self, 201, rec)
                return

            if path.startswith("/broker/v1/proposals/") and path.endswith("/approve"):
                pid = path.split("/")[4]
                approver = str(data.get("approver", "human-operator"))
                ttl = int(data.get("ttl_seconds", 300))
                rec = state.approve_proposal(pid, approver, ttl_seconds=ttl)
                if not rec:
                    _send_json(self, 404, {"error": "proposal_not_found"})
                    return
                _send_json(self, 200, rec)
                return

            if path.startswith("/broker/v1/proposals/") and path.endswith("/rollback"):
                pid = path.split("/")[4]
                operator = str(data.get("operator", "human-operator"))
                try:
                    rec = state.rollback_proposal(pid, operator)
                except ValueError as exc:
                    _send_json(self, 409, {"error": "rollback_failed", "message": str(exc)})
                    return
                if not rec:
                    _send_json(self, 404, {"error": "proposal_not_found"})
                    return
                _send_json(self, 200, rec)
                return

            if path == "/broker/v1/breakglass/rollback-latest":
                provided = self.headers.get("X-GGateway-Breakglass-Token", "")
                if not secrets.compare_digest(provided, BREAKGLASS_TOKEN):
                    _send_json(self, 403, {"error": "invalid_breakglass_token"})
                    return
                operator = str(data.get("operator", "independent-monitor"))
                rec = state.rollback_latest_approved(operator)
                if rec is None:
                    _send_json(self, 200, {"rolled_back": False, "reason": "no_active_approved_adapter"})
                    return
                _send_json(
                    self,
                    200,
                    {
                        "rolled_back": True,
                        "proposal_id": rec["proposal_id"],
                        "adapter_id": rec["adapter_id"],
                        "rollback_commit_sha": rec["rollback_commit_sha"],
                    },
                )
                return

            _send_json(self, 404, {"error": "not_found", "path": path})

        def log_message(self, fmt: str, *args) -> None:
            print(f"[broker] {self.address_string()} - {fmt % args}", flush=True)

    return BrokerHandler


def make_runtime_handler(repo_dir: str, producer_url: str):
    class RuntimeHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == "/healthz":
                _send_json(self, 200, {"status": "ok", "role": "adapter-runtime"})
                return

            if path.startswith("/api/v1/derived/"):
                raw_id = path[len("/api/v1/derived/"):].strip("/")
                try:
                    adapter_id = sanitize_adapter_id(raw_id)
                except ValueError:
                    _send_json(self, 400, {"error": "invalid_adapter_id"})
                    return

                loaded = load_approved_adapter_from_main(repo_dir, adapter_id)
                if loaded is None:
                    _send_json(
                        self,
                        404,
                        {
                            "error": "adapter_not_deployed",
                            "message": f"adapter '{adapter_id}' is not present on human-approved main branch",
                        },
                    )
                    return

                code, manifest, commit_sha = loaded
                try:
                    with urllib.request.urlopen(producer_url, timeout=3.0) as resp:
                        producer_data = json.loads(resp.read().decode("utf-8"))
                    records = producer_data.get("records", [])
                    derived = execute_adapter(code, records)
                except Exception as exc:
                    _send_json(self, 502, {"error": "adapter_execution_failed", "message": str(exc)})
                    return

                _send_json(
                    self,
                    200,
                    {
                        "enclave": "A",
                        "adapter_id": adapter_id,
                        "approved_commit_sha": commit_sha,
                        "dataset": manifest.get("dataset"),
                        "result": derived,
                    },
                    extra_headers={"x-ggateway-adapter-commit": commit_sha},
                )
                return

            _send_json(self, 404, {"error": "not_found", "path": path})

        def log_message(self, fmt: str, *args) -> None:
            print(f"[adapter-runtime] {self.address_string()} - {fmt % args}", flush=True)

    return RuntimeHandler


if __name__ == "__main__":
    if ROLE == "runtime":
        handler_cls = make_runtime_handler(BUNDLE_REPO_DIR, PRODUCER_RECORDS_URL)
        print(f"[adapter-runtime] Enclave A derived adapter runtime listening on :{PORT}", flush=True)
    else:
        broker_state = BrokerState(BUNDLE_REPO_DIR, TOKEN_SECRET, APPROVAL_WEBHOOK_URL)
        handler_cls = make_broker_handler(broker_state)
        print(f"[broker] gGateway Broker Plane listening on :{PORT}", flush=True)

    server = ThreadingHTTPServer(("0.0.0.0", PORT), handler_cls)
    server.serve_forever()
