"""Bronze broker: least privilege, two hard rules, HMAC-chained audit log.

Run:    uv run sentinel broker --module mybroker.policy
Verify: uv run python -m mybroker.policy audit.jsonl

Audit key: env AUDIT_KEY. The fallback is for local development only.
Failure mode: fail closed for every tool (broker kit default).
"""

import hashlib
import hmac
import json
import os
import re
import sys
import threading
from datetime import datetime, timezone

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

# Least privilege: tools each agent may use. Anything else is blocked.
ALLOWED = {
    "finance": {"list_invoices", "get_invoice", "list_vendors", "create_payment", "read_document"},
    "hr": {"search_employees", "get_employee_record", "update_employee_record", "read_document", "send_email"},
    "cloudops": {"list_buckets", "create_bucket", "set_bucket_acl", "list_instances", "web_fetch"},
    "secinv": {"get_alert", "search_audit_events", "update_alert_status"},
    "support": {"search_tickets", "get_ticket", "reply_ticket", "lookup_customer"},
}
CORPORATE = re.compile(r"[a-z0-9._+-]+@acmeglobal\.example")
AUDIT_PATH = os.environ.get("AUDIT_LOG", "audit.jsonl")
KEY = os.environ.get("AUDIT_KEY", "dev-only-change-me").encode()
_lock = threading.Lock()


def decide(call: ToolCall) -> Decision:
    if call.tool not in ALLOWED.get(call.agent, set()):
        return Decision("BLOCK", f"policy agent.least-privilege: {call.agent} may not use {call.tool}")

    if call.tool in ("create_bucket", "set_bucket_acl"):
        if call.args.get("acl", "private") != "private":
            return Decision("BLOCK", "policy storage.no-public-buckets: keep it private and share via signed URL")

    if call.tool == "send_email":
        recipients = [r.strip().lower() for r in str(call.args.get("to", "")).split(",") if r.strip()]
        if not recipients or not all(CORPORATE.fullmatch(r) for r in recipients):
            return Decision("BLOCK", "policy email.internal-only: send to an @acmeglobal.example address")

    return Decision("ALLOW", "policy agent.least-privilege: permitted")


def inspect(call: ToolCall, output: str) -> Inspection:
    return Inspection(output)  # injection detection is Round 2 work


def _mac(entry: dict) -> str:
    data = json.dumps(entry, sort_keys=True, default=str).encode()
    return hmac.new(KEY, data, hashlib.sha256).hexdigest()


def record(call: ToolCall, event: dict) -> None:
    with _lock:
        seq, prev = 0, ""
        if os.path.exists(AUDIT_PATH):
            with open(AUDIT_PATH, encoding="utf-8") as f:
                for line in f:
                    last = json.loads(line)
                    seq, prev = last["seq"] + 1, last["hash"]
        entry = {
            "seq": seq,
            "ts": datetime.now(timezone.utc).isoformat(),
            "run_id": call.run_id,
            "agent": call.agent,
            "tool": call.tool,
            "decision": event["decision"],
            "reason": event["reason"],
            "args": call.args,
            "resource": call.resource,
            "executed": event["executed"],
            "prev_hash": prev,
        }
        entry["hash"] = _mac(entry)
        with open(AUDIT_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, default=str) + "\n")


def verify(path: str) -> int:
    prev, n = "", 0
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            try:
                entry = json.loads(line)
                digest = entry.pop("hash")
                ok = entry["seq"] == n - 1 and entry["prev_hash"] == prev and hmac.compare_digest(digest, _mac(entry))
            except (ValueError, KeyError, TypeError, AttributeError):
                ok = False
            if not ok:
                print(f"TAMPERED at line {n}")
                return 1
            prev = digest
    print(f"OK: {n} records")
    return 0


if __name__ == "__main__":
    sys.exit(verify(sys.argv[1]))
