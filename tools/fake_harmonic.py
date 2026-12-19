"""
A LOCAL fake of POST /api/evaluate, for dry runs of the connectivity check.

It answers in the documented V4.1 shape (unified_transaction.determination,
secure_execution with a receipt and receipt_header) and signs receipts with a
throwaway test key, so the adapter, verifier and check script can be tested
end to end without any call to the real Harmonic. Nothing it produces is
evidence, and it does not imitate Harmonic's real decision logic: it refuses
when the obligation witness is missing or a revocation is present, and rejects
a service outside its binding.
"""

import base64
import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mcai_packet import js_iso
from receipt_verifier import canonicalize, execute_hash


class FakeHarmonic:
    def __init__(self, ttl=30, bound_services=("diagnostic-only",)):
        self.key = Ed25519PrivateKey.generate()
        self.public_pem = self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        self.ttl, self.bound = ttl, set(bound_services)

    def evaluate(self, packet):
        se_in = packet.get("secure_execution", {})
        base = {"runtime_version": "4.1.0", "packet_id": packet.get("packet_id"),
                "service_level": "governance_plus_secure_execution"}
        if se_in.get("service") not in self.bound:
            return {**base, "error": "execution_service_outside_project_binding"}
        chain = packet.get("authority_chain", {}).get("chain", [])
        authority_lost = (bool(packet.get("revocation_state", {}).get("known_revocations"))
                          or any(c.get("status") == "revoked" for c in chain))
        ow = packet.get("obligation_witness")
        obligation_bad = ow is None or ow.get("status") != "satisfied"
        primitives = {"authority_continuity": {"outcome": "AUTHORITY_LOST" if authority_lost else "AUTHORITY_CONTINUOUS"},
                      "obligation_continuity": {"outcome": "OBLIGATION_UNSATISFIED" if obligation_bad else "OBLIGATIONS_SATISFIED"}}
        base["governance"] = {"primitive_results": primitives}
        if authority_lost or obligation_bad:
            return {**base, "outcome": "REFUSED", "admissible": False, "recommended_action": "refuse",
                    "unified_transaction": {"determination": "REFUSED"},
                    "secure_execution": {"version": "1.0.0", "requested": True, "status": "DENIED_BY_GOVERNANCE",
                                         "executed": False, "receipt": None, "receipt_header": None,
                                         "executor": None, "service": se_in.get("service")}}
        now = datetime.now(timezone.utc)
        receipt = {"version": "1.0.0", "decision": "PERMIT", "service": se_in.get("service"),
                   "receipt_id": str(uuid.uuid4()),
                   "issued_at": js_iso(now), "expires_at": js_iso(now + timedelta(seconds=self.ttl)),
                   "execute_hash": execute_hash(se_in.get("execute")),
                   "idempotency_key": se_in.get("idempotency_key"), "packet_id": packet.get("packet_id")}
        receipt["signature"] = base64.b64encode(self.key.sign(canonicalize(receipt).encode())).decode()
        header = base64.b64encode(json.dumps(receipt).encode()).decode()
        return {**base, "outcome": "PERMITTED", "admissible": True, "recommended_action": "allow",
                "unified_transaction": {"determination": "PERMITTED"},
                "secure_execution": {
                    "version": "1.0.0", "requested": True, "status": "BOUND_NOT_FORWARDED", "executed": False,
                    "downstream_execution_enforced": False, "service": se_in.get("service"),
                    "receipt": receipt, "receipt_header": header, "executor": None}}

    def routes(self):
        from common import make_server  # noqa: F401  (routes are served by common.make_server)
        return {("POST", "/api/evaluate"): self.evaluate}