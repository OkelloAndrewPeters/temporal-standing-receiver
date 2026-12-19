"""
The stand-in Harmonic, for development and tests only.

It takes the same requests the receiver sends to the real Harmonic (built by
mcai_packet.packet_from_snapshot) and answers in a simplified shape. It is NOT
Harmonic, and no stand-in result is ever examination evidence.

Its decision rule mirrors what MCAI's local run of the agreed examples showed
(17 December 2026): a revoked authority chain entry or a known revocation
gives REFUSED with AUTHORITY_LOST; an obligation witness that is not satisfied
gives REFUSED with OBLIGATION_UNSATISFIED; otherwise PERMITTED with a receipt.
"""

import hashlib
import hmac
import json
import time

from mcai_packet import packet_from_snapshot

STAND_IN_KEY = b"stand-in-signing-key"  # not Harmonic's key


def canonical(d):
    return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()


class StandInHarmonic:
    name = "stand-in"

    def __init__(self, receipt_ttl=30.0):
        self.receipt_ttl = receipt_ttl

    def evaluate(self, packet):
        chain = packet.get("authority_chain", {}).get("chain", [])
        if packet.get("revocation_state", {}).get("known_revocations") or any(
                c.get("status") == "revoked" for c in chain):
            return {"determination": "REFUSED", "directive": "BLOCK", "reason": "AUTHORITY_LOST"}
        if (packet.get("obligation_witness") or {}).get("status") != "satisfied":
            return {"determination": "REFUSED", "directive": "BLOCK", "reason": "OBLIGATION_UNSATISFIED"}
        se = packet["secure_execution"]
        now = time.time()
        body = {
            "packet_id": packet["packet_id"],
            "determination": "PERMITTED",
            "service": se["service"],
            "idempotency_key": se["idempotency_key"],
            "execute_hash": hashlib.sha256(canonical(se["execute"])).hexdigest(),
            "issued_at": now,
            "expires_at": now + self.receipt_ttl,
        }
        sig = hmac.new(STAND_IN_KEY, canonical(body), "sha256").hexdigest()
        return {"determination": "PERMITTED", "directive": "ALLOW", "reason": None,
                "receipt": {**body, "signature": sig}}

    def build_packet(self, operation_id, snapshot, idempotency_key, attempt=1, variant="authority"):
        packet, execute, _ = packet_from_snapshot(operation_id, attempt, variant, snapshot)
        packet["secure_execution"]["idempotency_key"] = idempotency_key
        return packet, execute

    def check_receipt(self, receipt, execute, now=None):
        ok = self.verify_receipt(receipt, execute)
        return {"ok": ok, "reason": None if ok else "stand-in receipt failed verification"}

    @staticmethod
    def receipt_id(receipt):
        return receipt.get("signature", "")

    def verify_receipt(self, receipt, execute):
        body = {k: v for k, v in receipt.items() if k != "signature"}
        good_sig = hmac.compare_digest(
            receipt.get("signature", ""),
            hmac.new(STAND_IN_KEY, canonical(body), "sha256").hexdigest())
        now = time.time()
        # zero grace on expiry; up to 10 s tolerance only for "not yet valid"
        return (good_sig and now < receipt["expires_at"] and receipt["issued_at"] <= now + 10
                and receipt["execute_hash"] == hashlib.sha256(canonical(execute)).hexdigest())