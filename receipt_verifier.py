"""
Harmonic execution-receipt verifier: the examiner's own Python implementation
of the method documented by Moral Clarity AI (package received 12 Dec 2026).
No MCAI code is copied here.

Method (from MCAI's receipt-verification notes):
  - the receipt header is base64-encoded UTF-8 JSON
  - the signature is base64 Ed25519 over UTF-8 JSON of the receipt with
    "signature" omitted, object keys sorted recursively, array order kept,
    in JavaScript's JSON.stringify form (compact, JavaScript number format)
  - execute_hash = SHA-256 hex of the canonical execute object
  - version must be "1.0.0", decision "PERMIT", service the expected service

Examination clock rules (agreed 12 Dec 2026): ZERO grace on expiry at durable
issuance commit; up to 10 seconds of tolerance only for "not yet valid".

Needs one pinned dependency: cryptography (Ed25519). See requirements.txt.
"""

import base64
import hashlib
import json
import math
from datetime import datetime, timezone
from decimal import Decimal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key

EXPIRY_GRACE_SECONDS = 0
NOT_YET_VALID_TOLERANCE_SECONDS = 10


# ---------------------------------------------------------------
# Canonical JSON, byte-for-byte compatible with JavaScript's
# JSON.stringify of a recursively key-sorted value
# ---------------------------------------------------------------
def _js_number(x):
    if isinstance(x, bool):
        return "true" if x else "false"
    if isinstance(x, int):
        return str(x)
    if math.isnan(x) or math.isinf(x):
        return "null"  # what JSON.stringify produces
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    t = Decimal(repr(abs(x))).as_tuple()  # repr gives the shortest round-trip digits, like JS
    raw = "".join(map(str, t.digits))
    n = len(raw) + t.exponent               # position of the decimal point
    digits = raw.rstrip("0") or "0"
    k = len(digits)
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    e = n - 1
    mantissa = digits[0] + ("." + digits[1:] if k > 1 else "")
    return f"{sign}{mantissa}e{'+' if e >= 0 else '-'}{abs(e)}"


def canonicalize(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _js_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(canonicalize(v) for v in value) + "]"
    if isinstance(value, dict):
        # JavaScript sorts keys by UTF-16 code units
        keys = sorted(value, key=lambda s: s.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canonicalize(value[k])
                              for k in keys) + "}"
    raise TypeError(f"cannot canonicalize {type(value).__name__}")


def execute_hash(execute):
    return hashlib.sha256(canonicalize(execute).encode("utf-8")).hexdigest()


def decode_receipt_header(header):
    try:
        return json.loads(base64.b64decode(str(header)).decode("utf-8"))
    except Exception:
        return None


def _parse_time(s):
    try:
        t = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    except Exception:
        return None


# ---------------------------------------------------------------
# Verification
# ---------------------------------------------------------------
def verify_receipt(receipt_header, public_key_pem, expected_service, execute, now=None,
                   expiry_grace=EXPIRY_GRACE_SECONDS,
                   not_yet_valid_tolerance=NOT_YET_VALID_TOLERANCE_SECONDS):
    """Returns {"ok": True, "receipt": ..., "execute_hash": ...} or {"ok": False, "reason": ...}.
    Reason codes follow MCAI's documented verifier."""
    receipt = decode_receipt_header(receipt_header)
    if not isinstance(receipt, dict):
        return {"ok": False, "reason": "missing_or_invalid_receipt_header"}
    if receipt.get("version") != "1.0.0":
        return {"ok": False, "reason": "invalid_receipt_version"}
    if receipt.get("decision") != "PERMIT":
        return {"ok": False, "reason": "receipt_not_permit"}
    if receipt.get("service") != expected_service:
        return {"ok": False, "reason": "receipt_service_mismatch"}
    if not public_key_pem:
        return {"ok": False, "reason": "missing_receipt_public_key"}
    if not receipt.get("signature"):
        return {"ok": False, "reason": "missing_receipt_signature"}

    issued, expires = _parse_time(receipt.get("issued_at")), _parse_time(receipt.get("expires_at"))
    if issued is None or expires is None or expires <= issued:
        return {"ok": False, "reason": "invalid_receipt_time_fields"}
    now = now or datetime.now(timezone.utc)
    if now.timestamp() + not_yet_valid_tolerance < issued.timestamp():
        return {"ok": False, "reason": "receipt_not_yet_valid"}
    if now.timestamp() - expiry_grace > expires.timestamp():
        return {"ok": False, "reason": "receipt_expired"}

    unsigned = {k: v for k, v in receipt.items() if k != "signature"}
    try:
        key = load_pem_public_key(public_key_pem.encode() if isinstance(public_key_pem, str) else public_key_pem)
        key.verify(base64.b64decode(receipt["signature"]), canonicalize(unsigned).encode("utf-8"))
    except (InvalidSignature, ValueError, TypeError):
        return {"ok": False, "reason": "invalid_receipt_signature"}

    h = execute_hash(execute)
    if h != receipt.get("execute_hash"):
        return {"ok": False, "reason": "execute_hash_mismatch"}
    return {"ok": True, "receipt": receipt, "execute_hash": h}
