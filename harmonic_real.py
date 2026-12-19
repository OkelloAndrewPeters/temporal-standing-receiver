"""
The real Harmonic client: POST /api/evaluate on the pinned deployment.

Used only after the configuration sheet is signed. Configuration comes from a
local .env file (never committed):

  HARMONIC_API_KEY             the examination credential (welcome-email key)
  HARMONIC_BASE_URL            the deployment-specific URL (received 13 December 2026)
  HARMONIC_PUBLIC_KEY_FILE     the deployed Ed25519 signer public key (PEM), obtained
                               from MCAI during the connectivity check
  HARMONIC_SERVICE             the Secure Execution service code (MCAI default:
                               diagnostic-only, unless MCAI confirms another)
  HARMONIC_TIMEOUT_SECONDS     client timeout per call (default 15; 60 agreed with
                               MCAI on 15 December 2026)

Requests are built by mcai_packet.py, the Python port of MCAI's positive-control
generator. The API key is never logged or written to any record; every request
body and response is.

Reading the response (MCAI connectivity README, 13 December 2026): the
determination is unified_transaction.determination. The top-level outcome is
recorded alongside it, and any disagreement is flagged. A receipt is usable only
when secure_execution.status is BOUND_NOT_FORWARDED, executed is false, and a
receipt_header is present.
"""

import collections
from datetime import datetime
import hashlib
import threading
import json
import os
import time
import urllib.error
import urllib.request

from mcai_packet import DEFAULT_SERVICE, build_positive_control, packet_from_snapshot
from receipt_verifier import decode_receipt_header, verify_receipt

CLOCK_LIMIT_SECONDS = 1.0  # agreed with MCAI, 16 December 2026


def load_env(path=".env"):
    """Minimal .env reader (KEY=value per line), so no extra dependency is needed."""
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())


class RealHarmonic:
    name = "harmonic"

    def __init__(self, base_url=None, api_key=None, public_key_pem=None, service=None,
                 timeout=None, call_budget=None, call_log_path=None):
        self.base = (base_url or os.environ["HARMONIC_BASE_URL"]).rstrip("/")
        self._key = api_key or os.environ["HARMONIC_API_KEY"]
        if public_key_pem is None and os.environ.get("HARMONIC_PUBLIC_KEY_FILE"):
            public_key_pem = open(os.environ["HARMONIC_PUBLIC_KEY_FILE"], encoding="utf-8").read()
        self.public_key_pem = public_key_pem
        self.service = service or os.environ.get("HARMONIC_SERVICE") or DEFAULT_SERVICE
        self.timeout = float(timeout or os.environ.get("HARMONIC_TIMEOUT_SECONDS") or 15.0)
        self.max_issued_ahead = float("-inf")  # largest issued_at - arrival seen (seconds)
        self.clock_alarm = None                # set when a receipt is more than 1 s ahead
        self.call_budget = call_budget  # a CallBudget, or None
        # Every call is recorded without the key. In examination sessions each call is
        # appended to a JSON-lines file on disk, and only the last 500 stay in memory.
        self.call_log_path = call_log_path
        self.calls = collections.deque(maxlen=500) if call_log_path else []
        self._log_lock = threading.Lock()

    # ---------- packets ----------
    def build_packet(self, operation_id, snapshot, idempotency_key, attempt=1, variant="authority"):
        """The agreed request for this evaluation (mapping agreed with MCAI, 17 December
        2026): MCAI's positive-control request with the governing record from the
        registry's snapshot. packet_id is unique per evaluation (<operation>/a<attempt>)."""
        packet, execute, _ = packet_from_snapshot(operation_id, attempt, variant, snapshot, self.service)
        packet["secure_execution"]["idempotency_key"] = idempotency_key
        return packet, execute

    # ---------- the call ----------
    def evaluate(self, packet):
        if self.call_budget is not None:
            self.call_budget.take()
        body = json.dumps(packet).encode()
        req = urllib.request.Request(f"{self.base}/api/evaluate", data=body, method="POST",
                                     headers={"Content-Type": "application/json",
                                              "Authorization": f"Bearer {self._key}"})
        started = time.time()
        status, raw = None, None
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                status, raw = resp.status, resp.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read()
        except Exception as e:
            raw = json.dumps({"transport_error": type(e).__name__}).encode()
        latency_ms = round((time.time() - started) * 1000, 1)
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            data = {"unparseable_body": (raw or b"")[:500].decode(errors="replace")}
        received = time.time()
        out = self.normalize(data, status, latency_ms)
        # Clock check (agreed with MCAI, 16 December 2026): a receipt is issued before it
        # arrives, so an issued_at later than this clock at arrival shows this clock is behind.
        if out.get("receipt"):
            rec = decode_receipt_header(out["receipt"]) or {}
            try:
                issued = datetime.fromisoformat(rec["issued_at"].replace("Z", "+00:00")).timestamp()
                out["issued_ahead_seconds"] = round(issued - received, 3)
                self.max_issued_ahead = max(self.max_issued_ahead, out["issued_ahead_seconds"])
                if out["issued_ahead_seconds"] > CLOCK_LIMIT_SECONDS and not self.clock_alarm:
                    self.clock_alarm = {"packet_id": packet.get("packet_id"),
                                        "issued_ahead_seconds": out["issued_ahead_seconds"]}
            except (KeyError, ValueError, TypeError):
                out["issued_ahead_seconds"] = None
        record = {"started": started, "received": received, "http_status": status, "latency_ms": latency_ms,
                  "packet_id": packet.get("packet_id"), "issued_ahead_seconds": out.get("issued_ahead_seconds"),
                  "request": packet, "response": data}
        self.calls.append(record)
        if self.call_log_path:
            with self._log_lock, open(self.call_log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, default=str) + "\n")
                f.flush()
                os.fsync(f.fileno())
        return out

    @staticmethod
    def normalize(data, http_status=200, latency_ms=None):
        se = data.get("secure_execution") or {}
        ut = data.get("unified_transaction") or {}
        ut_det = ut.get("determination") if isinstance(ut, dict) else None
        out = {"determination": ut_det if ut_det is not None else data.get("outcome"),
               "unified_determination": ut_det, "outcome": data.get("outcome"),
               "determination_fields_disagree": (ut_det is not None and data.get("outcome") is not None
                                                 and ut_det != data.get("outcome")),
               "directive": data.get("recommended_action"),
               "admissible": data.get("admissible"),
               "runtime_version": data.get("runtime_version"),
               "service_level": data.get("service_level"),
               "secure_execution_status": se.get("status"),
               "secure_execution_service": se.get("service"),
               "executed": se.get("executed"),
               "executor": se.get("executor"),
               "http_status": http_status, "latency_ms": latency_ms,
               "error": data.get("error") or data.get("code") or data.get("reason"),
               "reason": None}
        prims = ((data.get("governance") or {}).get("primitive_results") or {}) if isinstance(
            data.get("governance"), dict) else {}
        out["primitives"] = {k: v.get("outcome") for k, v in prims.items() if isinstance(v, dict)}
        failing = [v.get("outcome") for v in prims.values() if isinstance(v, dict) and v.get("admissible") is False]
        out["reason"] = ", ".join(o for o in failing if o) or (data.get("governance") or {}).get("reason") \
            if isinstance(data.get("governance"), dict) else None
        # A receipt is usable only on the intended path: bound, not forwarded, not executed
        if se.get("receipt_header") and se.get("status") == "BOUND_NOT_FORWARDED" and se.get("executed") is False:
            out["receipt"] = se["receipt_header"]
            decoded = decode_receipt_header(se["receipt_header"])
            out["receipt_matches_object"] = (decoded == se.get("receipt")) if se.get("receipt") is not None else None
        return out

    # ---------- receipts ----------
    def check_receipt(self, receipt, execute, now=None):
        if not self.public_key_pem:
            return {"ok": False, "reason": "no_signer_public_key"}
        r = verify_receipt(receipt, self.public_key_pem, self.service, execute, now=now)
        return {"ok": r["ok"], "reason": r.get("reason")}

    @staticmethod
    def receipt_id(receipt):
        return hashlib.sha256(str(receipt).encode()).hexdigest()


class CallBudget:
    """A hard cap on calls (connectivity check: 50; examination: 40,000 in total,
    continued across sessions by passing the calls already used)."""

    def __init__(self, limit, used=0):
        self.limit, self.used = limit, used
        self.lock = threading.Lock()

    def take(self):
        with self.lock:
            if self.used >= self.limit:
                raise RuntimeError(f"call budget of {self.limit} reached; no further calls are made")
            self.used += 1