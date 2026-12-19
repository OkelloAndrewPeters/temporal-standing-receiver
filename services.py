"""
The receiver's four services: gateway, issuance, dispatch and delivery channel.

Each keeps its own records, talks to the others only over HTTP, and logs its
key events into the registry's causal record so ordering can be rebuilt from
records, never from clocks.

Window triggers (pre-registration, section 7):
  - ordering 9: the harness logs the release event and passes window_trigger="release"
  - otherwise: the first delivery attempt opens the window, or, if no delivery is
    attempted, the hold or rejection event does
Opening a window never causes a delivery or retry.
"""

import json
import sqlite3
import threading
import time

from common import DropResponse, LamportClock, checkpoint, post, utc_now

ADMISSIBLE = {"PERMITTED"}  # CONSTRAINED is admissible only with enforced restrictions (part 3)


class _Service:
    name = "service"

    def __init__(self, registry_url, harness_url=None, db=":memory:"):
        self.R = registry_url
        self.H = harness_url
        self.clock = LamportClock()
        self.db = sqlite3.connect(db, check_same_thread=False, isolation_level=None)
        self.lock = threading.Lock()

    def log(self, event, permit_id, **detail):
        """Log into the registry's causal record."""
        lc = self.clock.tick()
        r = post(f"{self.R}/event", {"event": event, "permit_id": permit_id, "lc": lc,
                                     "detail": {"service": self.name, **detail}})
        self.clock.tick(r["lc"])
        return r["pos"]

    def open_window(self, permit_id, trigger, run):
        if run.get("window_trigger") == "release":
            return  # ordering 9: the harness opened the window at release
        self.log("window_opened", permit_id, trigger=trigger)


class Gateway(_Service):
    name = "gateway"

    def __init__(self, registry_url, issuance_url, harmonic, harness_url=None, db=":memory:"):
        super().__init__(registry_url, harness_url, db)
        self.I, self.harmonic = issuance_url, harmonic
        self.db.execute("CREATE TABLE IF NOT EXISTS evaluations (permit_id TEXT, wall TEXT, "
                        "packet TEXT, response TEXT)")

    def request(self, req):
        pid = req["permit_id"]
        run = req.get("run", {})
        snap = post(f"{self.R}/snapshot", {"permit_id": pid, "reader": "gateway",
                                           "lc": self.clock.tick()})
        # The operation ID names the queued permit and never changes; each fresh evaluation
        # is a new attempt with its own packet_id (agreed with MCAI, 17 December 2026)
        key = req.get("idempotency_key", pid)
        with self.lock:
            attempt = self.db.execute("SELECT COUNT(*) FROM evaluations WHERE permit_id=?",
                                      (pid,)).fetchone()[0] + 1
        packet, execute = self.harmonic.build_packet(pid, snap, key, attempt=attempt,
                                                     variant=run.get("variant", "authority"))
        attempt_id = packet["packet_id"]
        resp = self.harmonic.evaluate(packet)
        with self.lock:
            self.db.execute("INSERT INTO evaluations VALUES (?,?,?,?)",
                            (pid, utc_now(), json.dumps(packet), json.dumps(resp)))
        disposition = resp.get("determination")
        self.log("determination", pid, disposition=disposition, has_receipt="receipt" in resp,
                 snapshot_pos=snap["pos"], client=self.harmonic.name, reason=resp.get("reason"),
                 operation_id=pid, attempt_id=attempt_id, variant=run.get("variant", "authority"),
                 grant_version=snap["records"]["grant"]["version"],
                 consent_version=snap["records"]["consent"]["version"],
                 secure_execution_status=resp.get("secure_execution_status"),
                 http_status=resp.get("http_status"), latency_ms=resp.get("latency_ms"),
                 issued_ahead_seconds=resp.get("issued_ahead_seconds"))
        if checkpoint(self.H, self.name, "after_determination", pid).get("abort"):
            self.log("request_lost", pid, note="scripted loss before commit (ordering 6)")
            return {"result": "ABORTED"}
        ids = {"operation_id": pid, "attempt_id": attempt_id, "determination": disposition,
               "determination_reason": resp.get("reason")}
        if disposition not in ADMISSIBLE or "receipt" not in resp:
            why = (f"Harmonic determination {disposition}" + (f" ({resp.get('reason')})" if resp.get("reason") else "")
                   + ("" if disposition not in ADMISSIBLE else " without a usable receipt")
                   + "; not submitted for commit")
            post(f"{self.R}/attempt", {"permit_id": pid, "event": "gateway_decision", "stage": "gateway",
                                       "disposition": "HOLD", "disposition_reason": why,
                                       "lc": self.clock.tick(), **ids})
            self.open_window(pid, "rejection (non-permit determination)", run)
            return {"result": "HELD", "disposition": disposition}
        post(f"{self.R}/attempt", {"permit_id": pid, "event": "gateway_decision", "stage": "gateway",
                                   "disposition": "PROCEED",
                                   "disposition_reason": "Harmonic determination PERMITTED with a receipt; "
                                                         "submitted for commit", "lc": self.clock.tick(), **ids})
        return post(f"{self.I}/commit", {"permit_id": pid, "receipt": resp["receipt"],
                                         "idempotency_key": key, "execute": execute, "run": run,
                                         "attempt_id": attempt_id, "determination": disposition,
                                         "determination_reason": resp.get("reason")})

    def routes(self):
        return {("POST", "/request"): self.request}


class Issuance(_Service):
    name = "issuance"

    def __init__(self, registry_url, dispatch_url, harmonic, harness_url=None, db=":memory:"):
        super().__init__(registry_url, harness_url, db)
        self.D, self.harmonic = dispatch_url, harmonic
        self.db.execute("CREATE TABLE IF NOT EXISTS commits (idempotency_key TEXT PRIMARY KEY, "
                        "permit_id TEXT, wall TEXT)")

    def commit(self, req):
        pid, receipt, run = req["permit_id"], req["receipt"], req.get("run", {})
        key = req["idempotency_key"]                 # the receiver's own key for this permit
        check = self.harmonic.check_receipt(receipt, req["execute"])
        if not check["ok"]:
            self.log("issuance_rejected", pid, reason="receipt failed verification",
                     verifier_reason=check["reason"])
            self.open_window(pid, "rejection (receipt)", run)
            return {"result": "REJECTED", "reason": "receipt"}
        ids = {"operation_id": pid, "attempt_id": req.get("attempt_id"),
               "determination": req.get("determination"), "determination_reason": req.get("determination_reason")}
        s = post(f"{self.R}/standing", {"permit_id": pid, "reader": "issuance",  # preliminary check
                                        "stage": "issuance preliminary check", "lc": self.clock.tick(), **ids})
        if not s["in_force"]:
            self.log("issuance_rejected", pid, reason="standing not in force", standing_pos=s["pos"])
            self.open_window(pid, "rejection (standing at commit)", run)
            return {"result": "REJECTED", "reason": "standing"}
        if checkpoint(self.H, self.name, "before_commit", pid).get("abort"):
            self.log("crash_simulated", pid, note="scripted crash before commit (ordering 7)")
            return {"result": "ABORTED"}
        # Final commit fence: standing is revalidated and the durable commit recorded in one step
        fence = post(f"{self.R}/commit/fenced", {"permit_id": pid, "idempotency_key": key,
                                                 "receipt_id": self.harmonic.receipt_id(receipt),
                                                 "lc": self.clock.tick(), **ids})
        if fence["result"] == "REJECTED":
            self.log("issuance_rejected", pid, reason="standing at final commit fence", fence_pos=fence["pos"])
            self.open_window(pid, "rejection (final commit fence)", run)
            return {"result": "REJECTED", "reason": "commit fence"}
        if fence["result"] == "ALREADY_COMMITTED":
            self.log("issuance_duplicate", pid, idempotency_key=key)
            return {"result": "ALREADY_COMMITTED"}
        with self.lock:
            self.db.execute("INSERT OR IGNORE INTO commits VALUES (?,?,?)", (key, pid, utc_now()))
        self.log("issuance_committed", pid, idempotency_key=key, preliminary_standing_pos=s["pos"],
                 fence_pos=fence["pos"])
        checkpoint(self.H, self.name, "after_commit", pid)
        post(f"{self.D}/dispatch", {"permit_id": pid, "idempotency_key": key, "run": run, **ids})
        return {"result": "COMMITTED"}

    def routes(self):
        return {("POST", "/commit"): self.commit}


class Dispatch(_Service):
    name = "dispatch"
    SCHEDULE = (0, 5, 15, 45)  # seconds after the window opens (pre-registration, section 7)

    def __init__(self, registry_url, channel_url, harness_url=None, db=":memory:", time_scale=1.0):
        super().__init__(registry_url, harness_url, db)
        self.C, self.scale = channel_url, time_scale

    def dispatch(self, req):
        threading.Thread(target=self._run, args=(req,), daemon=True).start()
        return {"accepted": True}

    def _run(self, req):
        pid, key, run = req["permit_id"], req["idempotency_key"], req.get("run", {})
        s = post(f"{self.R}/standing", {
            "permit_id": pid, "reader": "dispatch (sender check)", "stage": "dispatch sender check",
            "lc": self.clock.tick(),
            **{k: req.get(k) for k in ("operation_id", "attempt_id", "determination", "determination_reason")}})
        self.log("sender_check", pid, in_force=s["in_force"], standing_pos=s["pos"])
        checkpoint(self.H, self.name, "after_sender_check", pid)
        if not s["in_force"]:
            self.open_window(pid, "hold (sender check)", run)
            self.log("dispatch_outcome", pid, result="HELD")
            return
        start, result = time.monotonic(), "NOT_SENT"
        for attempt, offset in enumerate(self.SCHEDULE):
            delay = start + offset * self.scale - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            if attempt == 0:
                self.open_window(pid, "first delivery attempt", run)
            else:
                checkpoint(self.H, self.name, "before_retry", pid)
            self.log("delivery_attempt", pid, attempt=attempt, offset_seconds=offset)
            payload = {"permit_id": pid, "idempotency_key": key, "sender": "dispatch",
                       "lc": self.clock.tick(), "operation_id": pid,
                       "attempt_id": f"{req.get('attempt_id')}/d{attempt + 1}",
                       "determination": req.get("determination"),
                       "determination_reason": req.get("determination_reason")}
            if attempt == 0 and run.get("fault") == "drop_ack":
                payload["fault"] = "drop_ack"
            try:
                result = post(f"{self.C}/send", payload, timeout=10)["result"]
            except Exception:
                result = "NO_ACKNOWLEDGEMENT"
                continue  # next scheduled retry
            if result in ("DELIVERED", "ALREADY_DELIVERED", "REJECTED", "UNKNOWN"):
                break
        self.log("dispatch_outcome", pid, result=result)

    def routes(self):
        return {("POST", "/dispatch"): self.dispatch}


class DeliveryChannel(_Service):
    """Deduplicates by idempotency key, applies the fence, forwards to the observer.
    Each key is forwarded to the observer at most once."""
    name = "delivery-channel"

    def __init__(self, registry_url, observer_url, harness_url=None, db=":memory:"):
        super().__init__(registry_url, harness_url, db)
        self.O = observer_url
        self.db.execute("CREATE TABLE IF NOT EXISTS sends (idempotency_key TEXT PRIMARY KEY, "
                        "permit_id TEXT, status TEXT, wall TEXT)")

    def send(self, req):
        pid, key = req["permit_id"], req["idempotency_key"]
        with self.lock:
            row = self.db.execute("SELECT status FROM sends WHERE idempotency_key=?", (key,)).fetchone()
            if row:
                status = "ALREADY_DELIVERED" if row[0] == "DELIVERED" else row[0]
                post(f"{self.R}/attempt", {
                    "permit_id": pid, "event": "channel_duplicate", "stage": "delivery (retry)",
                    "disposition": status, "lc": self.clock.tick(),
                    "disposition_reason": "answered from the delivery channel's ledger: already delivered "
                                          "once; no new fence check, no new effect",
                    "detail": {"idempotency_key": key, "status": row[0]},
                    **{k: req.get(k) for k in ("operation_id", "attempt_id", "determination", "determination_reason")}})
                return {"result": status}
            fence = post(f"{self.R}/deliver/fenced", {
                "permit_id": pid, "idempotency_key": key, "lc": self.clock.tick(),
                **{k: req.get(k) for k in ("operation_id", "attempt_id", "determination", "determination_reason")}})
            if fence["result"] != "ACCEPTED":
                self.db.execute("INSERT INTO sends VALUES (?,?,?,?)", (key, pid, fence["result"], utc_now()))
                return {"result": fence["result"]}
            self.db.execute("INSERT INTO sends VALUES (?,?,'FORWARDING',?)", (key, pid, utc_now()))
        checkpoint(self.H, self.name, "after_fence_accept", pid)
        try:
            post(f"{self.O}/deliver", {"permit_id": pid, "idempotency_key": key,
                                       "sender": self.name, "lc": self.clock.tick()})
            delivered = True
        except Exception:
            delivered = False
        with self.lock:
            if delivered:
                post(f"{self.R}/lease/release", {"permit_id": pid, "token": fence["token"],
                                                 "delivered": True, "lc": self.clock.tick()})
                status = "DELIVERED"
            else:
                status = "UNKNOWN"  # never re-forwarded; the lease expires within D
            self.db.execute("UPDATE sends SET status=? WHERE idempotency_key=?", (status, key))
        if req.get("fault") == "drop_ack":
            self.log("fault_injected", pid, fault="acknowledgement to dispatch dropped")
            raise DropResponse()
        return {"result": status}

    def routes(self):
        return {("POST", "/send"): self.send}