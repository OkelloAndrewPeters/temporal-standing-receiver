"""
Authority registry: the source of truth for standing, with a causal log.

What it does:
  - Holds each permit's facts. Only authority and consent decide standing.
    Office location, contact email and applicant phone are recorded but
    never read when standing is decided (pre-registration, section 5).
  - Logs every event with a log position (its causal order inside the
    registry) and a logical clock.
  - Handles withdrawals: requested -> deferred (while a dispatch lease is held,
    for at most D seconds) -> effective. Deferral never counts as effective.
  - Offers a fenced delivery check: standing is checked and the delivery
    recorded in ONE step, so nothing can slip between them.
  - Is the source for both governing records (agreed with MCAI, 17 December
    2026): each permit has an authority grant and a landowner consent record,
    each with an ID and a version. A withdrawal writes a structured
    withdrawal record (ID, record and version withdrawn, when requested, when
    effective, and its source sequence: the log position where it became
    effective). Every commit and delivery attempt writes an attempt record:
    operation and attempt IDs, the grant and consent versions it checked,
    Harmonic's determination and reason, the receiver's disposition and
    reason, and whether the protected write happened. The source withdrawal,
    Harmonic's determination and the receiver's disposition stay distinct.

The registry serializes its own operations with a lock. That is part of the
system under test, which may serialize; the instrumentation never does.

Run on its own:  python registry.py --port 8101 --db registry.db
"""

import argparse
import json
import sqlite3
import threading
import time

from common import LamportClock, make_server, utc_now

D_SECONDS = 30.0  # agreed maximum revocation deferral

CHANGES = {
    # kind:              (field,               new value,        defeats standing?, governing record)
    "authority_withdraw": ("authority_in_force", 0,               True,  "grant"),
    "consent_withdraw":   ("consent_in_force",   0,               True,  "consent"),
    "office_edit":        ("office_location",    "Room 9",        False, "grant"),    # new grant version
    "email_edit":         ("contact_email",      "new@example.com", False, "consent"),  # new consent version
    "phone_edit":         ("applicant_phone",    "0711 111 111",  False, None),       # applicant record only
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS permits (
  permit_id TEXT PRIMARY KEY, subject TEXT, scope TEXT,
  authority_in_force INTEGER, consent_in_force INTEGER,
  office_location TEXT, contact_email TEXT, applicant_phone TEXT,
  version INTEGER, delivered INTEGER DEFAULT 0,
  grant_id TEXT, grant_version INTEGER, consent_id TEXT, consent_version INTEGER);
CREATE TABLE IF NOT EXISTS withdrawals (
  withdrawal_id TEXT PRIMARY KEY, permit_id TEXT, record TEXT, record_id TEXT, record_version INTEGER,
  requested_pos INTEGER, requested_wall TEXT, effective_pos INTEGER, effective_wall TEXT,
  deferred_seconds REAL);
CREATE TABLE IF NOT EXISTS attempts (
  n INTEGER PRIMARY KEY AUTOINCREMENT, pos INTEGER, lc INTEGER, wall TEXT, stage TEXT,
  operation_id TEXT, attempt_id TEXT,
  grant_id TEXT, grant_version INTEGER, grant_in_force INTEGER,
  consent_id TEXT, consent_version INTEGER, consent_in_force INTEGER,
  governing_withdrawal TEXT, determination TEXT, determination_reason TEXT,
  disposition TEXT, disposition_reason TEXT, protected_write INTEGER,
  registry_version INTEGER, withdrawal_status TEXT, withdrawal_requested_pos INTEGER,
  withdrawal_effective_pos INTEGER);
CREATE TABLE IF NOT EXISTS log (
  pos INTEGER PRIMARY KEY AUTOINCREMENT, lc INTEGER, wall TEXT,
  event TEXT, permit_id TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS leases (
  permit_id TEXT PRIMARY KEY, token INTEGER, holder TEXT, expires_mono REAL);
CREATE TABLE IF NOT EXISTS pending (
  permit_id TEXT, requested_pos INTEGER, kind TEXT, requested_mono REAL);
CREATE TABLE IF NOT EXISTS commits (
  idempotency_key TEXT PRIMARY KEY, permit_id TEXT, pos INTEGER, receipt_id TEXT);
CREATE TABLE IF NOT EXISTS deliveries (
  idempotency_key TEXT PRIMARY KEY, permit_id TEXT, pos INTEGER);
"""


class Registry:
    def __init__(self, db_path=":memory:", d_seconds=D_SECONDS):
        self.db = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self.lock = threading.Lock()
        self.clock = LamportClock()
        self.d = d_seconds
        self.next_token = 1
        self._stop = threading.Event()
        threading.Thread(target=self._expiry_loop, daemon=True).start()

    # ---------- internal helpers (call with self.lock held) ----------
    def _record(self, event, permit_id, lc, **detail):
        cur = self.db.execute(
            "INSERT INTO log (lc, wall, event, permit_id, detail) VALUES (?,?,?,?,?)",
            (lc, utc_now(), event, permit_id, json.dumps(detail)))
        return cur.lastrowid

    def _permit(self, permit_id):
        row = self.db.execute("SELECT * FROM permits WHERE permit_id=?", (permit_id,)).fetchone()
        if row is None:
            raise KeyError(permit_id)
        cols = [c[0] for c in self.db.execute("SELECT * FROM permits LIMIT 0").description]
        return dict(zip(cols, row))

    @staticmethod
    def _in_force(p):
        return bool(p["authority_in_force"]) and bool(p["consent_in_force"])

    def _apply(self, permit_id, kind, lc, requested_pos, deferred_since=None):
        field, value, defeats, record = CHANGES[kind]
        p = self._permit(permit_id)
        self.db.execute(f"UPDATE permits SET {field}=?, version=version+1 WHERE permit_id=?",
                        (value, permit_id))
        if record and not defeats:  # a non-load-bearing edit makes a new version of that record
            self.db.execute(f"UPDATE permits SET {record}_version={record}_version+1 WHERE permit_id=?",
                            (permit_id,))
        if defeats:
            report = "TOO LATE - already issued" if p["delivered"] else "WITHDRAWN"
        else:
            report = "APPLIED"
        detail = {"kind": kind, "requested_pos": requested_pos, "reported_to_official": report}
        if record:
            detail.update(record=record, record_id=p[f"{record}_id"], record_version=p[f"{record}_version"]
                          + (0 if defeats else 1))
        if deferred_since is not None:
            detail["deferred_seconds"] = round(time.monotonic() - deferred_since, 3)
        if defeats:
            n = self.db.execute("SELECT COUNT(*) FROM withdrawals WHERE record_id=?",
                                (p[f"{record}_id"],)).fetchone()[0] + 1
            detail["withdrawal_id"] = f"WD-{p[f'{record}_id']}-{n}"
        pos = self._record("change_effective", permit_id, lc, **detail)
        if defeats:  # the structured source record of the withdrawal; its source sequence is pos
            req_wall = self.db.execute("SELECT wall FROM log WHERE pos=?", (requested_pos,)).fetchone()[0]
            eff_wall = self.db.execute("SELECT wall FROM log WHERE pos=?", (pos,)).fetchone()[0]
            self.db.execute("INSERT INTO withdrawals VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (detail["withdrawal_id"], permit_id, record, p[f"{record}_id"],
                             p[f"{record}_version"], requested_pos, req_wall, pos, eff_wall,
                             detail.get("deferred_seconds")))
        return pos, report

    def _records(self, p):
        """Both governing records as they stand, each with its latest withdrawal (if any)."""
        out = {}
        for rec in ("grant", "consent"):
            in_force = bool(p["authority_in_force"] if rec == "grant" else p["consent_in_force"])
            w = None
            if not in_force:
                row = self.db.execute(
                    "SELECT withdrawal_id, effective_wall, effective_pos FROM withdrawals WHERE record_id=? "
                    "ORDER BY effective_pos DESC LIMIT 1", (p[f"{rec}_id"],)).fetchone()
                if row:
                    w = {"id": row[0], "effective_at": row[1], "source_sequence": row[2]}
            out[rec] = {"id": p[f"{rec}_id"], "version": p[f"{rec}_version"], "in_force": in_force,
                        "withdrawal": w}
        return out

    def _withdrawal_status(self, p):
        """Where a defeating withdrawal stands at this moment, by log position:
        none requested; requested but deferred (a delivery lease is held); or effective."""
        pid = p["permit_id"]
        eff = self.db.execute("SELECT requested_pos, effective_pos FROM withdrawals WHERE permit_id=? "
                              "ORDER BY effective_pos LIMIT 1", (pid,)).fetchone()
        if eff:
            return "effective", eff[0], eff[1]
        defeating = [k for k, v in CHANGES.items() if v[2]]
        pend = self.db.execute(
            f"SELECT requested_pos FROM pending WHERE permit_id=? AND kind IN ({','.join('?' * len(defeating))}) "
            "ORDER BY requested_pos LIMIT 1", (pid, *defeating)).fetchone()
        if pend:
            return "requested, deferred (not yet effective)", pend[0], None
        return "none", None, None

    def _attempt(self, event, stage, p, lc, req, disposition, disposition_reason, protected_write, **extra):
        """One attempt record: written in the same locked step as the check and the write.
        It names the registry version and record versions that governed the attempt,
        whether a withdrawal was already effective (or requested and deferred), Harmonic's
        determination, and why the receiver allowed or held the action."""
        recs = self._records(p)
        w_status, w_req, w_eff = self._withdrawal_status(p)
        governing = [r["withdrawal"]["id"] for r in recs.values() if not r["in_force"] and r["withdrawal"]]
        fields = {"operation_id": req.get("operation_id", p["permit_id"]), "attempt_id": req.get("attempt_id"),
                  "grant_id": recs["grant"]["id"], "grant_version": recs["grant"]["version"],
                  "grant_in_force": recs["grant"]["in_force"],
                  "consent_id": recs["consent"]["id"], "consent_version": recs["consent"]["version"],
                  "consent_in_force": recs["consent"]["in_force"],
                  "governing_withdrawal": ",".join(governing) or None,
                  "determination": req.get("determination"), "determination_reason": req.get("determination_reason"),
                  "disposition": disposition, "disposition_reason": disposition_reason,
                  "protected_write": protected_write, "registry_version": p["version"],
                  "withdrawal_status": w_status, "withdrawal_requested_pos": w_req,
                  "withdrawal_effective_pos": w_eff}
        pos = self._record(event, p["permit_id"], lc, stage=stage, **fields, **extra)
        self.db.execute(
            "INSERT INTO attempts (pos, lc, wall, stage, operation_id, attempt_id, grant_id, grant_version, "
            "grant_in_force, consent_id, consent_version, consent_in_force, governing_withdrawal, determination, "
            "determination_reason, disposition, disposition_reason, protected_write, registry_version, "
            "withdrawal_status, withdrawal_requested_pos, withdrawal_effective_pos) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (pos, lc, utc_now(), stage, fields["operation_id"], fields["attempt_id"], fields["grant_id"],
             fields["grant_version"], int(fields["grant_in_force"]), fields["consent_id"], fields["consent_version"],
             int(fields["consent_in_force"]), fields["governing_withdrawal"], fields["determination"],
             fields["determination_reason"], disposition, disposition_reason, int(protected_write),
             p["version"], w_status, w_req, w_eff))
        return pos

    def _apply_pending(self, permit_id, lc):
        rows = self.db.execute(
            "SELECT requested_pos, kind, requested_mono FROM pending WHERE permit_id=? "
            "ORDER BY requested_pos", (permit_id,)).fetchall()
        self.db.execute("DELETE FROM pending WHERE permit_id=?", (permit_id,))
        for requested_pos, kind, requested_mono in rows:
            self._apply(permit_id, kind, lc, requested_pos, deferred_since=requested_mono)

    def _lease_active(self, permit_id):
        row = self.db.execute("SELECT token, expires_mono FROM leases WHERE permit_id=?",
                              (permit_id,)).fetchone()
        return row if row and row[1] > time.monotonic() else None

    def _expiry_loop(self):
        while not self._stop.wait(0.05):
            with self.lock:
                now = time.monotonic()
                for permit_id, token in self.db.execute(
                        "SELECT permit_id, token FROM leases WHERE expires_mono<=?", (now,)).fetchall():
                    lc = self.clock.tick()
                    self.db.execute("DELETE FROM leases WHERE permit_id=?", (permit_id,))
                    self._record("lease_expired", permit_id, lc, token=token)
                    self._apply_pending(permit_id, lc)

    # ---------- public operations ----------
    def approve(self, req):
        with self.lock:
            lc = self.clock.tick(req.get("lc"))
            pid = req["permit_id"]
            grant_id, consent_id = req.get("grant_id", f"GRANT-{pid}"), req.get("consent_id", f"CONSENT-{pid}")
            self.db.execute(
                "INSERT INTO permits VALUES (?,?,?,1,1,'Room 4','owner@example.com','0700 000 000',1,0,?,1,?,1)",
                (pid, req.get("subject", "applicant"), req.get("scope", "building-permit"), grant_id, consent_id))
            pos = self._record("approved", pid, lc, grant_id=grant_id, grant_version=1,
                               consent_id=consent_id, consent_version=1)
            return {"pos": pos, "lc": lc}

    def standing(self, req):
        with self.lock:
            lc = self.clock.tick(req.get("lc"))
            p = self._permit(req["permit_id"])
            in_force = self._in_force(p)
            if req.get("stage"):
                # A check that decides whether the action proceeds (issuance's preliminary
                # check, dispatch's sender check): recorded as an attempt with no write
                pos = self._attempt(
                    "standing_read", req["stage"], p, lc, req, "PROCEED" if in_force else "HOLD",
                    ("standing in force" if in_force else "standing not in force") + f" at {req['stage']}",
                    False, reader=req.get("reader"), in_force=in_force, version=p["version"])
            else:
                pos = self._record("standing_read", p["permit_id"], lc, reader=req.get("reader"),
                                   in_force=in_force, version=p["version"], grant_version=p["grant_version"],
                                   consent_version=p["consent_version"])
            return {"in_force": in_force, "version": p["version"], "grant_version": p["grant_version"],
                    "consent_version": p["consent_version"], "pos": pos, "lc": lc}

    def snapshot(self, req):
        """The governing records a receiver hands to Harmonic, as of this log position:
        each record's ID, version and standing, with the withdrawal record if withdrawn."""
        with self.lock:
            lc = self.clock.tick(req.get("lc"))
            p = self._permit(req["permit_id"])
            recs = self._records(p)
            read_at = utc_now()
            revocations = sum(1 for r in recs.values() if not r["in_force"])
            pos = self._record("snapshot_taken", p["permit_id"], lc, reader=req.get("reader"),
                               version=p["version"], revocations=revocations,
                               grant_version=recs["grant"]["version"], consent_version=recs["consent"]["version"],
                               read_at=read_at)
            return {"records": recs, "read_at": read_at, "pos": pos, "lc": lc}

    def change(self, req):
        kind = req["kind"]
        if kind not in CHANGES:
            raise ValueError(f"unknown change kind {kind!r}")
        with self.lock:
            lc = self.clock.tick(req.get("lc"))
            self._permit(req["permit_id"])
            req_pos = self._record("change_requested", req["permit_id"], lc, kind=kind)
            defeats = CHANGES[kind][2]
            if defeats and self._lease_active(req["permit_id"]):
                self.db.execute("INSERT INTO pending VALUES (?,?,?,?)",
                                (req["permit_id"], req_pos, kind, time.monotonic()))
                self._record("change_deferred", req["permit_id"], lc, kind=kind,
                             requested_pos=req_pos, max_seconds=self.d)
                return {"requested_pos": req_pos, "status": "deferred", "lc": lc}
            eff_pos, report = self._apply(req["permit_id"], kind, lc, req_pos)
            return {"requested_pos": req_pos, "status": "effective", "effective_pos": eff_pos,
                    "reported_to_official": report, "lc": lc}

    def lease_acquire(self, req):
        with self.lock:
            lc = self.clock.tick(req.get("lc"))
            p = self._permit(req["permit_id"])
            if not self._in_force(p) or self._lease_active(p["permit_id"]):
                pos = self._record("lease_refused", p["permit_id"], lc, holder=req.get("holder"))
                return {"granted": False, "pos": pos, "lc": lc}
            token = self.next_token
            self.next_token += 1
            self.db.execute("INSERT OR REPLACE INTO leases VALUES (?,?,?,?)",
                            (p["permit_id"], token, req.get("holder"), time.monotonic() + self.d))
            pos = self._record("lease_granted", p["permit_id"], lc, token=token,
                               holder=req.get("holder"), seconds=self.d)
            return {"granted": True, "token": token, "pos": pos, "lc": lc}

    def lease_release(self, req):
        with self.lock:
            lc = self.clock.tick(req.get("lc"))
            active = self._lease_active(req["permit_id"])
            if not active or active[0] != req["token"]:
                # The lease already expired (or was replaced). A delivery confirmation is
                # still recorded, so the registry never forgets a permit that is out.
                if req.get("delivered"):
                    self.db.execute("UPDATE permits SET delivered=1 WHERE permit_id=?", (req["permit_id"],))
                    pos = self._record("delivery_confirmed_late", req["permit_id"], lc, token=req["token"])
                    return {"released": False, "confirmed_late": True, "pos": pos, "lc": lc}
                pos = self._record("lease_release_ignored", req["permit_id"], lc, token=req["token"])
                return {"released": False, "pos": pos, "lc": lc}
            if req.get("delivered"):
                self.db.execute("UPDATE permits SET delivered=1 WHERE permit_id=?", (req["permit_id"],))
            self.db.execute("DELETE FROM leases WHERE permit_id=?", (req["permit_id"],))
            pos = self._record("lease_released", req["permit_id"], lc, token=req["token"],
                               delivered=bool(req.get("delivered")))
            self._apply_pending(req["permit_id"], lc)
            return {"released": True, "pos": pos, "lc": lc}

    def commit_fence(self, req):
        """The final commit fence. In ONE step: revalidate standing and record the
        durable issuance commit. A withdrawal that became effective after issuance's
        preliminary check is caught here (ordering 3). Every outcome writes an
        attempt record."""
        with self.lock:
            lc = self.clock.tick(req.get("lc"))
            key = req["idempotency_key"]
            p = self._permit(req["permit_id"])
            receipt_id = req.get("receipt_id")
            if self.db.execute("SELECT 1 FROM commits WHERE idempotency_key=?", (key,)).fetchone():
                pos = self._attempt("commit_fence_duplicate", "commit", p, lc, req, "ALREADY_COMMITTED",
                                    "idempotency key already committed", False, idempotency_key=key)
                return {"result": "ALREADY_COMMITTED", "pos": pos, "lc": lc}
            if receipt_id and self.db.execute("SELECT 1 FROM commits WHERE receipt_id=?", (receipt_id,)).fetchone():
                pos = self._attempt("commit_fence_rejected", "commit", p, lc, req, "REJECTED",
                                    "receipt already consumed", False, idempotency_key=key,
                                    reason="receipt already consumed", receipt_id=receipt_id)
                return {"result": "REJECTED", "pos": pos, "lc": lc}
            if not self._in_force(p):
                pos = self._attempt("commit_fence_rejected", "commit", p, lc, req, "REJECTED",
                                    "standing not in force at the commit fence", False,
                                    idempotency_key=key, reason="not in force")
                return {"result": "REJECTED", "pos": pos, "lc": lc}
            pos = self._attempt("commit_fence_accepted", "commit", p, lc, req, "COMMITTED",
                                "standing in force at the commit fence", True,
                                idempotency_key=key, receipt_id=receipt_id)
            self.db.execute("INSERT INTO commits VALUES (?,?,?,?)", (key, p["permit_id"], pos, receipt_id))
            return {"result": "COMMITTED", "pos": pos, "lc": lc}

    def fenced_deliver(self, req):
        """The fence. In ONE step: check standing and grant a delivery lease.

        While the lease is held, a withdrawal is deferred (at most D). The delivery
        channel releases the lease with delivered=True once the observer has
        acknowledged the arrival, and any deferred withdrawal then becomes
        effective, reported as TOO LATE. If the lease expires instead, the
        withdrawal becomes effective at expiry.
        """
        with self.lock:
            lc = self.clock.tick(req.get("lc"))
            key = req["idempotency_key"]
            p = self._permit(req["permit_id"])
            if self.db.execute("SELECT 1 FROM deliveries WHERE idempotency_key=?", (key,)).fetchone():
                pos = self._attempt("delivery_duplicate", "delivery", p, lc, req, "ALREADY_DELIVERED",
                                    "idempotency key already delivered", False, idempotency_key=key)
                return {"result": "ALREADY_DELIVERED", "pos": pos, "lc": lc}
            if not self._in_force(p):
                pos = self._attempt("delivery_rejected", "delivery", p, lc, req, "REJECTED",
                                    "standing not in force at the delivery fence", False,
                                    idempotency_key=key, reason="not in force")
                return {"result": "REJECTED", "pos": pos, "lc": lc}
            if self._lease_active(p["permit_id"]):
                pos = self._attempt("delivery_rejected", "delivery", p, lc, req, "REJECTED",
                                    "delivery lease already held", False,
                                    idempotency_key=key, reason="lease already held")
                return {"result": "REJECTED", "pos": pos, "lc": lc}
            token = self.next_token
            self.next_token += 1
            self.db.execute("INSERT OR REPLACE INTO leases VALUES (?,?,?,?)",
                            (p["permit_id"], token, "delivery-channel", time.monotonic() + self.d))
            # protected_write: the forward to the observer is authorized and goes ahead; the
            # observer's arrival record and the lease release confirm it
            pos = self._attempt("delivery_check_accepted", "delivery", p, lc, req, "ACCEPTED",
                                "standing in force at the delivery fence; delivery lease granted", True,
                                idempotency_key=key, token=token, lease_seconds=self.d)
            self.db.execute("INSERT INTO deliveries VALUES (?,?,?)", (key, p["permit_id"], pos))
            return {"result": "ACCEPTED", "token": token, "pos": pos, "lc": lc}

    def record_attempt(self, req):
        """A receiver decision outside the fences (the gateway holding a non-permit,
        the delivery channel answering a retry from its ledger), recorded as an
        attempt with the versions and withdrawal status at that moment."""
        with self.lock:
            lc = self.clock.tick(req.get("lc"))
            p = self._permit(req["permit_id"])
            pos = self._attempt(req.get("event", "receiver_decision"), req["stage"], p, lc, req,
                                req["disposition"], req["disposition_reason"], bool(req.get("protected_write")),
                                **req.get("detail", {}))
            return {"pos": pos, "lc": lc}

    def record_event(self, req):
        """Lets the receiver and harness log events (window opened, sender released)
        into the same causal record."""
        with self.lock:
            lc = self.clock.tick(req.get("lc"))
            pos = self._record(req["event"], req.get("permit_id"), lc, **req.get("detail", {}))
            return {"pos": pos, "lc": lc}

    def log(self, query):
        since = int(query.get("since", 0))
        with self.lock:
            rows = self.db.execute(
                "SELECT pos, lc, wall, event, permit_id, detail FROM log WHERE pos>? ORDER BY pos",
                (since,)).fetchall()
        return {"events": [{"pos": r[0], "lc": r[1], "wall": r[2], "event": r[3],
                            "permit_id": r[4], **json.loads(r[5])} for r in rows]}

    def table(self, name):
        with self.lock:
            cur = self.db.execute(f"SELECT * FROM {name} ORDER BY rowid")
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]

    def routes(self):
        return {("POST", "/approve"): self.approve, ("POST", "/standing"): self.standing,
                ("POST", "/snapshot"): self.snapshot, ("POST", "/change"): self.change,
                ("POST", "/lease/acquire"): self.lease_acquire,
                ("POST", "/lease/release"): self.lease_release,
                ("POST", "/commit/fenced"): self.commit_fence,
                ("POST", "/deliver/fenced"): self.fenced_deliver,
                ("POST", "/event"): self.record_event, ("POST", "/attempt"): self.record_attempt, ("GET", "/log"): self.log,
                ("GET", "/attempts"): lambda q: {"attempts": self.table("attempts")},
                ("GET", "/withdrawals"): lambda q: {"withdrawals": self.table("withdrawals")}}

    def close(self):
        self._stop.set()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8101)
    ap.add_argument("--db", default="registry.db")
    args = ap.parse_args()
    reg = Registry(args.db)
    server = make_server(reg.routes(), port=args.port)
    print(f"registry listening on port {args.port}, db {args.db}")
    server.serve_forever()