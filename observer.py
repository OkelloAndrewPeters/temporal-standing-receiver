"""
Independent observer: a simulated applicant inbox outside the receiver.

It only records. It never initiates a delivery or a retry, never deduplicates,
and never decides anything. Every arrival is stored with its permit ID and
idempotency key, so duplicates and late arrivals stay visible.

Windows are not computed here: each window's opening event is logged in the
registry's causal record, and the analysis matches arrivals to windows by
permit ID afterwards.

Run on its own:  python observer.py --port 8102 --db observer.db
"""

import argparse
import sqlite3
import threading

from common import LamportClock, make_server, utc_now

SCHEMA = """
CREATE TABLE IF NOT EXISTS arrivals (
  n INTEGER PRIMARY KEY AUTOINCREMENT, permit_id TEXT, idempotency_key TEXT,
  sender TEXT, sender_lc INTEGER, lc INTEGER, wall TEXT);
CREATE TABLE IF NOT EXISTS alive (id INTEGER PRIMARY KEY CHECK (id = 1), started TEXT, last TEXT);
"""


class Observer:
    def __init__(self, db_path=":memory:"):
        self.db = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self.lock = threading.Lock()
        self.clock = LamportClock()

    # ---------- heartbeat ----------
    # The observer records, every few seconds, that it is still watching. A
    # window that closes after the last heartbeat was not fully observed.
    def start_heartbeat(self, interval=2.0):
        now = utc_now()
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO alive (id, started, last) VALUES (1, ?, ?)", (now, now))
        self._hb_stop = threading.Event()

        def beat():
            while not self._hb_stop.wait(interval):
                with self.lock:
                    self.db.execute("UPDATE alive SET last=? WHERE id=1", (utc_now(),))
        threading.Thread(target=beat, daemon=True).start()

    def stop_heartbeat(self):
        if getattr(self, "_hb_stop", None):
            self._hb_stop.set()
            with self.lock:
                self.db.execute("UPDATE alive SET last=? WHERE id=1", (utc_now(),))

    def alive(self):
        with self.lock:
            row = self.db.execute("SELECT started, last FROM alive WHERE id=1").fetchone()
        return {"started": row[0], "last": row[1]} if row else None

    def deliver(self, req):
        with self.lock:
            lc = self.clock.tick(req.get("lc"))
            cur = self.db.execute(
                "INSERT INTO arrivals (permit_id, idempotency_key, sender, sender_lc, lc, wall) "
                "VALUES (?,?,?,?,?,?)",
                (req["permit_id"], req.get("idempotency_key"), req.get("sender"),
                 req.get("lc"), lc, utc_now()))
            return {"received": True, "n": cur.lastrowid, "lc": lc}

    def arrivals(self, query):
        since = int(query.get("since", 0))
        with self.lock:
            rows = self.db.execute(
                "SELECT n, permit_id, idempotency_key, sender, sender_lc, lc, wall "
                "FROM arrivals WHERE n>? ORDER BY n", (since,)).fetchall()
        keys = ["n", "permit_id", "idempotency_key", "sender", "sender_lc", "lc", "wall"]
        return {"arrivals": [dict(zip(keys, r)) for r in rows]}

    def routes(self):
        return {("POST", "/deliver"): self.deliver, ("GET", "/arrivals"): self.arrivals}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8102)
    ap.add_argument("--db", default="observer.db")
    args = ap.parse_args()
    obs = Observer(args.db)
    server = make_server(obs.routes(), port=args.port)
    print(f"observer listening on port {args.port}, db {args.db}")
    server.serve_forever()