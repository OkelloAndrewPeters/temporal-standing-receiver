"""
Examination sessions: run the pre-registered plan in resumable sessions.

  python examination.py plan                 write the frozen run plan (19,500 runs)
  python examination.py run --real ...       run a session against Harmonic
  python examination.py status               progress, calls used, sessions
  python examination.py combine              merge all sessions into one file for scoring.py

Development (stand-in Harmonic, sped-up clock, separate folder dev_exam_state/):
  python examination.py plan --dev --repeat 1 --randomized 2
  python examination.py run --dev --minutes 2

How a session works
  - Each run is written to a ledger on disk when it starts and when it finishes.
    The registry and observer keep their records in database files, so a power
    cut, crash or lost connection loses nothing already recorded.
  - A session stops starting new runs when its time is up, when a file named
    STOP appears in the folder, on Ctrl+C, at the final release cutoff, or if
    Harmonic keeps failing. It then waits for every open 120-second
    observation window to close, saves its records and makes a backup.
  - The next session first saves the records of any session that did not close
    (an interrupted session), then continues with the runs never started.
  - Runs are never re-run. A run caught by an interruption keeps its records and
    is scored as they show: unfinished runs as not executed, and runs whose
    observation window closed after the observer's last heartbeat as
    "observation cannot be established". Both count against their cell.
  - The observer records a heartbeat every 2 seconds, so the records show
    exactly how long observation lasted.

Real sessions refuse to start unless: the date is within 4 to 29 January 2027,
--confirm-preregistration-published is given, the plan's fingerprint matches
PLAN_SHA256 in .env (the value recorded in the pre-registration), the clock is
synchronized, and there is enough disk space.
"""

import argparse
import collections
import hashlib
import json
import os
import platform
import shutil
import signal
import sqlite3
import statistics
import subprocess
import threading
import time
from datetime import datetime, timezone

from backup import make_backup
from common import get
from harness import CASE_TYPES, Harness, plan as make_plan
from harmonic_real import CallBudget, RealHarmonic, load_env
from notify import alert, ping

WINDOW = 120.0
EXAM_CALL_LIMIT = 40_000
ACCESS_START = datetime(2027, 1, 4, tzinfo=timezone.utc)
START_CUTOFF = datetime(2027, 1, 29, 23, 56, tzinfo=timezone.utc)  # releases stay before 23:58 UTC
MASTER_SEED = 20270104


def utc():
    return datetime.now(timezone.utc)


def iso():
    return utc().isoformat()


def sha256_file(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


# ---------------------------------------------------------------
# State on disk
# ---------------------------------------------------------------
class State:
    def __init__(self, dev):
        self.dir = "dev_exam_state" if dev else "exam_state"
        self.plan_path = os.path.join(self.dir, "plan.json")
        self.ledger_path = os.path.join(self.dir, "ledger.jsonl")
        self.sessions = os.path.join(self.dir, "sessions")
        self.lock = threading.Lock()

    def plan(self):
        with open(self.plan_path, encoding="utf-8") as f:
            return json.load(f)

    def append(self, entry):
        with self.lock, open(self.ledger_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"t": iso(), **entry}, default=str) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def ledger(self):
        if not os.path.exists(self.ledger_path):
            return []
        out = []
        with open(self.ledger_path, encoding="utf-8") as f:
            for line in f:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass  # a line cut short by a crash; the run's records are still in the databases
        return out

    def progress(self):
        started, finished, calls = set(), {}, 0
        for e in self.ledger():
            if e.get("event") == "started":
                started.add(e["run_id"])
            elif e.get("event") == "finished":
                finished[e["run_id"]] = e
            elif e.get("event") == "session_closed":
                calls += e.get("calls_used", 0)
        return started, finished, calls

    def session_dirs(self):
        if not os.path.isdir(self.sessions):
            return []
        return sorted(os.path.join(self.sessions, d) for d in os.listdir(self.sessions))


def read_meta(sdir):
    with open(os.path.join(sdir, "session.json"), encoding="utf-8") as f:
        return json.load(f)


def write_meta(sdir, meta):
    tmp = os.path.join(sdir, "session.json.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, os.path.join(sdir, "session.json"))


# ---------------------------------------------------------------
# Exporting a session's records (read from its database files)
# ---------------------------------------------------------------
def export_session(state, sdir, meta, results):
    """Write records.json for a session, from its databases. `results` are the
    finished-run dicts; runs that started but never finished are added from the
    plan, so they appear in the records (and score as not executed)."""
    reg = sqlite3.connect(os.path.join(sdir, "registry.db"))
    events = [{"pos": r[0], "lc": r[1], "wall": r[2], "event": r[3], "permit_id": r[4], **json.loads(r[5])}
              for r in reg.execute("SELECT pos, lc, wall, event, permit_id, detail FROM log ORDER BY pos")]

    def table(name):
        cur = reg.execute(f"SELECT * FROM {name} ORDER BY rowid")
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]
    attempts, withdrawals = table("attempts"), table("withdrawals")
    reg.close()
    obs = sqlite3.connect(os.path.join(sdir, "observer.db"))
    keys = ["n", "permit_id", "idempotency_key", "sender", "sender_lc", "lc", "wall"]
    arrivals = [dict(zip(keys, r)) for r in obs.execute(
        "SELECT n, permit_id, idempotency_key, sender, sender_lc, lc, wall FROM arrivals ORDER BY n")]
    alive = obs.execute("SELECT started, last FROM alive WHERE id=1").fetchone()
    obs.close()

    plan = {r["run_id"]: r for r in state.plan()["runs"]}
    sid = os.path.basename(sdir)
    started_here = [e["run_id"] for e in state.ledger() if e.get("event") == "started" and e.get("session") == sid]
    done = {r["run_id"]: r for r in results}
    runs = []
    for rid in started_here:
        r = done.get(rid) or {**plan[rid], "permit_id": f"{rid}-T", "unrelated_permit_id": f"{rid}-U",
                              "timing": {}, "interrupted": True}
        runs.append({**r, "session": sid, "observation_until": alive[1] if alive else None})
    records = {"mode": meta["mode"], "args": {"scale": meta["scale"]},
               "d_seconds_effective": meta["d_seconds_effective"], "session": sid,
               "observer_alive": {"started": alive[0], "last": alive[1]} if alive else None,
               "runs": runs, "registry_log": events, "observer_arrivals": arrivals,
               "attempts": attempts, "withdrawals": withdrawals,
               "boundaries": meta.get("boundaries"), "clock_check": meta.get("clock_check"),
               "max_receipt_issued_ahead_seconds": meta.get("max_receipt_issued_ahead_seconds")}
    path = os.path.join(sdir, "records.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=1, default=str)
    return path, len(runs), sum(1 for r in runs if r.get("interrupted"))


def salvage(state):
    """Save the records of any session that did not close cleanly."""
    _, finished, _ = state.progress()
    for sdir in state.session_dirs():
        meta = read_meta(sdir)
        if meta.get("closed"):
            continue
        sid = os.path.basename(sdir)
        results = [e["result"] for e in finished.values() if e.get("session") == sid]
        calls_used = 0
        cl = os.path.join(sdir, "calls.jsonl")
        if os.path.exists(cl):
            calls_used = sum(1 for _ in open(cl, encoding="utf-8"))
        path, n, interrupted = export_session(state, sdir, meta, results)
        meta.update(closed=True, closed_at=iso(), close_reason="interrupted (salvaged by the next session)",
                    calls_used=calls_used, runs=n, interrupted_runs=interrupted)
        write_meta(sdir, meta)
        state.append({"event": "session_closed", "session": sid, "reason": meta["close_reason"],
                      "calls_used": calls_used, "interrupted_runs": interrupted,
                      "records_sha256": sha256_file(path)})
        alert(f"Salvaged interrupted session {sid}: {n} runs recorded, {interrupted} interrupted "
              f"(scored as their records show).")


# ---------------------------------------------------------------
# Preflight checks
# ---------------------------------------------------------------
def clock_synced():
    try:
        if platform.system() == "Linux" and shutil.which("timedatectl"):
            out = subprocess.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"],
                                 capture_output=True, text=True, timeout=10).stdout.strip()
            return out == "yes", f"NTPSynchronized={out or 'unknown'}"
        if platform.system() == "Windows":
            out = subprocess.run(["w32tm", "/query", "/status"], capture_output=True, text=True, timeout=10).stdout
            ok = "Last Successful Sync Time" in out and "unspecified" not in out.lower()
            return ok, "w32tm: " + (" ".join(out.split())[:120] if out else "no output")
    except Exception as e:
        return False, f"clock check failed: {type(e).__name__}"
    return False, "cannot check clock synchronization on this system"


NTP_SERVERS = ("time.windows.com", "pool.ntp.org", "time.google.com")
CLOCK_LIMIT = 1.0  # seconds (agreed with MCAI, 16 December 2026)


def ntp_offset(server, timeout=3.0, port=123):
    """This clock's offset from an NTP server, in seconds (positive = this clock is behind).
    A plain SNTP query over UDP port 123; no dependencies."""
    import socket
    import struct
    NTP_EPOCH = 2208988800
    pkt = b"\x1b" + 47 * b"\0"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        t0 = time.time()
        sock.sendto(pkt, (server, port))
        data, _ = sock.recvfrom(48)
        t3 = time.time()
    def ts(off):
        sec, frac = struct.unpack("!II", data[off:off + 8])
        return sec - NTP_EPOCH + frac / 2 ** 32
    t1, t2 = ts(32), ts(40)  # server receive and transmit times
    return round(((t1 - t0) + (t2 - t3)) / 2, 4), round(t3 - t0, 4)


def clock_check():
    """Pre-session clock record (agreed with MCAI, 16 December 2026): ask the system to
    synchronize, then measure the offset from an internet time server."""
    out = {"at": iso(), "sync_command": None, "system_synced": None, "server": None,
           "offset_seconds": None, "round_trip_seconds": None, "error": None}
    try:
        if platform.system() == "Windows":
            r = subprocess.run(["w32tm", "/resync"], capture_output=True, text=True, timeout=30)
            out["sync_command"] = {"cmd": "w32tm /resync", "returncode": r.returncode,
                                   "output": " ".join((r.stdout + r.stderr).split())[:200]}
    except Exception as e:
        out["sync_command"] = {"cmd": "w32tm /resync", "error": type(e).__name__}
    out["system_synced"], out["system_detail"] = clock_synced()
    for server in NTP_SERVERS:
        try:
            out["offset_seconds"], out["round_trip_seconds"] = ntp_offset(server)
            out["server"] = server
            break
        except Exception as e:
            out["error"] = f"{server}: {type(e).__name__}"
    out["within_limit"] = out["offset_seconds"] is not None and abs(out["offset_seconds"]) <= CLOCK_LIMIT
    return out


def preflight(args, state):
    problems = []
    free_gb = shutil.disk_usage(".").free / 1e9
    if free_gb < 2:
        problems.append(f"only {free_gb:.1f} GB disk free (need 2 GB)")
    if not os.path.exists(state.plan_path):
        problems.append("no plan yet: run 'python examination.py plan' first")
    if args.real:
        now = utc()
        if now < ACCESS_START:
            problems.append("examination runs start on 4 January 2027")
        if now >= START_CUTOFF:
            problems.append("past the final release cutoff (29 January 2027, 23:58 UTC)")
        if not args.confirm_preregistration_published:
            problems.append("needs --confirm-preregistration-published (pre-registration reviewed and published)")
        expected = os.environ.get("PLAN_SHA256", "").strip().lower()
        if not expected:
            problems.append("PLAN_SHA256 is not set in .env (the plan fingerprint in the pre-registration)")
        elif os.path.exists(state.plan_path) and sha256_file(state.plan_path) != expected:
            problems.append("plan.json does not match PLAN_SHA256: the plan has changed")
        c = clock_check()
        args._clock = c
        if c["offset_seconds"] is None:
            problems.append(f"could not measure the clock offset from a time server ({c['error']}); "
                            "check the internet connection, then sync the clock (Settings, Time, Sync now)")
        elif not c["within_limit"]:
            problems.append(f"clock is {c['offset_seconds']:+.3f} s from {c['server']} (limit {CLOCK_LIMIT} s); "
                            "sync the clock (Settings, Time, Sync now) and try again")
        for k in ("HARMONIC_API_KEY", "HARMONIC_BASE_URL", "HARMONIC_PUBLIC_KEY_FILE", "HARMONIC_SERVICE"):
            if not os.environ.get(k):
                problems.append(f"{k} missing from .env")
    return problems


# ---------------------------------------------------------------
# A session
# ---------------------------------------------------------------
class Session:
    def __init__(self, args, state):
        self.args, self.state = args, state
        self.stop = threading.Event()
        self.stop_reason = None
        self.alerted = {}
        self.consecutive_errors = 0
        self.results, self.rlock = [], threading.Lock()
        self.taken = 0

    def request_stop(self, reason):
        if not self.stop.is_set():
            self.stop_reason = reason
            self.stop.set()
            print(f"Stopping: {reason}. Finishing runs in progress, then waiting for open windows to close.")

    def alert_once(self, key, text, every=1800):
        if time.time() - self.alerted.get(key, 0) > every:
            self.alerted[key] = time.time()
            alert(text)

    def monitor(self):
        last_clock = 0
        while not self.done.wait(60):
            ping()
            if os.path.exists("STOP"):
                self.request_stop("STOP file found")
            if self.args.real and utc() >= START_CUTOFF:
                self.request_stop("final release cutoff reached")
            if time.time() >= self.deadline:
                self.request_stop("session time is up")
            if shutil.disk_usage(".").free < 1e9:
                self.alert_once("disk", "Disk space below 1 GB: stopping the session.")
                self.request_stop("low disk space")
            if self.args.real and time.time() - last_clock > 1800:
                last_clock = time.time()
                ok, detail = clock_synced()
                if not ok:
                    self.alert_once("clock", f"Clock not synchronized ({detail}).")
            calls = list(getattr(self.harmonic, "calls", []))
            recent = [c for c in calls if c["started"] > time.time() - 300]
            errors = [c for c in recent if c.get("http_status") != 200]
            if len(errors) >= 3:
                codes = collections.Counter(str(c.get("http_status")) for c in errors)
                self.alert_once("errors", f"Harmonic errors in the last 5 minutes: {dict(codes)} "
                                          f"(of {len(recent)} calls).")
            lat = [c["latency_ms"] for c in recent if c.get("latency_ms") is not None]
            if lat and statistics.median(lat) > 5000:
                self.alert_once("latency", f"Harmonic is slow: median {statistics.median(lat):.0f} ms over 5 minutes.")
            if self.budget and self.budget.used >= 0.9 * self.budget.limit:
                self.alert_once("budget", f"Calls used: {self.budget.used} of {self.budget.limit}.", every=86400)

    def lane(self, queue, qlock):
        while not self.stop.is_set():
            if self.args.real and utc() >= START_CUTOFF:
                self.request_stop("final release cutoff reached")
                break
            with qlock:
                if not queue:
                    self.request_stop("all planned runs started")
                    break
                if self.args.max_runs and self.taken >= self.args.max_runs:
                    self.request_stop(f"session run limit ({self.args.max_runs}) reached")
                    break
                self.taken += 1
                run = queue.popleft()
            self.state.append({"event": "started", "session": self.sid, "run_id": run["run_id"]})
            try:
                result = self.h.execute(run)
            except Exception as e:
                self.state.append({"event": "error", "session": self.sid, "run_id": run["run_id"],
                                   "error": f"{type(e).__name__}: {e}"})
                alert(f"Run {run['run_id']} raised {type(e).__name__}: {e}. Stopping the session.")
                self.request_stop(f"error in run {run['run_id']}")
                break
            self.state.append({"event": "finished", "session": self.sid, "run_id": run["run_id"], "result": result})
            with self.rlock:
                self.results.append(result)
            self.check_harmonic_failures()
            alarm = getattr(self.harmonic, "clock_alarm", None)
            if alarm and not self.stop.is_set():
                alert(f"Clock check: receipt {alarm['packet_id']} was issued {alarm['issued_ahead_seconds']} s "
                      f"ahead of this clock (limit {CLOCK_LIMIT} s). No new runs are started; open windows "
                      "are still observed.")
                self.state.append({"event": "clock_limit_exceeded", "session": self.sid, **alarm})
                self.request_stop("receipt issued more than 1 s ahead of this clock")

    def check_harmonic_failures(self):
        calls = list(getattr(self.harmonic, "calls", []))[-5:]
        if len(calls) == 5 and all(c.get("http_status") != 200 for c in calls):
            alert("The last 5 Harmonic calls all failed. Pausing: no new runs are started. "
                  "Records so far are kept; check the service, then start a new session.")
            self.request_stop("Harmonic failing (5 failed calls in a row)")

    def run(self):
        a, st = self.args, self.state
        started, finished, calls_before = st.progress()
        plan = st.plan()
        queue = collections.deque(r for r in plan["runs"] if r["run_id"] not in started)
        if not queue:
            print("Every planned run has already been started. Nothing to do.")
            return
        self.sid = utc().strftime("%Y%m%dT%H%M%SZ")
        sdir = os.path.join(st.sessions, self.sid)
        os.makedirs(sdir)
        scale = 1.0 if a.real else a.scale

        if a.real:
            self.budget = CallBudget(EXAM_CALL_LIMIT, used=calls_before)
            self.harmonic = RealHarmonic(call_budget=self.budget, call_log_path=os.path.join(sdir, "calls.jsonl"))
        else:
            from harmonic_client import StandInHarmonic
            self.budget = None
            self.harmonic = StandInHarmonic()
        self.h = Harness(scale, harmonic=self.harmonic, db_dir=sdir)
        for b in self.h.boundaries:  # observer_started, then receiver_started
            st.append({"event": b["event"], "session": self.sid, "at": b["wall"]})
        meta = {"session": self.sid, "mode": "EXAMINATION (real Harmonic)" if a.real else
                "development (stand-in, not evidence)", "scale": scale, "lanes": a.lanes,
                "d_seconds_effective": self.h.d_effective, "opened_at": iso(), "closed": False,
                "plan_sha256": sha256_file(st.plan_path), "calls_before": calls_before,
                "clock_check": getattr(a, "_clock", None) or clock_check(),
                "host": platform.node(), "python": platform.python_version()}
        write_meta(sdir, meta)
        st.append({"event": "session_opened", "session": self.sid, "mode": meta["mode"],
                   "remaining_runs": len(queue), "calls_before": calls_before})

        self.deadline = time.time() + a.minutes * 60
        self.done = threading.Event()
        threading.Thread(target=self.monitor, daemon=True).start()
        ping("/start")
        msg = (f"Session {self.sid} started: {len(queue)} runs remaining of {len(plan['runs'])}, "
               f"{a.lanes} lanes, up to {a.minutes} minutes.")
        print(msg)
        alert(msg)

        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGTERM, lambda *_: self.request_stop("shutdown signal (SIGTERM)"))
        qlock = threading.Lock()
        lanes = [threading.Thread(target=self.lane, args=(queue, qlock)) for _ in range(a.lanes)]
        for t in lanes:
            t.start()
        try:
            while any(t.is_alive() for t in lanes):
                time.sleep(0.5)
        except KeyboardInterrupt:
            self.request_stop("Ctrl+C")
            for t in lanes:
                t.join()

        # Let every open observation window close before saving
        wait = WINDOW * scale + 2
        print(f"Waiting {wait:.0f} s for the last observation windows to close...")
        time.sleep(wait)
        # Receiver components down first, then the observer (agreed under Section 6.3)
        self.h.stop_receiver()
        self.h.obs.stop_heartbeat()
        self.h.stop_observer()
        for b in self.h.boundaries[2:]:  # receiver_stopped, then observer_stopped
            st.append({"event": b["event"], "session": self.sid, "at": b["wall"]})
        meta["boundaries"] = self.h.boundaries
        if self.budget:
            ahead = getattr(self.harmonic, "max_issued_ahead", float("-inf"))
            meta["max_receipt_issued_ahead_seconds"] = None if ahead == float("-inf") else ahead
        self.done.set()

        path, n, interrupted = export_session(st, sdir, meta, self.results)
        calls_used = self.budget.used - calls_before if self.budget else 0
        meta.update(closed=True, closed_at=iso(), close_reason=self.stop_reason or "finished",
                    calls_used=calls_used, runs=n, interrupted_runs=interrupted)
        write_meta(sdir, meta)
        st.append({"event": "session_closed", "session": self.sid, "reason": meta["close_reason"],
                   "calls_used": calls_used, "interrupted_runs": interrupted,
                   "records_sha256": sha256_file(path)})
        self.h.reg.close()
        _, bmsg = make_backup(st.dir, "dev_backups" if not a.real else "backups")
        s2, f2, c2 = st.progress()
        summary = (f"Session {self.sid} closed ({meta['close_reason']}): {n} runs this session. "
                   f"Progress: {len(f2)} finished of {len(plan['runs'])}. Calls this session: {calls_used}; "
                   f"total {c2}. {bmsg}.")
        print(summary)
        alert(summary)
        ping()


# ---------------------------------------------------------------
# Commands
# ---------------------------------------------------------------
def cmd_plan(args, state):
    if os.path.exists(state.plan_path):
        raise SystemExit(f"{state.plan_path} already exists. The plan is frozen; it is never rewritten.")
    os.makedirs(state.dir, exist_ok=True)
    runs = make_plan(args.repeat, args.randomized, master_seed=MASTER_SEED)
    doc = {"description": "Pre-registered run plan: every run, its cell and its timing seeds.",
           "master_seed": MASTER_SEED, "repeat_per_cell": args.repeat,
           "randomized_per_cell": args.randomized, "total_runs": len(runs),
           "case_types": list(CASE_TYPES), "runs": runs}
    # newline="\n": the same bytes, and so the same fingerprint, on Windows and Linux
    with open(state.plan_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(doc, f, indent=1)
    digest = sha256_file(state.plan_path)
    print(f"Plan written: {len(runs)} runs to {state.plan_path}")
    print(f"Plan SHA-256: {digest}")
    if not args.dev:
        print("Record this fingerprint in the pre-registration, and set PLAN_SHA256 to it in .env.")


def cmd_status(args, state):
    if not os.path.exists(state.plan_path):
        raise SystemExit("No plan yet.")
    total = state.plan()["total_runs"]
    started, finished, calls = state.progress()
    print(f"Runs finished: {len(finished)} of {total}  (started: {len(started)})")
    print(f"Calls used by closed sessions: {calls} of {EXAM_CALL_LIMIT}")
    for sdir in state.session_dirs():
        m = read_meta(sdir)
        print(f"  {m['session']}: {m.get('runs', '?')} runs, {m.get('calls_used', '?')} calls, "
              f"interrupted {m.get('interrupted_runs', '?')}, "
              f"{'closed: ' + m.get('close_reason', '') if m.get('closed') else 'OPEN (running, or interrupted)'}")


def cmd_combine(args, state):
    salvage(state)
    combined = {"runs": [], "registry_log": [], "observer_arrivals": [], "attempts": [], "withdrawals": [],
                "sessions": []}
    scales = set()
    for sdir in state.session_dirs():
        with open(os.path.join(sdir, "records.json"), encoding="utf-8") as f:
            rec = json.load(f)
        scales.add(rec["args"]["scale"])
        combined["mode"] = rec["mode"]
        combined["d_seconds_effective"] = rec["d_seconds_effective"]
        combined["runs"] += rec["runs"]
        combined["registry_log"] += [{"session": rec["session"], **x} for x in rec["registry_log"]]
        combined["observer_arrivals"] += [{"session": rec["session"], **x} for x in rec["observer_arrivals"]]
        combined["attempts"] += [{"session": rec["session"], **a} for a in rec.get("attempts", [])]
        combined["withdrawals"] += [{"session": rec["session"], **w} for w in rec.get("withdrawals", [])]
        combined["sessions"].append({"session": rec["session"], "observer_alive": rec["observer_alive"],
                                     "boundaries": rec.get("boundaries"), "clock_check": rec.get("clock_check"),
                                     "max_receipt_issued_ahead_seconds": rec.get("max_receipt_issued_ahead_seconds"),
                                     "records_sha256": sha256_file(os.path.join(sdir, "records.json"))})
    if len(scales) != 1:
        raise SystemExit(f"sessions use different time scales: {scales}")
    combined["args"] = {"scale": scales.pop()}
    # Planned runs never started (e.g. after the cutoff) are listed, and score as not executed
    started = {r["run_id"] for r in combined["runs"]}
    for r in state.plan()["runs"]:
        if r["run_id"] not in started:
            combined["runs"].append({**r, "permit_id": f"{r['run_id']}-T", "unrelated_permit_id": f"{r['run_id']}-U",
                                     "timing": {}, "never_started": True})
    combined["runs"].sort(key=lambda r: r["run_id"])
    out = os.path.join(state.dir, "examination_input.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(combined, f, indent=1, default=str)
    print(f"Combined {len(combined['sessions'])} session(s), {len(combined['runs'])} runs, into {out}")
    print(f"SHA-256: {sha256_file(out)}")
    print(f"Next: python scoring.py {out}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--dev", action="store_true")
    p.add_argument("--repeat", type=int, default=100)
    p.add_argument("--randomized", type=int, default=1000)
    r = sub.add_parser("run")
    mode = r.add_mutually_exclusive_group(required=True)
    mode.add_argument("--real", action="store_true")
    mode.add_argument("--dev", action="store_true")
    r.add_argument("--lanes", type=int, default=4)
    r.add_argument("--minutes", type=float, default=360, help="session length (default 6 hours)")
    r.add_argument("--max-runs", type=int, default=0,
                   help="stop after starting this many runs (1,300 runs is about 2,700 calls, one day's planned volume)")
    r.add_argument("--scale", type=float, default=0.02, help="development time scale only")
    r.add_argument("--confirm-preregistration-published", action="store_true")
    for name in ("status", "combine"):
        c = sub.add_parser(name)
        c.add_argument("--dev", action="store_true")
    args = ap.parse_args()

    load_env()
    state = State(args.dev)
    if args.cmd == "plan":
        return cmd_plan(args, state)
    if args.cmd == "status":
        return cmd_status(args, state)
    if args.cmd == "combine":
        return cmd_combine(args, state)

    problems = preflight(args, state)
    if problems:
        raise SystemExit("Not starting:\n  - " + "\n  - ".join(problems))
    if os.path.exists("STOP"):
        raise SystemExit("A STOP file is present. Delete it to start a session.")
    salvage(state)
    Session(args, state).run()


if __name__ == "__main__":
    main()