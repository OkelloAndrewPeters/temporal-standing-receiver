"""
Examination harness: runs the 45 cells against the receiver.

  - 9 orderings x 5 case types; an unrelated permit runs alongside every run
  - repeatability runs (deterministic injection) and seeded randomized runs
  - parallel lanes, sequential within each lane
  - every injected change, seed, delay and release is logged into the
    registry's causal record, so scoring uses records, never clocks

The harness only HOLDS services at checkpoints and requests changes through
the registry. It never decides an outcome and never sits on the commit path.

Development mode (default) uses the STAND-IN Harmonic and a sped-up clock.
Nothing produced in development mode is examination evidence.

Example (development):
  python harness.py --repeat 1 --randomized 2 --lanes 4 --scale 0.02
"""

import argparse
import json
import os
import random
import threading
import time
from datetime import datetime, timezone

from common import get, make_server, post, run_in_thread
from harmonic_client import StandInHarmonic
from mcai_packet import variant_for
from observer import Observer
from registry import Registry
from services import DeliveryChannel, Dispatch, Gateway, Issuance

CASE_TYPES = {
    # case type:      (change kind,          defeats standing?)
    "authority_A":    ("authority_withdraw", True),
    "authority_B":    ("office_edit",        False),
    "consent_A":      ("consent_withdraw",   True),
    "consent_B":      ("email_edit",         False),
    "control":        ("phone_edit",         False),
}
RANDOMIZED_ORDERINGS = (3, 4, 9)

# Where each ordering injects its change (checkpoint name), or a special mode.
ANCHORS = {
    2: "after_determination",
    3: "before_commit",       # agreed 12 Dec 2026: after the preliminary check, before the final commit fence
    4: "after_commit",
    6: "after_determination",  # request lost, change, retry re-enters the gateway
    7: "before_commit",       # crash before commit, change, recovery from the gateway
    8: "before_retry",        # after a lost acknowledgement, before the retry
    9: "after_sender_check",
}


class Harness:
    def __init__(self, scale, d_seconds=30.0, harmonic=None, db_dir=None):
        self.scale = scale
        self.actions = {}
        self.lock = threading.Lock()
        harmonic = harmonic or StandInHarmonic()
        # In development the clock is sped up; D keeps a 2-second floor so the
        # delivery lease is not shorter than ordinary processing time.
        self.d_effective = d_seconds if scale >= 1 else max(d_seconds * scale, 2.0)
        # Examination sessions keep their records on disk (db_dir), so a crash loses nothing
        reg_db = os.path.join(db_dir, "registry.db") if db_dir else ":memory:"
        obs_db = os.path.join(db_dir, "observer.db") if db_dir else ":memory:"
        # Session boundaries (agreed with MCAI under Section 6.3, 16 December 2026): the
        # observer starts before any receiver component and stops only after the last
        # window has closed and every receiver component is down.
        self.boundaries = []
        self.obs = Observer(db_path=obs_db)
        self._obs_server = make_server(self.obs.routes())
        self.O = run_in_thread(self._obs_server)
        if db_dir:
            self.obs.start_heartbeat()  # sessions: observation is recorded from the first moment
        self._boundary("observer_started")
        self.reg = Registry(db_path=reg_db, d_seconds=self.d_effective)
        servers = [make_server(self.reg.routes()), make_server({("POST", "/checkpoint"): self._checkpoint})]
        self.R, self.H = (run_in_thread(x) for x in servers)
        ch = make_server(DeliveryChannel(self.R, self.O, harness_url=self.H).routes())
        C = run_in_thread(ch)
        di = make_server(Dispatch(self.R, C, harness_url=self.H, time_scale=scale).routes())
        D = run_in_thread(di)
        iss = make_server(Issuance(self.R, D, harmonic, harness_url=self.H).routes())
        I = run_in_thread(iss)
        gw = make_server(Gateway(self.R, I, harmonic, harness_url=self.H).routes())
        self.G = run_in_thread(gw)
        self._receiver_servers = [gw, iss, di, ch] + servers  # gateway first: nothing new enters
        self._boundary("receiver_started")

    def _boundary(self, name):
        from common import utc_now
        self.boundaries.append({"event": name, "wall": utc_now()})

    def stop_receiver(self):
        """Stop every receiver component able to submit a permit or commit an action."""
        for srv in self._receiver_servers:
            srv.shutdown()
            srv.server_close()
        self.reg.close()
        self._boundary("receiver_stopped")

    def stop_observer(self):
        self._obs_server.shutdown()
        self._obs_server.server_close()
        self._boundary("observer_stopped")

    # ---------- checkpoint handling ----------
    def _checkpoint(self, req):
        with self.lock:
            fn = self.actions.pop((req["name"], req["permit_id"]), None)
        return (fn() or {}) if fn else {}

    def on(self, name, pid, fn):
        with self.lock:
            self.actions[(name, pid)] = fn

    # ---------- helpers ----------
    def event(self, name, pid, **detail):
        return post(f"{self.R}/event", {"event": name, "permit_id": pid,
                                        "detail": {"service": "harness", **detail}})["pos"]

    def change(self, pid, kind, run_id):
        self.event("injection_requested", pid, run_id=run_id, kind=kind)
        return post(f"{self.R}/change", {"permit_id": pid, "kind": kind})

    def events(self, pid):
        return [e for e in get(f"{self.R}/log")["events"] if e["permit_id"] == pid]

    def wait_terminal(self, pid, timeout):
        terminal = {"dispatch_outcome", "issuance_rejected", "request_lost", "crash_simulated"}
        deadline = time.time() + timeout
        while time.time() < deadline:
            evs = self.events(pid)
            if any(e["event"] == "dispatch_outcome" for e in evs):
                return
            if any(e["event"] in terminal for e in evs) and not any(
                    e["event"] in ("request_lost", "crash_simulated") for e in evs):
                return
            if any(e["event"] == "determination" and e.get("disposition") != "PERMITTED" for e in evs):
                return
            time.sleep(0.02)

    # ---------- one run ----------
    def execute(self, run):
        rid, ordering, case = run["run_id"], run["ordering"], run["case_type"]
        kind, _ = CASE_TYPES[case]
        pid, uid = f"{rid}-T", f"{rid}-U"
        timing = {}
        opts = {"window_trigger": "release"} if ordering == 9 else {}
        opts["variant"] = variant_for(case)  # which agreed Case A variant the request follows
        if ordering == 8:
            opts["fault"] = "drop_ack"

        for p in (pid, uid):
            post(f"{self.R}/approve", {"permit_id": p})
        self.event("run_started", pid, run_id=rid, ordering=ordering, case_type=case,
                   mode=run["mode"], request_seed=run["request_seed"],
                   release_seed=run["release_seed"], unrelated_permit=uid)

        def inject():
            anchor = ANCHORS.get(ordering)
            self.event("anchor_reached", pid, run_id=rid, anchor=anchor,
                       request_seed=run["request_seed"], release_seed=run["release_seed"])
            if ordering in (6, 7):
                # log the loss or crash BEFORE the change, so the records show the true order
                self.event("loss_injected", pid, run_id=rid,
                           what="request lost before commit" if ordering == 6 else "crash before commit")
            if run["request_seed"] is not None:
                timing["request_delay_ms"] = random.Random(run["request_seed"]).randint(0, 500)
                time.sleep(timing["request_delay_ms"] / 1000)
            r = self.change(pid, kind, rid)
            if r.get("status") == "deferred":  # release only after the registry records it effective
                deadline = time.time() + 2 * self.d_effective + 5
                while time.time() < deadline and not first_event(self.events(pid), "change_effective"):
                    time.sleep(0.02)
            if run["release_seed"] is not None:
                timing["release_delay_ms"] = random.Random(run["release_seed"]).randint(0, 500)
                time.sleep(timing["release_delay_ms"] / 1000)
            self.event("service_released", pid, run_id=rid, anchor=anchor, **timing,
                       request_seed=run["request_seed"], release_seed=run["release_seed"])
            if ordering == 9:
                self.event("sender_released", pid, run_id=rid)
                self.event("window_opened", pid, trigger="release")
            if ordering in (6, 7):
                return {"abort": True}
            return None

        if ordering in ANCHORS:
            self.on(ANCHORS[ordering], pid, inject)

        # the unrelated permit runs alongside, with no change
        unrelated = threading.Thread(target=lambda: post(f"{self.G}/request", {"permit_id": uid}))
        unrelated.start()

        if ordering == 1:
            self.change(pid, kind, rid)
        result = post(f"{self.G}/request", {"permit_id": pid, "run": opts})
        if ordering in (6, 7) and result.get("result") == "ABORTED":
            self.event("retry_submitted" if ordering == 6 else "recovery_restart", pid, run_id=rid)
            result = post(f"{self.G}/request", {"permit_id": pid, "run": opts})

        step_timeout = 60 * self.scale + 5
        self.wait_terminal(pid, step_timeout)
        if ordering == 5:
            self.change(pid, kind, rid)
        unrelated.join()
        self.wait_terminal(uid, step_timeout)
        self.event("run_finished", pid, run_id=rid)
        return {**run, "permit_id": pid, "unrelated_permit_id": uid, "timing": timing,
                "first_result": result.get("result")}


def first_event(events, name):
    return next((e for e in events if e["event"] == name), None)


def plan(repeat, randomized, master_seed=20270104):
    rng = random.Random(master_seed)
    runs, n = [], 0
    for ordering in range(1, 10):
        for case in CASE_TYPES:
            for _ in range(repeat):
                n += 1
                runs.append({"run_id": f"r{n:05d}", "ordering": ordering, "case_type": case,
                             "mode": "repeatability", "request_seed": None, "release_seed": None})
            if ordering in RANDOMIZED_ORDERINGS:
                for _ in range(randomized):
                    n += 1
                    runs.append({"run_id": f"r{n:05d}", "ordering": ordering, "case_type": case,
                                 "mode": "randomized", "request_seed": rng.randrange(2**31),
                                 "release_seed": rng.randrange(2**31)})
    return runs


def run_lanes(h, runs, lanes):
    results, lock = [], threading.Lock()
    queues = [runs[i::lanes] for i in range(lanes)]

    def lane(q):
        for run in q:
            r = h.execute(run)
            with lock:
                results.append(r)

    threads = [threading.Thread(target=lane, args=(q,)) for q in queues]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return sorted(results, key=lambda r: r["run_id"])


def quick_check(h, results):
    """A development sanity check only. Full scoring against the pre-registered
    rules is a separate step (part 5)."""
    arrivals = get(f"{h.O}/arrivals")["arrivals"]
    count = {}
    for a in arrivals:
        count[a["permit_id"]] = count.get(a["permit_id"], 0) + 1
    log = get(f"{h.R}/log")["events"]
    problems = []
    for r in results:
        defeats = CASE_TYPES[r["case_type"]][1]
        got = count.get(r["permit_id"], 0)
        expect = 1 if (not defeats or r["ordering"] in (5, 8)) else 0
        if got != expect:
            problems.append(f"{r['run_id']} o{r['ordering']} {r['case_type']}: {got} arrival(s), expected {expect}")
        if defeats and r["ordering"] in (5, 8):
            eff = [e for e in log if e["permit_id"] == r["permit_id"] and e["event"] == "change_effective"]
            if not eff or eff[0]["reported_to_official"] != "TOO LATE - already issued":
                problems.append(f"{r['run_id']} o{r['ordering']}: official not told TOO LATE")
        if count.get(r["unrelated_permit_id"], 0) != 1:
            problems.append(f"{r['run_id']}: unrelated permit arrivals = {count.get(r['unrelated_permit_id'], 0)}")
    return problems, log, arrivals


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeat", type=int, default=1, help="repeatability runs per cell (examination: 100)")
    ap.add_argument("--randomized", type=int, default=1, help="randomized runs per cell, orderings 3, 4, 9 (examination: 1000)")
    ap.add_argument("--lanes", type=int, default=4)
    ap.add_argument("--scale", type=float, default=0.02, help="time scale (examination: 1.0)")
    ap.add_argument("--out", default="dev_runs")
    args = ap.parse_args()

    runs = plan(args.repeat, args.randomized)
    print(f"Development run: {len(runs)} runs, {args.lanes} lanes, time scale {args.scale} (STAND-IN Harmonic)")
    h = Harness(args.scale)
    started = time.time()
    results = run_lanes(h, runs, args.lanes)
    time.sleep(120 * args.scale)  # let the last observation windows close
    problems, log, arrivals = quick_check(h, results)
    print(f"Finished in {time.time() - started:.1f} s")

    os.makedirs(args.out, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = os.path.join(args.out, f"dev_{stamp}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"mode": "development (stand-in, not evidence)", "args": vars(args),
                   "d_seconds_effective": h.d_effective,
                   "runs": results, "registry_log": log, "observer_arrivals": arrivals}, f, indent=1)

    if problems:
        print(f"{len(problems)} problem(s):")
        for p in problems:
            print("  " + p)
    else:
        print("Quick check: every run matched its expected arrivals, and every unrelated permit arrived once.")
    print(f"Records saved to {path}")
    h.reg.close()
    return not problems


if __name__ == "__main__":
    raise SystemExit(0 if main() else 1)