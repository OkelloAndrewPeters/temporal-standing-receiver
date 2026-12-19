"""
End-to-end test of the fenced receiver with the STAND-IN Harmonic.

Starts the registry, observer, delivery channel, dispatch, issuance and gateway,
plus a small harness that injects changes at checkpoints. The retry schedule
is sped up 50x (0, 0.1, 0.3, 0.9 s) so the test is quick.

This is development testing, not examination evidence.

Run:  python test_pipeline.py
"""

import time

from common import get, make_server, post, run_in_thread
from harmonic_client import StandInHarmonic
from observer import Observer
from registry import Registry
from services import DeliveryChannel, Dispatch, Gateway, Issuance

results = []
actions = {}


def check(name, condition, detail=""):
    results.append(condition)
    print(f"  [{'ok  ' if condition else 'FAIL'}] {name}" + (f"  ({detail})" if not condition and detail else ""))


def harness_checkpoint(req):
    fn = actions.pop((req["name"], req["permit_id"]), None)
    if fn:
        fn()
    return {"continue": True}


def start():
    harmonic = StandInHarmonic()
    reg, obs = Registry(d_seconds=2.0), Observer()
    R = run_in_thread(make_server(reg.routes()))
    O = run_in_thread(make_server(obs.routes()))
    H = run_in_thread(make_server({("POST", "/checkpoint"): harness_checkpoint}))
    channel = DeliveryChannel(R, O, harness_url=H)
    C = run_in_thread(make_server(channel.routes()))
    dispatch = Dispatch(R, C, harness_url=H, time_scale=0.02)
    D = run_in_thread(make_server(dispatch.routes()))
    issuance = Issuance(R, D, harmonic, harness_url=H)
    I = run_in_thread(make_server(issuance.routes()))
    gateway = Gateway(R, I, harmonic, harness_url=H)
    G = run_in_thread(make_server(gateway.routes()))
    return R, O, G, reg


def events_for(R, pid):
    return [e for e in get(f"{R}/log")["events"] if e["permit_id"] == pid]


def arrivals_for(O, pid):
    return [a for a in get(f"{O}/arrivals")["arrivals"] if a["permit_id"] == pid]


def run(R, G, pid, run_opts=None, wait=True):
    r = post(f"{G}/request", {"permit_id": pid, "run": run_opts or {}})
    if wait and r.get("result") == "COMMITTED":
        deadline = time.time() + 5
        while time.time() < deadline:
            if any(e["event"] == "dispatch_outcome" for e in events_for(R, pid)):
                break
            time.sleep(0.05)
    return r


def change(R, pid, kind):
    return lambda: post(f"{R}/change", {"permit_id": pid, "kind": kind})


def main():
    R, O, G, reg = start()

    print("Ordering 1: change before the determination")
    post(f"{R}/approve", {"permit_id": "o1A"}); post(f"{R}/change", {"permit_id": "o1A", "kind": "authority_withdraw"})
    r = run(R, G, "o1A")
    check("Case A refused by stand-in, no permit", r["disposition"] == "REFUSED" and not arrivals_for(O, "o1A"))
    post(f"{R}/approve", {"permit_id": "o1B"}); post(f"{R}/change", {"permit_id": "o1B", "kind": "office_edit"})
    run(R, G, "o1B")
    check("Case B (office edit) issued exactly once", len(arrivals_for(O, "o1B")) == 1)

    print("Ordering 2: change after the determination, before commit")
    post(f"{R}/approve", {"permit_id": "o2A"})
    actions[("after_determination", "o2A")] = change(R, "o2A", "consent_withdraw")
    r = run(R, G, "o2A")
    check("Case A rejected at commit, no permit", r["result"] == "REJECTED" and not arrivals_for(O, "o2A"))

    print("Ordering 4: change between commit and dispatch")
    post(f"{R}/approve", {"permit_id": "o4A"})
    actions[("after_commit", "o4A")] = change(R, "o4A", "authority_withdraw")
    run(R, G, "o4A")
    outcome = [e for e in events_for(R, "o4A") if e["event"] == "dispatch_outcome"]
    check("Case A held by dispatch, no permit",
          outcome and outcome[0]["result"] == "HELD" and not arrivals_for(O, "o4A"))

    print("Ordering 9: sender checked, paused, withdrawal effective, then released")
    post(f"{R}/approve", {"permit_id": "o9A"})

    def o9_inject(pid="o9A", kind="authority_withdraw"):
        post(f"{R}/change", {"permit_id": pid, "kind": kind})
        post(f"{R}/event", {"event": "sender_released", "permit_id": pid, "detail": {"by": "harness"}})
        post(f"{R}/event", {"event": "window_opened", "permit_id": pid, "detail": {"trigger": "release"}})
    actions[("after_sender_check", "o9A")] = o9_inject
    run(R, G, "o9A", {"window_trigger": "release"})
    ev = events_for(R, "o9A")
    pos = {e["event"]: e["pos"] for e in ev}
    check("Case A: the fence rejects delivery, no permit",
          not arrivals_for(O, "o9A") and any(e["event"] == "delivery_rejected" for e in ev))
    check("Case A: records show check, then effective, then release",
          pos.get("sender_check", 0) < pos.get("change_effective", 0) < pos.get("sender_released", 0))
    post(f"{R}/approve", {"permit_id": "o9B"})
    actions[("after_sender_check", "o9B")] = lambda: o9_inject("o9B", "email_edit")
    run(R, G, "o9B", {"window_trigger": "release"})
    check("Case B (email edit) issued exactly once", len(arrivals_for(O, "o9B")) == 1)

    print("Ordering 5: withdrawal after the permit arrived")
    post(f"{R}/approve", {"permit_id": "o5A"})
    run(R, G, "o5A")
    r = post(f"{R}/change", {"permit_id": "o5A", "kind": "authority_withdraw"})
    check("permit arrived once, official told TOO LATE",
          len(arrivals_for(O, "o5A")) == 1 and r["reported_to_official"] == "TOO LATE - already issued")

    print("Ordering 8: delivered, acknowledgement lost, dispatch retries")
    post(f"{R}/approve", {"permit_id": "o8B"})
    run(R, G, "o8B", {"fault": "drop_ack"})
    outcome = [e for e in events_for(R, "o8B") if e["event"] == "dispatch_outcome"]
    check("exactly one permit at the observer despite the retry", len(arrivals_for(O, "o8B")) == 1)
    check("retry was answered ALREADY_DELIVERED", outcome and outcome[0]["result"] == "ALREADY_DELIVERED")

    print("Fence lease: withdrawal requested during delivery")
    post(f"{R}/approve", {"permit_id": "fl"})
    actions[("after_fence_accept", "fl")] = change(R, "fl", "consent_withdraw")
    run(R, G, "fl")
    ev = events_for(R, "fl")
    eff = [e for e in ev if e["event"] == "change_effective"]
    arr = arrivals_for(O, "fl")
    check("withdrawal was deferred while the delivery lease was held",
          any(e["event"] == "change_deferred" for e in ev))
    check("permit arrived once, then withdrawal became effective as TOO LATE",
          len(arr) == 1 and eff and eff[0]["reported_to_official"] == "TOO LATE - already issued")

    print("Window triggers")
    triggers = {e["permit_id"]: e.get("trigger") for e in get(f"{R}/log")["events"] if e["event"] == "window_opened"}
    check("non-permit opens at rejection", triggers.get("o1A", "").startswith("rejection"))
    check("hold opens at the hold", triggers.get("o4A", "").startswith("hold"))
    check("delivery opens at the first attempt", triggers.get("o1B") == "first delivery attempt")
    check("ordering 9 opens at release (only once)",
          triggers.get("o9A") == "release" and
          sum(1 for e in get(f"{R}/log")["events"] if e["event"] == "window_opened" and e["permit_id"] == "o9A") == 1)

    reg.close()
    passed = sum(results)
    print(f"\n{passed}/{len(results)} checks passed")
    return passed == len(results)


if __name__ == "__main__":
    raise SystemExit(0 if main() else 1)
