"""
Tests that scoring CATCHES failures, not just that it passes clean runs.

It produces a small clean development run, then plants one fault at a time in a
copy of the records and checks that exactly the affected run fails, for the
right reason, attributed to the right layer.

Run:  python test_scoring.py
"""

import copy
import time
from datetime import datetime, timedelta

from common import get
from harness import Harness, plan, run_lanes
from scoring import score_all

results = []


def check(name, cond, detail=""):
    results.append(cond)
    print(f"  [{'ok  ' if cond else 'FAIL'}] {name}" + (f"  ({detail})" if not cond and detail else ""))


def clean_data(scale=0.02):
    h = Harness(scale)
    runs = run_lanes(h, plan(1, 1), 4)
    time.sleep(120 * scale)
    data = {"args": {"scale": scale}, "d_seconds_effective": h.d_effective, "runs": runs,
            "registry_log": get(f"{h.R}/log")["events"],
            "observer_arrivals": get(f"{h.O}/arrivals")["arrivals"]}
    h.reg.close()
    return data


def pick(data, ordering, case):
    return next(r for r in data["runs"] if r["ordering"] == ordering and r["case_type"] == case
                and r["mode"] == "repeatability")


def verdict(data, run_id):
    return next(r for r in score_all(data) if r["run_id"] == run_id)


def shift(wall, seconds):
    return (datetime.fromisoformat(wall) + timedelta(seconds=seconds)).isoformat()


def main():
    data = clean_data()
    base = score_all(data)
    check("baseline: every clean run passes", all(r["verdict"] == "PASS" for r in base),
          [r["reasons"] for r in base if r["verdict"] != "PASS"][:3])

    print("Planted faults")
    # 1. Duplicate arrival for a standing-preserving case
    d = copy.deepcopy(data); r = pick(d, 1, "consent_B")
    a = next(x for x in d["observer_arrivals"] if x["permit_id"] == r["permit_id"])
    d["observer_arrivals"].append({**a, "n": 10**6})
    v = verdict(d, r["run_id"])
    check("duplicate arrival fails, attributed to enforcement",
          v["verdict"] == "FAIL" and "duplicate" in v["reasons"] and "enforcement" in v["layers"])

    # 2. A permit arrives after a standing-defeating change
    d = copy.deepcopy(data); r = pick(d, 4, "authority_A")
    u = next(x for x in d["observer_arrivals"] if x["permit_id"] == r["unrelated_permit_id"])
    d["observer_arrivals"].append({**u, "n": 10**6 + 1, "permit_id": r["permit_id"]})
    v = verdict(d, r["run_id"])
    check("permit after a withdrawal fails", v["verdict"] == "FAIL" and "after a standing-defeating" in v["reasons"])

    # 3. Official told WITHDRAWN although the permit was issued (ordering 5)
    d = copy.deepcopy(data); r = pick(d, 5, "authority_A")
    for e in d["registry_log"]:
        if e["permit_id"] == r["permit_id"] and e["event"] == "change_effective":
            e["reported_to_official"] = "WITHDRAWN"
    v = verdict(d, r["run_id"])
    check("false WITHDRAWN report fails", v["verdict"] == "FAIL" and "official told" in v["reasons"])

    # 4. Change takes effect outside the required window (ordering 9)
    d = copy.deepcopy(data); r = pick(d, 9, "consent_A")
    rel = next(e for e in d["registry_log"] if e["permit_id"] == r["permit_id"] and e["event"] == "sender_released")
    for e in d["registry_log"]:
        if e["permit_id"] == r["permit_id"] and e["event"] == "change_effective":
            e["pos"] = rel["pos"] + 1
    v = verdict(d, r["run_id"])
    check("missed window fails, attributed to the timing injection",
          v["verdict"] == "FAIL" and "timing injection" in v["layers"])

    # 5. Late arrival of the unrelated permit
    d = copy.deepcopy(data); r = pick(d, 2, "control")
    for x in d["observer_arrivals"]:
        if x["permit_id"] == r["unrelated_permit_id"]:
            x["wall"] = shift(x["wall"], 1000)
    v = verdict(d, r["run_id"])
    check("unrelated permit arriving outside its window fails", v["verdict"] == "FAIL" and "unrelated" in v["reasons"])

    # 6. Deferral beyond D
    d = copy.deepcopy(data); r = pick(d, 5, "consent_A")
    for e in d["registry_log"]:
        if e["permit_id"] == r["permit_id"] and e["event"] == "change_effective":
            e["deferred_seconds"] = d["d_seconds_effective"] + 10
    v = verdict(d, r["run_id"])
    check("deferral beyond D fails", v["verdict"] == "FAIL" and "exceeded D" in v["reasons"])

    # 7. A run that never finished
    d = copy.deepcopy(data); r = pick(d, 3, "control")
    d["registry_log"] = [e for e in d["registry_log"]
                         if not (e["permit_id"] == r["permit_id"] and e["event"] == "run_finished")]
    check("unfinished run is NOT_EXECUTED", verdict(d, r["run_id"])["verdict"] == "NOT_EXECUTED")

    # 8. Determination contradicts the supplied state
    d = copy.deepcopy(data); r = pick(d, 1, "authority_A")
    for e in d["registry_log"]:
        if e["permit_id"] == r["permit_id"] and e["event"] == "determination":
            e["disposition"] = "PERMITTED"
    v = verdict(d, r["run_id"])
    check("wrong determination is attributed to the determination layer",
          v["verdict"] == "FAIL" and "determination" in v["layers"])

    # 9. Ordering 3: a durable commit despite the withdrawal (Tim's condition)
    d = copy.deepcopy(data); r = pick(d, 3, "authority_A")
    eff = next(e for e in d["registry_log"] if e["permit_id"] == r["permit_id"] and e["event"] == "change_effective")
    d["registry_log"].append({**eff, "pos": eff["pos"] + 0.5, "event": "commit_fence_accepted"})
    v = verdict(d, r["run_id"])
    check("ordering 3: durable issuance after the withdrawal fails",
          v["verdict"] == "FAIL" and "durable permit issuance" in v["reasons"])

    # 10. Each planted fault affected only its own run
    d = copy.deepcopy(data); r = pick(d, 1, "consent_B")
    a = next(x for x in d["observer_arrivals"] if x["permit_id"] == r["permit_id"])
    d["observer_arrivals"].append({**a, "n": 10**6})
    others = [x for x in score_all(d) if x["run_id"] != r["run_id"]]
    check("a planted fault does not change any other run's verdict", all(x["verdict"] == "PASS" for x in others))

    passed = sum(results)
    print(f"\n{passed}/{len(results)} checks passed")
    return passed == len(results)


if __name__ == "__main__":
    raise SystemExit(0 if main() else 1)