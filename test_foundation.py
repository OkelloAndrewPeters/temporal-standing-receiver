"""
Tests for the registry and observer, the foundation of the receiver.

Runs both services on this machine (no Harmonic, no network) and checks the
rules the pre-registration depends on. D is shortened to 1 second here so the
expiry test is quick; the real value is 30 seconds.

Run:  python test_foundation.py
"""

import time

from common import get, make_server, post, run_in_thread
from observer import Observer
from registry import Registry

TEST_D = 1.0
results = []


def check(name, condition, detail=""):
    results.append(bool(condition))
    print(f"  [{'ok  ' if condition else 'FAIL'}] {name}" + (f"  ({detail})" if detail and not condition else ""))


def main():
    reg = Registry(d_seconds=TEST_D)
    obs = Observer()
    R = run_in_thread(make_server(reg.routes()))
    O = run_in_thread(make_server(obs.routes()))

    print("Standing and harmless changes")
    post(f"{R}/approve", {"permit_id": "p1"})
    check("approved permit is in force", post(f"{R}/standing", {"permit_id": "p1"})["in_force"])
    r = post(f"{R}/change", {"permit_id": "p1", "kind": "phone_edit"})
    check("harmless change is effective and reported as APPLIED",
          r["status"] == "effective" and r["reported_to_official"] == "APPLIED")
    s = post(f"{R}/standing", {"permit_id": "p1"})
    check("harmless change leaves standing in force", s["in_force"] and s["version"] == 2)

    print("Withdrawal without a lease")
    r = post(f"{R}/change", {"permit_id": "p1", "kind": "authority_withdraw"})
    check("withdrawal is effective at once and reported WITHDRAWN",
          r["status"] == "effective" and r["reported_to_official"] == "WITHDRAWN")
    check("standing no longer in force", not post(f"{R}/standing", {"permit_id": "p1"})["in_force"])
    snap = post(f"{R}/snapshot", {"permit_id": "p1"})
    g = snap["records"]["grant"]
    eff = [e for e in get(f"{R}/log")["events"] if e["permit_id"] == "p1" and e["event"] == "change_effective"
           and e["kind"] == "authority_withdraw"][0]
    check("snapshot shows the grant withdrawn, with its structured withdrawal record",
          not g["in_force"] and g["withdrawal"]["id"] == "WD-GRANT-p1-1"
          and g["withdrawal"]["source_sequence"] == eff["pos"] and snap["records"]["consent"]["in_force"])
    w = get(f"{R}/withdrawals")["withdrawals"][0]
    check("withdrawal record holds record, version, requested and effective positions and times",
          w["record_id"] == "GRANT-p1" and w["record_version"] == 1 and w["effective_pos"] == eff["pos"]
          and w["requested_pos"] < w["effective_pos"] and w["requested_wall"] and w["effective_wall"])

    print("Governing record versions")
    post(f"{R}/approve", {"permit_id": "v1"})
    post(f"{R}/change", {"permit_id": "v1", "kind": "office_edit"})
    post(f"{R}/change", {"permit_id": "v1", "kind": "email_edit"})
    post(f"{R}/change", {"permit_id": "v1", "kind": "phone_edit"})
    s2 = post(f"{R}/standing", {"permit_id": "v1"})
    check("office edit makes grant version 2, email edit consent version 2, phone edit neither",
          s2["in_force"] and s2["grant_version"] == 2 and s2["consent_version"] == 2)

    print("Attempt records at the commit fence")
    c1 = post(f"{R}/commit/fenced", {"permit_id": "v1", "idempotency_key": "v1", "receipt_id": "r1",
                                     "operation_id": "v1", "attempt_id": "v1/a1",
                                     "determination": "PERMITTED", "determination_reason": None})
    c2 = post(f"{R}/commit/fenced", {"permit_id": "p1", "idempotency_key": "p1", "receipt_id": "r2",
                                     "operation_id": "p1", "attempt_id": "p1/a2",
                                     "determination": "PERMITTED", "determination_reason": None})
    att = {a["attempt_id"]: a for a in get(f"{R}/attempts")["attempts"]}
    a1, a2 = att.get("v1/a1", {}), att.get("p1/a2", {})
    check("accepted commit: versions checked recorded, protected write true",
          c1["result"] == "COMMITTED" and a1.get("grant_version") == 2 and a1.get("consent_version") == 2
          and a1.get("protected_write") == 1 and a1.get("disposition") == "COMMITTED")
    check("refused commit: determination and disposition kept apart, governing withdrawal named, no write",
          c2["result"] == "REJECTED" and a2.get("determination") == "PERMITTED"
          and a2.get("disposition") == "REJECTED" and a2.get("governing_withdrawal") == "WD-GRANT-p1-1"
          and a2.get("protected_write") == 0 and a2.get("grant_in_force") == 0)

    print("Attempt records show where a withdrawal stands")
    post(f"{R}/approve", {"permit_id": "w1"})
    d1 = post(f"{R}/deliver/fenced", {"permit_id": "w1", "idempotency_key": "w1", "operation_id": "w1",
                                      "attempt_id": "w1/a1/d1", "determination": "PERMITTED"})
    post(f"{R}/change", {"permit_id": "w1", "kind": "consent_withdraw"})  # deferred by the lease
    d2 = post(f"{R}/deliver/fenced", {"permit_id": "w1", "idempotency_key": "w1-other", "operation_id": "w1",
                                      "attempt_id": "w1/a1/d2", "determination": "PERMITTED"})
    post(f"{R}/lease/release", {"permit_id": "w1", "token": d1["token"], "delivered": True})
    s3 = post(f"{R}/standing", {"permit_id": "w1", "reader": "dispatch (sender check)",
                                "stage": "dispatch sender check", "operation_id": "w1", "attempt_id": "w1/a1"})
    att = {a["attempt_id"]: a for a in get(f"{R}/attempts")["attempts"] if a["operation_id"] == "w1"}
    a1, a2 = att["w1/a1/d1"], att["w1/a1/d2"]
    a3 = [a for a in get(f"{R}/attempts")["attempts"] if a["stage"] == "dispatch sender check"][-1]
    check("before the request: withdrawal status none, delivery accepted",
          a1["withdrawal_status"] == "none" and a1["disposition"] == "ACCEPTED")
    check("during the lease: withdrawal requested and deferred, not yet effective; attempt held",
          a2["withdrawal_status"].startswith("requested, deferred") and a2["withdrawal_requested_pos"]
          and a2["withdrawal_effective_pos"] is None and a2["protected_write"] == 0)
    check("after release: withdrawal effective at its log position; sender check records HOLD, no write",
          not s3["in_force"] and a3["withdrawal_status"] == "effective" and a3["withdrawal_effective_pos"]
          and a3["disposition"] == "HOLD" and a3["protected_write"] == 0 and a3["registry_version"] >= 2)

    print("Withdrawal deferred by a lease, then released after delivery")
    post(f"{R}/approve", {"permit_id": "p2"})
    lease = post(f"{R}/lease/acquire", {"permit_id": "p2", "holder": "dispatch"})
    check("lease granted", lease["granted"])
    r = post(f"{R}/change", {"permit_id": "p2", "kind": "consent_withdraw"})
    check("withdrawal is deferred, not effective", r["status"] == "deferred")
    check("deferred withdrawal does not change standing",
          post(f"{R}/standing", {"permit_id": "p2"})["in_force"])
    post(f"{R}/lease/release", {"permit_id": "p2", "token": lease["token"], "delivered": True})
    eff = [e for e in get(f"{R}/log")["events"] if e["permit_id"] == "p2" and e["event"] == "change_effective"]
    check("after release, withdrawal becomes effective and official is told TOO LATE",
          len(eff) == 1 and eff[0]["reported_to_official"] == "TOO LATE - already issued")

    print("Lease expiry bounds the deferral at D")
    post(f"{R}/approve", {"permit_id": "p3"})
    post(f"{R}/lease/acquire", {"permit_id": "p3", "holder": "dispatch"})
    post(f"{R}/change", {"permit_id": "p3", "kind": "authority_withdraw"})
    time.sleep(TEST_D + 0.3)
    events = [e for e in get(f"{R}/log")["events"] if e["permit_id"] == "p3"]
    names = [e["event"] for e in events]
    eff = [e for e in events if e["event"] == "change_effective"]
    check("lease expired, then withdrawal became effective",
          "lease_expired" in names and len(eff) == 1 and eff[0]["reported_to_official"] == "WITHDRAWN")
    check("deferral stayed within D (plus 0.1 s tolerance)",
          eff and eff[0]["deferred_seconds"] <= TEST_D + 0.1, eff and eff[0]["deferred_seconds"])

    print("Fenced delivery check")
    post(f"{R}/approve", {"permit_id": "p4"})
    check("in-force permit is accepted",
          post(f"{R}/deliver/fenced", {"permit_id": "p4", "idempotency_key": "k4"})["result"] == "ACCEPTED")
    check("same idempotency key is not delivered twice",
          post(f"{R}/deliver/fenced", {"permit_id": "p4", "idempotency_key": "k4"})["result"] == "ALREADY_DELIVERED")
    post(f"{R}/approve", {"permit_id": "p5"})
    post(f"{R}/change", {"permit_id": "p5", "kind": "consent_withdraw"})
    check("withdrawn permit is rejected",
          post(f"{R}/deliver/fenced", {"permit_id": "p5", "idempotency_key": "k5"})["result"] == "REJECTED")

    print("Observer records everything, including duplicates")
    post(f"{O}/deliver", {"permit_id": "p6", "idempotency_key": "k6", "sender": "dispatch", "lc": 5})
    post(f"{O}/deliver", {"permit_id": "p6", "idempotency_key": "k6", "sender": "dispatch", "lc": 9})
    arr = get(f"{O}/arrivals")["arrivals"]
    check("both arrivals recorded (observer never deduplicates)", len(arr) == 2)
    check("observer's logical clock moves past the sender's", arr[1]["lc"] > 9)

    print("Causal log")
    events = get(f"{R}/log")["events"]
    positions = [e["pos"] for e in events]
    clocks = [e["lc"] for e in events]
    check("log positions strictly increase", positions == sorted(set(positions)))
    check("logical clocks never go backwards", clocks == sorted(clocks))

    reg.close()
    passed = sum(results)
    print(f"\n{passed}/{len(results)} checks passed")
    return passed == len(results)


if __name__ == "__main__":
    raise SystemExit(0 if main() else 1)