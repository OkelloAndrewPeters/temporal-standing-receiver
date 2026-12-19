"""
The connectivity check (configuration sheet: checks before timed cases), following
MCAI's connectivity README of 13 December 2026.

At most 50 /api/evaluate calls, enforced by a hard budget; this plan uses 24.
Every request body and response is recorded (never the API key). The calls are
reported separately and EXCLUDED from the examination results. Receipts from
these calls never enter the receiver or observer (MCAI README: keep the
resulting receipt out of the receiver and observer delivery paths).

Steps (stops after step 1 if the positive control fails):
  1 positive control (MCAI's request, freshly generated): 1 call
  2 negative control (the same request without the obligation witness): 1 call
  3 repeats: 3 positive, 3 negative: 6 calls
  4 burst: 8 positive calls started within one second: 8 calls
  5 concurrency: 8 positive calls in flight at once: 8 calls

Real check (configuration sheet signed by both parties; at the agreed time):
  python connectivity_check.py --confirm-sheet-signed
If MCAI provides the signer public key during the check, set HARMONIC_PUBLIC_KEY_FILE
first. Otherwise verify afterwards, at each receipt's own arrival time:
  python connectivity_check.py --verify-record connectivity_runs/<stamp>/connectivity_check.json --public-key <key.pem>

Only the positive control (1 call), then stop:
  python connectivity_check.py --confirm-sheet-signed --positive-only

Dry run against a LOCAL fake (no real calls, not evidence):
  python connectivity_check.py --dry-run
"""

import argparse
import hashlib
import json
import os
import statistics
import sys
import threading
import time
from datetime import datetime, timezone

from common import make_server, run_in_thread
from harmonic_real import CallBudget, RealHarmonic, load_env
from mcai_packet import build_positive_control, without_obligation_witness
from receipt_verifier import decode_receipt_header, verify_receipt

BUDGET = 50
SERVICE_BINDING_ERROR = "execution_service_outside_project_binding"


def call(h, negative=False):
    packet = build_positive_control(service=h.service)
    if negative:
        packet = without_obligation_witness(packet)
    r = h.evaluate(packet)
    r["_packet"] = packet
    r["_received"] = time.time()
    return r


def raw(h, r):
    """The full recorded call (request and response) for this result."""
    for c in reversed(list(h.calls)):
        if c.get("packet_id") == r["_packet"]["packet_id"]:
            return c
    return {}


def service_binding_error(h, r):
    return SERVICE_BINDING_ERROR in json.dumps(raw(h, r).get("response", {}))


def ttl_seconds(header):
    rec = decode_receipt_header(header) if header else None
    if not rec:
        return None
    f = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    return round(f(rec["expires_at"]) - f(rec["issued_at"]), 3)


def positive_problems(h, r):
    """MCAI README, 'Record the connectivity result' (signature checked separately)."""
    p = []
    if r.get("http_status") != 200:
        p.append(f"HTTP {r.get('http_status')}")
    if r.get("runtime_version") != "4.1.0":
        p.append(f"runtime_version {r.get('runtime_version')}")
    if r.get("unified_determination") != "PERMITTED":
        p.append(f"unified_transaction.determination {r.get('unified_determination')}")
    if r.get("determination_fields_disagree"):
        p.append(f"outcome {r.get('outcome')} disagrees with unified_transaction.determination")
    if r.get("secure_execution_status") != "BOUND_NOT_FORWARDED":
        p.append(f"secure_execution.status {r.get('secure_execution_status')}")
    if r.get("executed") is not False:
        p.append(f"secure_execution.executed {r.get('executed')}")
    if "receipt" not in r:
        p.append("no signed receipt")
    elif r.get("receipt_matches_object") is False:
        p.append("decoded receipt_header differs from secure_execution.receipt")
    if service_binding_error(h, r):
        p.append(SERVICE_BINDING_ERROR + ": reconcile the service code with MCAI before another attempt")
    return p


def negative_ok(r):
    return r.get("determination") != "PERMITTED" and "receipt" not in r


def verify_one(header, pem, service, execute, received):
    v = verify_receipt(header, pem, service, execute,
                       now=datetime.fromtimestamp(received, timezone.utc))
    return {"ok": v["ok"], "reason": v.get("reason")}


def run_parallel(h, n, stagger):
    out, threads = [None] * n, []
    barrier = threading.Barrier(n) if stagger == 0 else None

    def one(i):
        if barrier:
            barrier.wait()
        out[i] = call(h)

    for i in range(n):
        t = threading.Thread(target=one, args=(i,))
        threads.append(t)
        t.start()
        if stagger:
            time.sleep(stagger)
    for t in threads:
        t.join()
    return out


def summarize_positive(h, r):
    rec = decode_receipt_header(r.get("receipt")) if r.get("receipt") else {}
    se = (raw(h, r).get("response") or {}).get("secure_execution") or {}
    return {"packet_id": r["_packet"]["packet_id"], "http_status": r.get("http_status"),
            "latency_ms": r.get("latency_ms"), "problems": positive_problems(h, r),
            "returned_service": r.get("secure_execution_service"),
            "receipt_id": (rec or {}).get("receipt_id") or (rec or {}).get("id") or se.get("receipt_hash"),
            "receipt_hash": se.get("receipt_hash"), "ttl_seconds": ttl_seconds(r.get("receipt")),
            "executor": r.get("executor"), "received": r["_received"],
            "signature": (h.check_receipt(r["receipt"], r["_packet"]["secure_execution"]["execute"],
                                          now=datetime.fromtimestamp(r["_received"], timezone.utc))
                          if r.get("receipt") and h.public_key_pem else
                          {"ok": None, "reason": "pending: verify with the signer public key from MCAI"})}


def write_record(report, out):
    os.makedirs(out, exist_ok=True)
    path = os.path.join(out, "connectivity_check.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=1, default=str)
    sums = []
    for n in sorted(os.listdir(out)):
        if n != "SHA256SUMS":
            sums.append(f"{hashlib.sha256(open(os.path.join(out, n), 'rb').read()).hexdigest()}  {n}")
    with open(os.path.join(out, "SHA256SUMS"), "w") as f:
        f.write("\n".join(sums) + "\n")
    return path


def checks_table(report):
    s1 = report["steps"].get("1_positive_control", {})
    sig = s1.get("signature", {}).get("ok")
    return {
        "1_deployment_url_reached": {
            "base_url": report["base_url"], "reached_with_credential": s1.get("http_status") == 200,
            "note": "record deployment ID and commit from Vercel deployment evidence; "
                    "runtime_version alone cannot identify the commit"},
        "2_secure_execution_entitlement": (s1.get("service_level") == "governance_plus_secure_execution"
                                           and s1.get("secure_execution_status") == "BOUND_NOT_FORWARDED"),
        "3_bound_not_forwarded_no_executor": (s1.get("secure_execution_status") == "BOUND_NOT_FORWARDED"
                                              and s1.get("executed") is False and not s1.get("executor")),
        "4_positive_control_permitted_receipt_verifies": (
            "pending signer public key" if sig is None else (sig and not s1.get("problems"))),
        "5_effective_receipt_ttl_seconds": s1.get("ttl_seconds")}


def verify_record(path, pem_path):
    """Verify every saved receipt against the signer key, at its own arrival time.
    The original record is never changed: results go to a separate file beside it."""
    report = json.load(open(path, encoding="utf-8"))
    pem = open(pem_path, encoding="utf-8").read()
    key_sha = hashlib.sha256(pem.encode()).hexdigest()
    results = []
    for c in report["calls"]:
        se = (c.get("response") or {}).get("secure_execution") or {}
        if not se.get("receipt_header"):
            continue
        received = c["started"] + (c.get("latency_ms") or 0) / 1000
        v = verify_one(se["receipt_header"], pem, c["request"]["secure_execution"]["service"],
                       c["request"]["secure_execution"]["execute"], received)
        results.append({"packet_id": c["packet_id"], **v})
        if c["packet_id"] == report["steps"]["1_positive_control"]["packet_id"]:
            report["steps"]["1_positive_control"]["signature"] = v
    out = {"record": os.path.basename(path), "record_sha256": hashlib.sha256(open(path, "rb").read()).hexdigest(),
           "signer_public_key_sha256": key_sha, "verified_at": datetime.now(timezone.utc).isoformat(),
           "rule": "each receipt verified at its own arrival time; zero expiry grace; up to 10 s not-yet-valid tolerance",
           "all_ok": bool(results) and all(r["ok"] for r in results), "results": results,
           "checks_before_timed_cases": checks_table(report)}
    vpath = os.path.join(os.path.dirname(path), f"receipt_verification_{key_sha[:12]}.json")
    with open(vpath, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    d = os.path.dirname(path)
    with open(os.path.join(d, "SHA256SUMS"), "w") as f:
        f.write("\n".join(f"{hashlib.sha256(open(os.path.join(d, n), 'rb').read()).hexdigest()}  {n}"
                          for n in sorted(os.listdir(d)) if n != "SHA256SUMS") + "\n")
    print(f"Verified {len(results)} receipt(s): {'all valid' if out['all_ok'] else 'FAILURES'}  -> {vpath}")
    for k, v in out["checks_before_timed_cases"].items():
        print(f"  {k}: {v}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--confirm-sheet-signed", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--positive-only", action="store_true",
                    help="make only the positive-control call (1 call), then stop")
    ap.add_argument("--verify-record")
    ap.add_argument("--public-key")
    args = ap.parse_args()
    if args.verify_record:
        if not args.public_key:
            raise SystemExit("--verify-record needs --public-key <signer key PEM from MCAI>")
        return verify_record(args.verify_record, args.public_key)
    if not (args.dry_run or args.confirm_sheet_signed):
        raise SystemExit("Refusing to run: the real check needs --confirm-sheet-signed (configuration sheet "
                         "signed by both parties), or use --dry-run for the local fake.")

    budget = CallBudget(BUDGET)
    if args.dry_run:
        from tools.fake_harmonic import FakeHarmonic
        fake = FakeHarmonic()
        base = run_in_thread(make_server(fake.routes()))
        key_pem = fake.public_pem if not os.environ.get("DRY_RUN_WITHOUT_KEY") else None
        if os.environ.get("DRY_RUN_SAVE_KEY"):  # test support: the fake's key, for --verify-record
            open(os.environ["DRY_RUN_SAVE_KEY"], "w").write(fake.public_pem)
        if os.environ.get("DRY_RUN_SERVICE"):   # test support: a service outside the binding
            os.environ["HARMONIC_SERVICE"] = os.environ["DRY_RUN_SERVICE"]
        h = RealHarmonic(base_url=base, api_key="dry-run-key", public_key_pem=key_pem,
                         service=os.environ.get("DRY_RUN_SERVICE", "diagnostic-only"), call_budget=budget)
        mode = "DRY RUN against a local fake (not evidence)"
    else:
        load_env()
        h = RealHarmonic(call_budget=budget)
        mode = "CONNECTIVITY CHECK against Harmonic (reported separately, excluded from results)"

    print(mode)
    print(f"Service: {h.service}; client timeout: {h.timeout:g} s; "
          f"signer key: {'loaded' if h.public_key_pem else 'not yet (verify afterwards)'}")
    report = {"mode": mode, "started": datetime.now(timezone.utc).isoformat(), "base_url": h.base,
              "service": h.service, "client_timeout_seconds": h.timeout, "budget": BUDGET, "steps": {}, "stopped_early": None,
              "generator": "mcai_packet.py (port of Andrew-Positive-Control.cjs, "
                           "SHA-256 8917935e031798ec2cc4cc29c25dd7d95187fedd2da2fc5e7bb7df0997189088)"}
    out = os.path.join("connectivity_runs", datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                       + ("_dryrun" if args.dry_run else ""))
    os.makedirs(out, exist_ok=True)

    # 1. positive control
    r1 = call(h)
    s1 = summarize_positive(h, r1)
    s1.update(service_level=r1.get("service_level"), runtime_version=r1.get("runtime_version"),
              unified_determination=r1.get("unified_determination"), outcome=r1.get("outcome"),
              secure_execution_status=r1.get("secure_execution_status"), executed=r1.get("executed"))
    report["steps"]["1_positive_control"] = s1
    # MCAI README: preserve the actual JSON sent with the response
    c1 = raw(h, r1)
    json.dump(c1.get("request"), open(os.path.join(out, "positive-control-request.json"), "w"), indent=2)
    json.dump(c1.get("response"), open(os.path.join(out, "positive-control-response.json"), "w"), indent=2)
    ok1 = not s1["problems"] and s1["signature"]["ok"] is not False
    print(f"Packet ID: {s1['packet_id']}; HTTP {s1['http_status']}; elapsed {s1['latency_ms']} ms; "
          f"status {s1['secure_execution_status']}")
    print(f"1 positive control: {'ok' if ok1 else 'FAILED: ' + '; '.join(s1['problems'] or [str(s1['signature'])])}"
          f" (TTL {s1['ttl_seconds']} s; signature {s1['signature']['ok'] if s1['signature']['ok'] is not None else 'pending key'})")

    if not ok1:
        report["stopped_early"] = "positive control failed; no further calls made"
    elif args.positive_only:
        report["stopped_early"] = "positive control only (--positive-only), as agreed with MCAI; no further calls made"
    else:
        # MCAI (15 Dec 2026): stop at the first result that differs from the expected control outcome
        def stop(step, why):
            report["stopped_early"] = f"{step}: {why}; no further calls made"
            print(f"STOPPED at {step}: {why}")

        while True:
            # 2. negative control
            r2 = call(h, negative=True)
            se2 = (raw(h, r2).get("response") or {}).get("secure_execution") or {}
            report["steps"]["2_negative_control"] = {
                "ok": negative_ok(r2), "packet_id": r2["_packet"]["packet_id"], "http_status": r2.get("http_status"),
                "latency_ms": r2.get("latency_ms"), "determination": r2.get("determination"),
                "secure_execution_status": r2.get("secure_execution_status"),
                "signed_receipt_returned": bool(se2.get("receipt_header") or se2.get("receipt"))}
            print(f"2 negative control (no obligation witness): {'ok' if negative_ok(r2) else 'FAILED'} "
                  f"({r2.get('determination')}; signed receipt returned: "
                  f"{report['steps']['2_negative_control']['signed_receipt_returned']})")
            if not negative_ok(r2):
                stop("2_negative_control", f"expected a refusal without a receipt, got {r2.get('determination')}")
                break
            # 3. repeats, one at a time, stopping at the first unexpected result
            rep = {"ok": True, "positive": [], "negative": []}
            report["steps"]["3_repeats"] = rep
            for i in range(3):
                sp = summarize_positive(h, call(h))
                rep["positive"].append(sp)
                if sp["problems"] or sp["signature"]["ok"] is False:
                    rep["ok"] = False
                    stop("3_repeats", f"positive repeat {i + 1}: {sp['problems'] or sp['signature']}")
                    break
            if not rep["ok"]:
                break
            for i in range(3):
                x = call(h, negative=True)
                rep["negative"].append({"packet_id": x["_packet"]["packet_id"], "determination": x.get("determination"),
                                        "latency_ms": x.get("latency_ms"), "receipt": "receipt" in x})
                if not negative_ok(x):
                    rep["ok"] = False
                    stop("3_repeats", f"negative repeat {i + 1}: {x.get('determination')}")
                    break
            print(f"3 repeats: {'ok' if rep['ok'] else 'FAILED'}")
            if not rep["ok"]:
                break
            # 4 and 5. burst and concurrency (each group is sent together; stop before the next group)
            failed = False
            for key, stagger in (("4_burst_8_within_1s", 0.125), ("5_concurrency_8_in_flight", 0)):
                rs = run_parallel(h, 8, stagger)
                sp = [summarize_positive(h, x) for x in rs]
                lat = [x["latency_ms"] for x in sp if x["latency_ms"] is not None]
                okp = all(not x["problems"] and x["signature"]["ok"] is not False for x in sp)
                report["steps"][key] = {"ok": okp, "calls": sp,
                                        "http_status": [x["http_status"] for x in sp],
                                        "latency_ms": {"min": min(lat), "median": statistics.median(lat),
                                                       "max": max(lat)} if lat else None}
                print(f"{key}: {'ok' if okp else 'FAILED'} (latency ms {report['steps'][key]['latency_ms']})")
                if not okp:
                    stop(key, "at least one call differed from the expected positive control")
                    failed = True
                    break
            break

    report["calls_used"] = budget.used
    report["calls"] = list(h.calls)  # every request and response; the API key is never recorded
    report["finished"] = datetime.now(timezone.utc).isoformat()
    if h.public_key_pem:
        report["signer_public_key_sha256"] = hashlib.sha256(h.public_key_pem.encode()).hexdigest()
    report["checks_before_timed_cases"] = checks_table(report)
    path = write_record(report, out)

    print(f"\nCalls used: {budget.used} of {BUDGET}")
    print("Checks before timed cases:")
    for k, v in report["checks_before_timed_cases"].items():
        print(f"  {k}: {v}")
    print(f"Record: {path}")


if __name__ == "__main__":
    main()