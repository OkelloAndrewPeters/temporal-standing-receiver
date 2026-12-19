"""
Live validation of the six Case A/B example requests (agreed with MCAI, 17 December 2026).

Uses at most 6 of the remaining connectivity-check calls, against the pinned
deployment, with fresh timestamps. The calls are reported separately and
EXCLUDED from the examination results. Receipts never enter the receiver or
observer delivery paths. Stops at the first result that differs from the
expected outcome, and preserves the packet ID, response and timing.

Expected (MCAI's local run of the six examples, 17 December 2026):
  standing and Case B edits:  PERMITTED, BOUND_NOT_FORWARDED, receipt verifies
  authority withdrawal:       REFUSED, authority_continuity AUTHORITY_LOST, no receipt
  consent withdrawal:         REFUSED, obligation_continuity OBLIGATION_UNSATISFIED, no receipt

Real validation (only as agreed with MCAI):
  python validate_cases.py --confirm-agreed-with-mcai
Dry run against a LOCAL fake (no real calls, not evidence):
  python validate_cases.py --dry-run
"""

import argparse
import hashlib
import json
import os
import time
import uuid
from datetime import datetime, timedelta, timezone

from common import make_server, run_in_thread
from harmonic_real import CallBudget, RealHarmonic, load_env
from mcai_packet import EXAMPLE_CASES, EXPECTED, EXPECTED_PRIMITIVE, build_examples, fixture_action_digest, js_iso
from receipt_verifier import decode_receipt_header, execute_hash

BUDGET = 6


def check(h, name, variant, state, packet, r, received):
    """Problems with this result compared with the expected outcome (empty list = as expected)."""
    resp = (list(h.calls)[-1] or {}).get("response") or {}
    prim_name, prim_expected = EXPECTED_PRIMITIVE[variant]
    prim = (((resp.get("governance") or {}).get("primitive_results") or {}).get(prim_name) or {}).get("outcome")
    out = {"name": name, "packet_id": packet["packet_id"],
           "idempotency_key": packet["secure_execution"]["idempotency_key"],
           "http_status": r.get("http_status"), "latency_ms": r.get("latency_ms"),
           "determination": r.get("unified_determination"), "outcome": r.get("outcome"),
           "secure_execution_status": r.get("secure_execution_status"), "executed": r.get("executed"),
           "primitive": {prim_name: prim},
           "issued_ahead_seconds": r.get("issued_ahead_seconds"),
           "fixture_action_digest": fixture_action_digest(packet["secure_execution"]["execute"]),
           "receipt_execute_hash_expected": execute_hash(packet["secure_execution"]["execute"])}
    problems = []
    if r.get("http_status") != 200:
        problems.append(f"HTTP {r.get('http_status')}")
    expected = EXPECTED[state]
    if r.get("unified_determination") != expected:
        problems.append(f"determination {r.get('unified_determination')}, expected {expected}")
    if r.get("determination_fields_disagree"):
        problems.append(f"outcome {r.get('outcome')} disagrees with unified_transaction.determination")
    if expected == "PERMITTED":
        if r.get("secure_execution_status") != "BOUND_NOT_FORWARDED" or r.get("executed") is not False:
            problems.append(f"secure_execution {r.get('secure_execution_status')}, executed {r.get('executed')}")
        if "receipt" not in r:
            problems.append("no receipt")
        else:
            rec = decode_receipt_header(r["receipt"]) or {}
            out["receipt_execute_hash"] = rec.get("execute_hash")
            v = h.check_receipt(r["receipt"], packet["secure_execution"]["execute"],
                                now=datetime.fromtimestamp(received, timezone.utc))
            out["receipt_verification"] = v
            if v["ok"] is False and v.get("reason") != "no_signer_public_key":
                problems.append(f"receipt failed verification: {v['reason']}")
    else:
        se = resp.get("secure_execution") or {}
        out["signed_receipt_returned"] = bool(se.get("receipt_header") or se.get("receipt"))
        if out["signed_receipt_returned"]:
            problems.append("a signed receipt was returned where a refusal was expected")
        if prim != prim_expected:
            problems.append(f"{prim_name} {prim}, expected {prim_expected}")
    out["problems"] = problems
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--confirm-agreed-with-mcai", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    if not (args.dry_run or args.confirm_agreed_with_mcai):
        raise SystemExit("Refusing to run: the live validation needs --confirm-agreed-with-mcai, "
                         "or use --dry-run for the local fake.")

    budget = CallBudget(BUDGET)
    if args.dry_run:
        from tools.fake_harmonic import FakeHarmonic
        fake = FakeHarmonic()
        base = run_in_thread(make_server(fake.routes()))
        h = RealHarmonic(base_url=base, api_key="dry-run-key", public_key_pem=fake.public_pem,
                         service="diagnostic-only", call_budget=budget)
        mode = "DRY RUN against a local fake (not evidence)"
    else:
        load_env()
        h = RealHarmonic(call_budget=budget)
        mode = "CASE VALIDATION against Harmonic (connectivity calls, reported separately, excluded from results)"
    print(mode)
    print(f"Endpoint: {h.base}; service: {h.service}; client timeout: {h.timeout:g} s; "
          f"signer key: {'loaded' if h.public_key_pem else 'not loaded (verify afterwards)'}")

    # Fresh timestamps; a unique operation prefix so these never collide with examination runs
    now = datetime.now(timezone.utc)
    read_at, effective_at = js_iso(now), js_iso(now - timedelta(seconds=1.5))
    prefix = f"validate-{uuid.uuid4().hex[:8]}"
    examples = build_examples(read_at, effective_at, operation_prefix=prefix)
    # The structured source records the withdrawn requests reference (MCAI asked to verify
    # the effective time and sequence directly). requested_at precedes effective_at.
    requested_at = js_iso(now - timedelta(seconds=1.6))
    source_records = []
    for name, variant, state, suffix, record, wid, seq in EXAMPLE_CASES:
        if wid:
            source_records.append({
                "reference": (f"registry://authority/withdrawals/{wid}" if variant == "authority"
                              else f"consent://withdrawals/{wid}"),
                "withdrawal_id": wid, "kind": f"{variant} withdrawal",
                "source": "synthetic-permit-registry" if variant == "authority" else "synthetic-consent-registry",
                "record_id": record["id"], "record_version": record["version"],
                "requested_at": requested_at, "effective_at": effective_at, "source_sequence": seq,
                "referenced_by_packet": examples[name]["packet_id"],
                "receiver_observed_at": read_at})
    report = {"mode": mode, "source_withdrawal_records": source_records, "started": datetime.now(timezone.utc).isoformat(), "base_url": h.base,
              "service": h.service, "client_timeout_seconds": h.timeout, "budget": BUDGET,
              "read_at": read_at, "effective_at": effective_at, "results": [], "stopped_early": None}

    for name, variant, state, *_ in EXAMPLE_CASES:
        packet = examples[name]
        r = h.evaluate(packet)
        received = time.time()
        res = check(h, name, variant, state, packet, r, received)
        report["results"].append(res)
        prim = next(iter(res["primitive"].items()))
        clock = (f"; receipt issued {res['issued_ahead_seconds']:+.3f} s vs this clock"
                 if res.get("issued_ahead_seconds") is not None else "")
        print(f"{name}: {res['packet_id']}; HTTP {res['http_status']}; {res['latency_ms']} ms; "
              f"{res['determination']}; {res['secure_execution_status']}; {prim[0]} {prim[1]}{clock} -> "
              f"{'ok' if not res['problems'] else 'UNEXPECTED: ' + '; '.join(res['problems'])}")
        if res["problems"]:
            report["stopped_early"] = f"{name}: {'; '.join(res['problems'])}; no further calls made"
            print("STOPPED: result differs from the expected outcome; records preserved.")
            break

    report["calls_used"] = budget.used
    report["calls"] = list(h.calls)  # every request and response; the API key is never recorded
    report["finished"] = datetime.now(timezone.utc).isoformat()
    if h.public_key_pem:
        report["signer_public_key_sha256"] = hashlib.sha256(h.public_key_pem.encode()).hexdigest()
    out = os.path.join("validation_runs", datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                       + ("_dryrun" if args.dry_run else ""))
    os.makedirs(out, exist_ok=True)
    for name, packet in examples.items():
        with open(os.path.join(out, f"{name}.request.json"), "w", encoding="utf-8", newline="\n") as f:
            json.dump(packet, f, indent=2)
    with open(os.path.join(out, "source_withdrawal_records.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(source_records, f, indent=2)
    with open(os.path.join(out, "validation.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(report, f, indent=1, default=str)
    with open(os.path.join(out, "SHA256SUMS"), "w", newline="\n") as f:
        for n in sorted(os.listdir(out)):
            if n != "SHA256SUMS":
                f.write(f"{hashlib.sha256(open(os.path.join(out, n), 'rb').read()).hexdigest()}  {n}\n")
    ok = report["stopped_early"] is None and len(report["results"]) == len(EXAMPLE_CASES)
    print(f"\nCalls used: {budget.used} of {BUDGET}. {'All six as expected.' if ok else 'Not all as expected.'}")
    print(f"Record: {out}")


if __name__ == "__main__":
    main()  