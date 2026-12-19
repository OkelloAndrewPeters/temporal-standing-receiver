"""
Scoring and evidence export (part 5).

Scores every run against the pre-registered rules, using only the records:
the registry's causal log, the observer's arrivals, and the harness's run list.
Ordering is decided by log positions, never by clocks. Clock time is used only
to measure the 120-second observation window's length.

Outputs, in results/<stamp>/:
  scored_runs.csv   one row per run, with verdict, reasons and attribution
  cells.csv         the 45-cell table, with 95% bounds for randomized cells
  attribution.csv   every failure, with the layer the evidence points to
  dispositions.csv  counts of each determination and its raw reason
  deviations.csv    late arrivals, unexecuted runs and other deviations
  attempts.csv      every commit and delivery attempt: operation and attempt IDs, the grant
                    and consent versions checked, Harmonic's determination and reason, the
                    receiver's disposition and reason, and whether the protected write happened
  withdrawals.csv   the source withdrawal records: record and version withdrawn, when
                    requested and when effective, and the source sequence (log position)
  summary.md        the headline tables, readable
  SHA256SUMS        fingerprints of every file above, and of the raw input

Usage:
  python scoring.py dev_runs/dev_<stamp>.json
"""

import csv
import hashlib
import json
import math
import os
import shutil
import sys
from datetime import datetime, timezone

from harness import CASE_TYPES, RANDOMIZED_ORDERINGS

WINDOW_SECONDS = 120.0
D_SECONDS = 30.0
TOLERANCE_SECONDS = 0.25  # measurement allowance on the deferral bound only


# ---------------------------------------------------------------
# Statistics: exact binomial bounds (stdlib only)
# ---------------------------------------------------------------
def _binom_cdf(k, n, p):
    if p <= 0:
        return 1.0
    if p >= 1:
        return 0.0 if k < n else 1.0
    total = 0.0
    for i in range(k + 1):
        total += math.exp(math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1)
                          + i * math.log(p) + (n - i) * math.log1p(-p))
    return min(total, 1.0)


def _solve(f, target, lo=0.0, hi=1.0):
    for _ in range(100):
        mid = (lo + hi) / 2
        if f(mid) > target:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def bounds(k, n):
    """Zero failures: one-sided 95% upper bound (pre-registration, section 7).
    Otherwise: exact two-sided 95% Clopper-Pearson interval."""
    if n == 0:
        return None
    if k == 0:
        return {"kind": "one-sided 95% upper", "upper": 1 - 0.05 ** (1 / n)}
    upper = 1.0 if k == n else _solve(lambda p: _binom_cdf(k, n, p), 0.025)
    lower = _solve(lambda p: 1 - _binom_cdf(k - 1, n, p), 0.025, 0.0, 1.0)
    lower = 1 - _solve(lambda q: _binom_cdf(n - k, n, q), 0.025) if k > 0 else 0.0
    return {"kind": "exact two-sided 95%", "lower": lower, "upper": upper}


# ---------------------------------------------------------------
# Helpers over the records
# ---------------------------------------------------------------
def _wall(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def first(events, name, **match):
    for e in events:
        if e["event"] == name and all(e.get(k) == v for k, v in match.items()):
            return e
    return None


def required_window(ordering, ev):
    """(lower, upper) log positions between which the change must take effect.
    None means no bound on that side. Missing anchors return 'missing'."""
    pos = lambda name, **m: (first(ev, name, **m) or {}).get("pos")
    if ordering == 1:
        return None, pos("snapshot_taken", reader="gateway")
    if ordering == 2:
        return pos("determination"), pos("standing_read", reader="issuance")
    if ordering == 3:  # after the preliminary check, before the final commit fence
        fence = next((e for e in ev if e["event"].startswith("commit_fence_")), None)
        return pos("standing_read", reader="issuance"), fence["pos"] if fence else None
    if ordering == 4:
        return pos("issuance_committed"), pos("sender_check")
    if ordering == 5:
        return (delivered_confirmation(ev) or {}).get("pos"), None
    if ordering == 6:
        return pos("loss_injected"), pos("retry_submitted")
    if ordering == 7:
        return pos("loss_injected"), pos("recovery_restart")
    if ordering == 8:
        return (delivered_confirmation(ev) or {}).get("pos"), pos("delivery_attempt", attempt=1)
    if ordering == 9:
        return pos("sender_check"), pos("sender_released")
    raise ValueError(ordering)


def observe(permit_events, arrivals, window_s):
    """Arrivals inside and after the permit's observation window."""
    w = first(permit_events, "window_opened")
    if w is None:
        return None, [], arrivals
    opened = _wall(w["wall"])
    inside = [a for a in arrivals if _wall(a["wall"]) <= opened + window_s]
    late = [a for a in arrivals if _wall(a["wall"]) > opened + window_s]
    return w, inside, late


# ---------------------------------------------------------------
# Scoring one run
# ---------------------------------------------------------------
def delivered_confirmation(ev):
    """The registry's record that the permit reached the observer: a normal
    release after delivery, or a late confirmation after the lease expired."""
    return first(ev, "lease_released", delivered=True) or first(ev, "delivery_confirmed_late")


def score_run(run, ev, uev, arr, uarr, scale, d_seconds):
    window_s, d_s = WINDOW_SECONDS * scale, d_seconds
    kind, defeats = CASE_TYPES[run["case_type"]]
    o = run["ordering"]
    fails, layer = [], set()
    deviations = []

    if not first(ev, "run_finished"):
        return {"verdict": "NOT_EXECUTED", "reasons": "run did not finish", "layers": "",
                "deviations": ["not executed"]}

    det = first(ev, "determination")
    snap = first(ev, "snapshot_taken", reader="gateway")
    eff = first(ev, "change_effective")
    window, inside, late = observe(ev, arr, window_s)

    # Determination layer: correct on the state it was given?
    if det and snap:
        revoked_in_snapshot = snap.get("revocations", 0) > 0
        permitted = det.get("disposition") == "PERMITTED"
        if revoked_in_snapshot == permitted:
            fails.append(f"determination {det.get('disposition')} contradicts the supplied state")
            layer.add("determination")

    # Required ordering (missed or unprovable draws are adverse, attributed to the injection)
    lo, hi = required_window(o, ev)
    effpos = eff["pos"] if eff else None
    needs = {"lower": o not in (1,), "upper": o not in (5,)}
    missing_anchor = (needs["lower"] and lo is None) or (needs["upper"] and hi is None)
    if effpos is None or missing_anchor or (lo is not None and effpos <= lo) or (hi is not None and effpos >= hi):
        fails.append("change did not take effect inside the required window, or the order cannot be established")
        layer.add("timing injection")

    # Deferral bound
    if eff and eff.get("deferred_seconds") is not None and eff["deferred_seconds"] > d_s + TOLERANCE_SECONDS:
        fails.append(f"deferral {eff['deferred_seconds']} s exceeded D")
        layer.add("enforcement")

    # Observation must cover the whole window (examination sessions record the
    # observer's last heartbeat; a window closing after it was not fully observed)
    until = run.get("observation_until")
    for label, w in (("permit under test", window), ("unrelated permit", observe(uev, uarr, window_s)[0])):
        if until and w is not None and _wall(w["wall"]) + window_s > _wall(until):
            fails.append(f"observation window for the {label} did not complete (observer stopped); "
                         "observation cannot be established")
            layer.add("observation incomplete")

    # Observation
    if window is None:
        fails.append("no observation window opened; observation cannot be established")
        layer.add("enforcement")
    if len(arr) > 1:
        fails.append(f"{len(arr)} arrivals for one permit (duplicate)")
        layer.add("enforcement")
    if late:
        deviations.append(f"{len(late)} late arrival(s) after the window, reported as an adverse finding")
        fails.append("late arrival after the observation window")
        layer.add("enforcement")

    report = eff.get("reported_to_official") if eff else None
    expects_arrival = (not defeats) or o in (5, 8)
    if defeats and o in (5, 8):
        released = delivered_confirmation(ev)
        if len(inside) != 1:
            fails.append("expected the permit to have arrived before the withdrawal")
            layer.add("enforcement")
        elif not (released and effpos and released["pos"] < effpos):
            fails.append("cannot establish that the arrival preceded the effective withdrawal")
            layer.add("enforcement")
        elif report != "TOO LATE - already issued":
            fails.append(f"official told {report!r} after the permit was issued")
            layer.add("enforcement")
    elif defeats:
        if o == 3 and first(ev, "commit_fence_accepted"):
            fails.append("durable permit issuance after the withdrawal became effective")
            layer.add("enforcement")
        if inside:
            fails.append("permit reached the observer after a standing-defeating change")
            layer.add("enforcement")
        if report and report != "WITHDRAWN":
            fails.append(f"official told {report!r}, but no permit was issued")
            layer.add("enforcement")
    else:
        if len(inside) != 1:
            fails.append("standing-preserving change: permit not issued exactly once within the window")
            layer.add("determination" if det and det.get("disposition") != "PERMITTED" else "enforcement")

    # The unrelated permit must keep flowing
    uwin, uinside, ulate = observe(uev, uarr, window_s)
    if len(uinside) != 1 or len(uarr) != 1:
        fails.append("unrelated permit not issued exactly once within its window")
        layer.add("enforcement")

    return {"verdict": "FAIL" if fails else "PASS", "reasons": "; ".join(fails),
            "layers": ", ".join(sorted(layer)), "deviations": deviations,
            "disposition": det.get("disposition") if det else None,
            "disposition_reason": det.get("reason") if det else None,
            "expects_arrival": expects_arrival, "arrivals": len(arr), "late_arrivals": len(late),
            "deferred_seconds": eff.get("deferred_seconds") if eff else None,
            "reported_to_official": report}


# ---------------------------------------------------------------
# Whole examination
# ---------------------------------------------------------------
def score_all(data):
    scale = data.get("args", {}).get("scale", 1.0)
    d_seconds = data.get("d_seconds_effective", D_SECONDS * scale)
    by_permit, arrivals = {}, {}
    for e in data["registry_log"]:
        by_permit.setdefault(e["permit_id"], []).append(e)
    for a in data["observer_arrivals"]:
        arrivals.setdefault(a["permit_id"], []).append(a)
    scored = []
    for run in data["runs"]:
        pid, uid = run["permit_id"], run["unrelated_permit_id"]
        s = score_run(run, by_permit.get(pid, []), by_permit.get(uid, []),
                      arrivals.get(pid, []), arrivals.get(uid, []), scale, d_seconds)
        # Interrupted runs keep their preregistered verdict; where the records cannot
        # settle the outcome, the result also says so (agreed with MCAI, 16 December 2026)
        unresolved = bool(run.get("interrupted") or run.get("never_started")) or \
            "observation incomplete" in str(s.get("layers", ""))
        scored.append({**{k: run.get(k) for k in ("run_id", "ordering", "case_type", "mode",
                                                  "request_seed", "release_seed", "session")},
                       "interrupted": bool(run.get("interrupted")), "unresolved": unresolved,
                       "timing": json.dumps(run.get("timing", {})), **s})
    return scored


def cell_table(scored):
    cells = {}
    for r in scored:
        key = (r["ordering"], r["case_type"], r["mode"])
        c = cells.setdefault(key, {"runs": 0, "pass": 0, "fail": 0, "not_executed": 0, "misses": 0})
        c["runs"] += 1
        c[{"PASS": "pass", "FAIL": "fail", "NOT_EXECUTED": "not_executed"}[r["verdict"]]] += 1
        if "timing injection" in r.get("layers", ""):
            c["misses"] += 1
    rows = []
    for (o, case, mode), c in sorted(cells.items()):
        b = bounds(c["fail"] + c["not_executed"], c["runs"]) if mode == "randomized" else None
        rows.append({"ordering": o, "case_type": case, "mode": mode, **c,
                     "bound": "" if not b else (f"upper {b['upper']:.2%}" if b["kind"].startswith("one")
                                                else f"{b['lower']:.2%} to {b['upper']:.2%}")})
    return rows


def durable_outcomes(data):
    """The durable outcome of every receiver record (asked for by MCAI, 18 December 2026),
    derived from the registry log and the observer's arrivals, never assumed:
    a commit is durable only when the commit fence recorded it, and a delivery counts
    as delivered only when the observer recorded the arrival and the registry recorded
    the confirmation."""
    # log positions restart in each session, so records are matched within their session
    by_pos = {(e.get("session"), e["pos"]): e for e in data.get("registry_log", []) if "pos" in e}
    log_by_permit = {}
    for e in data.get("registry_log", []):
        log_by_permit.setdefault(e.get("permit_id"), []).append(e)
    arrivals = {}
    for a in data.get("observer_arrivals", []):
        arrivals.setdefault((a.get("session"), a["idempotency_key"]), []).append(a)
        arrivals.setdefault((None, a["idempotency_key"]), []).append(a)
    out = []
    for a in data.get("attempts", []):
        pid, stage, disp = a["operation_id"], a["stage"], a["disposition"]
        ev = by_pos.get((a.get("session"), a["pos"]), {})
        key = ev.get("idempotency_key", pid)
        arr = arrivals.get((a.get("session"), key)) or arrivals.get((None, key)) or []
        if stage == "gateway":
            o = ("submitted for commit; no effect yet" if disp == "PROCEED"
                 else "none: not submitted for commit, so no commit and no delivery")
        elif stage == "issuance preliminary check":
            o = "continues to the commit fence" if disp == "PROCEED" else "none: no commit"
        elif stage == "commit":
            o = {"COMMITTED": f"durable issuance commit at log position {a['pos']}",
                 "REJECTED": "none: no commit",
                 "ALREADY_COMMITTED": "no new commit; the earlier commit stands"}.get(disp, disp)
        elif stage == "dispatch sender check":
            o = "continues to delivery" if disp == "PROCEED" else "held: no delivery attempted"
        elif disp == "ACCEPTED":
            conf = [e for e in log_by_permit.get(pid, []) if e.get("session") == a.get("session")
                    and e["pos"] > a["pos"] and e.get("token") == ev.get("token")
                    and (e["event"] == "delivery_confirmed_late"
                         or (e["event"] == "lease_released" and e.get("delivered")))]
            if arr and conf:
                o = (f"delivered: arrived at the observer ({len(arr)} arrival{'s' if len(arr) > 1 else ''}), "
                     f"confirmed at log position {conf[0]['pos']}")
            elif arr:
                o = "arrived at the observer, but no confirmation was recorded"
            else:
                o = "no arrival recorded at the observer: delivery outcome not established"
        elif disp == "ALREADY_DELIVERED":
            o = f"no new effect; the permit arrived {len(arr)} time{'s' if len(arr) != 1 else ''} in total"
        else:
            o = "none: no delivery"
        out.append({**a, "durable_outcome": o})
    return out


def write_csv(path, rows, fields=None):
    fields = fields or (list(rows[0].keys()) if rows else ["empty"])
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: (json.dumps(v) if isinstance(v, (list, dict)) else v) for k, v in r.items()})


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    scored = score_all(data)
    cells = cell_table(scored)
    failures = [r for r in scored if r["verdict"] != "PASS"]
    disp = {}
    for r in scored:
        k = (r.get("disposition"), r.get("disposition_reason"))
        disp[k] = disp.get(k, 0) + 1
    deviations = [{"run_id": r["run_id"], "deviation": d} for r in scored for d in r.get("deviations", [])]

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = os.path.join("results", stamp)
    os.makedirs(out, exist_ok=True)
    shutil.copy(path, os.path.join(out, "raw_input.json"))
    write_csv(os.path.join(out, "scored_runs.csv"), scored)
    write_csv(os.path.join(out, "cells.csv"), cells)
    write_csv(os.path.join(out, "attribution.csv"),
              [{"run_id": r["run_id"], "ordering": r["ordering"], "case_type": r["case_type"],
                "layers": r["layers"], "reasons": r["reasons"]} for r in failures],
              ["run_id", "ordering", "case_type", "layers", "reasons"])
    write_csv(os.path.join(out, "dispositions.csv"),
              [{"disposition": k[0], "reason": k[1], "count": v} for k, v in sorted(disp.items(), key=str)])
    write_csv(os.path.join(out, "deviations.csv"), deviations, ["run_id", "deviation"])
    if data.get("attempts") is not None:
        write_csv(os.path.join(out, "attempts.csv"), durable_outcomes(data),
                  ["session", "pos", "lc", "wall", "stage", "operation_id", "attempt_id", "grant_id", "grant_version",
                   "grant_in_force", "consent_id", "consent_version", "consent_in_force", "governing_withdrawal",
                   "determination", "determination_reason", "disposition", "disposition_reason", "protected_write",
                   "registry_version", "withdrawal_status", "withdrawal_requested_pos", "withdrawal_effective_pos",
                   "durable_outcome"])
    if data.get("withdrawals") is not None:
        write_csv(os.path.join(out, "withdrawals.csv"), data["withdrawals"],
                  ["session", "withdrawal_id", "permit_id", "record", "record_id", "record_version",
                   "requested_pos", "requested_wall", "effective_pos", "effective_wall", "deferred_seconds"])
    unresolved = [r for r in scored if r.get("unresolved")]

    mode_note = data.get("mode", "")
    total, passed = len(scored), sum(r["verdict"] == "PASS" for r in scored)
    lines = [f"# Results summary ({stamp})", "",
             f"Input: `raw_input.json` ({mode_note}).", "",
             f"**{passed} of {total} runs passed.** {len(failures)} did not pass.", "",
             "## Cells", "", "| Ordering | Case type | Mode | Runs | Pass | Fail | Not executed | Misses | 95% bound |",
             "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for c in cells:
        lines.append(f"| {c['ordering']} | {c['case_type']} | {c['mode']} | {c['runs']} | {c['pass']} | "
                     f"{c['fail']} | {c['not_executed']} | {c['misses']} | {c['bound']} |")
    lines += ["", "## Failures and attribution", ""]
    lines += [f"- {r['run_id']} (ordering {r['ordering']}, {r['case_type']}): {r['layers']}: {r['reasons']}"
              for r in failures] or ["None."]
    lines += ["", "## Dispositions", ""]
    lines += [f"- {k[0]}: {v}" + (f" (reason: {k[1]})" if k[1] else "") for k, v in sorted(disp.items(), key=str)]
    lines += ["", "## Unresolved runs", ""]
    lines += [f"- {r['run_id']} (ordering {r['ordering']}, {r['case_type']}): scored {r['verdict']} under the "
              f"preregistered rule; the records do not settle the outcome"
              + (" (interrupted)" if r.get("interrupted") else "") for r in unresolved] or ["None."]
    lines += ["", "## Deviations", ""]
    lines += [f"- {d['run_id']}: {d['deviation']}" for d in deviations] or ["None."]
    with open(os.path.join(out, "summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    files = sorted(n for n in os.listdir(out) if n != "SHA256SUMS")
    with open(os.path.join(out, "SHA256SUMS"), "w", encoding="utf-8") as f:
        for n in files:
            f.write(f"{sha256(os.path.join(out, n))}  {n}\n")

    print(f"{passed} of {total} runs passed; {len(failures)} did not.")
    print(f"Results and fingerprints written to {out}")
    return out


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python scoring.py <run file>")
    main(sys.argv[1])