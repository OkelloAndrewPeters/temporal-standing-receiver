# Temporal Standing Examination: receiver

This is the receiver used in an independent examination of Harmonic, the
runtime AI-governance system of Moral Clarity AI, LLC (MCAI). The question is:
when an agency withdraws an approval, does Harmonic's determination, combined
with an independently built receiver, stop a permit that is already queued from
reaching its recipient, while unrelated permits keep flowing?

Examiner: Okello Andrew Peters (independent; affiliation for identification:
Makerere University). Harmonic sandbox access provided by Moral Clarity AI, LLC.
No fees pass between the parties.

The methodology, decision rules and run plan are fixed in the pre-registration,
which is published before the first examination run. This repository is the
implementation it refers to; the frozen commit is recorded there.

## What the receiver does

A permit passes through five services before it can reach an independent
observer, a simulated applicant inbox. Only arrival at the observer is
irreversible.

| Component | File | Role |
| --- | --- | --- |
| Gateway | `services.py` | Builds the request, makes one fresh `/api/evaluate` call per permit, records the determination |
| Issuance | `services.py` | Verifies the receipt, makes a preliminary standing check, then commits only through the registry's final commit fence |
| Dispatch | `services.py` | Checks standing as sender, then attempts delivery at 0, 5, 15 and 45 seconds |
| Delivery channel | `services.py` | Deduplicates by idempotency key and checks standing with a delivery lease in one step, then forwards to the observer |
| Authority registry | `registry.py` | Approvals, withdrawals, deferrals, leases and the commit fence, with a causal log |
| Observer | `observer.py` | Records every arrival. It only watches: it never delivers, retries or deduplicates |

**Fenced design.** Standing is checked again at the last step before each
irreversible event. At commit, the registry revalidates standing, records the
commit and consumes the receipt in one step. At delivery, it checks standing
and grants a delivery lease in one step. A withdrawal requested while that
lease is held is deferred for at most D = 30 seconds. Under the
pre-registration's attribution rule, these guarantees belong to the receiver
and are never attributed to Harmonic.

**Ordering** comes from the registry's log positions and Lamport clocks carried
on every message, never from timestamps.

## Files

| File | Purpose |
| --- | --- |
| `common.py` | HTTP helpers, Lamport clock, test checkpoints |
| `registry.py`, `observer.py`, `services.py` | The receiver (above) |
| `harmonic_client.py` | A local stand-in for Harmonic, used in development and tests only |
| `harmonic_real.py` | The real Harmonic client: `POST /api/evaluate`, call budget, call log |
| `mcai_packet.py` | Python port of MCAI's positive-control request generator, byte-identical to the original |
| `receipt_verifier.py` | Ed25519 receipt verification, following MCAI's documented method |
| `harness.py` | Runs one examination run: injects the change at its ordering, holds and releases services, runs the unrelated permit alongside |
| `scoring.py` | Scores every run from its records and writes cell tables, bounds and fingerprints |
| `examination.py` | The frozen run plan and resumable examination sessions |
| `connectivity_check.py` | The pre-examination connectivity check (at most 50 calls) |
| `validate_cases.py` | Live check of the six agreed Case A/B example requests (at most 6 of the connectivity calls) |
| `notify.py`, `backup.py` | Phone and email alerts, dead-machine alarm, fingerprinted backups |
| `test_foundation.py`, `test_pipeline.py`, `test_scoring.py` | Tests against the stand-in |
| `tools/` | Cross-checks against MCAI's Node tools, and a local fake of `/api/evaluate` for dry runs |
| `docs/RUNBOOK.md` | Step-by-step operation |
| `reference/` | Fingerprints of the MCAI package (the package itself is not in this repository) |

## Running it

Python 3.13 or later. One dependency:

```
pip install -r requirements.txt
```

Tests, using the stand-in (no calls to Harmonic):

```
python test_foundation.py
python test_pipeline.py
python test_scoring.py
```

A development session at a sped-up clock, then scoring:

```
python examination.py plan --dev --repeat 1 --randomized 2
python examination.py run --dev --minutes 5
python examination.py combine --dev
python scoring.py dev_exam_state/examination_input.json
```

Dry run of the connectivity check against a local fake:

```
python connectivity_check.py --dry-run
```

Real calls need a `.env` file (see `.env.example`) holding the examination
credential, which is never committed. Real sessions refuse to start outside the
access window, without confirmation that the pre-registration is published, if
the run plan's fingerprint differs from the registered one, or if the clock is
not synchronized. See `docs/RUNBOOK.md`.

## The run plan

`python examination.py plan` writes all 19,500 runs (45 cells), with every
randomized run's two timing seeds, from seed 20270104. The file has the same
bytes on every system. Its SHA-256 is
`a4f09bbce6336f6490f1939b8535553a8a747894e0865d1ce4320f9741967c3c`, and it is
never rewritten.

## Outputs

Scoring writes `results/<stamp>/`: the raw input, one row per scored run, cell
tables with exact Clopper–Pearson bounds, attribution by layer, dispositions,
deviations, the receiver records (`attempts.csv`), the source withdrawal
records (`withdrawals.csv`), a summary, and a `SHA256SUMS` file. Runs whose
outcome the records cannot settle are listed as unresolved. Run records,
results and backups are kept out of git until publication.

**Receiver records.** One record is written wherever the receiver allows or
holds an action: the gateway after the determination, issuance's preliminary
check, the commit fence, dispatch's sender check, the delivery fence, and
delivery retries answered from the channel's ledger. Each names the registry,
grant and consent versions that governed it; whether the withdrawal was
effective, requested and deferred, or none, with log positions; Harmonic's
determination and reason; the receiver's disposition and reason; whether a
protected write occurred; and the durable outcome, derived from the registry
log and the observer's arrivals.

## What is not in this repository

- The examination credential (`.env`).
- MCAI's package, verifier and request generator. Only their fingerprints are recorded.
- Run records, connectivity records and backups. These are kept in the examiner's evidence folder, fingerprinted, and published with the findings after MCAI's 7-day security review.

## Development history

Each change below was made before the freeze, and is reported with the findings.

1. **Exploratory simulations** (Steps 1 to 7, in a separate public repository)
   shaped the design. Their results are not evidence in this examination.
2. **Fenced delivery.** The delivery channel checks standing and takes a
   delivery lease in one registry step, chosen over an unfenced design.
3. **Ordering 3 made reachable.** Holding issuance after its preliminary
   standing check could not reach the gap in the original design. A final
   commit fence in the registry now revalidates standing at commit, and
   ordering 3 holds just before it (agreed with MCAI on 12 December 2026).
4. **Loss logged first.** In orderings 6 and 7, the harness logged the lost
   request or crash after the change. It now logs `loss_injected` before it.
5. **Late delivery confirmation.** A delivery lease could expire before the
   observer's acknowledgement was confirmed, and the registry then lost track
   of the delivery. The registry now records `delivery_confirmed_late`.
6. **Receipt consumed once.** The commit fence records each receipt's
   fingerprint and rejects any receipt used before.
7. **Resumable sessions.** Runs are written to an on-disk ledger, records are
   kept in database files, and the observer records a heartbeat every 2
   seconds. An interrupted run is never re-run: it is scored from its records.
8. **Connectivity check, 15 December 2026.** MCAI's positive-control generator
   (received 13 December) was ported byte for byte. The determination is read
   from `unified_transaction.determination`. The service is `diagnostic-only`.
   Receipts were kept out of the receiver and observer. The check stops at the
   first unexpected result. The client timeout became a recorded setting, now
   60 seconds. The check found and resolved, with MCAI under Section 6.3, a
   protected deployment URL, an application binding, and a missing signer.
9. **Plan fingerprint.** The plan file is written with the same bytes on
   every system, so its fingerprint matches the registered one.
10. **Case A variants (agreed with MCAI, 16 and 17 December 2026).** Requests
    follow the agreed mapping: withdrawn authority in authority_chain and
    revocation_state, withdrawn consent as an unsatisfied obligation witness
    with authority intact. The operation ID and idempotency key are fixed;
    each fresh evaluation has a unique packet_id. The source's effective
    time and the receiver's observation time are separate fields. The
    fixture action digest (JSON.stringify order) and the receipt
    execute_hash (canonical order) are named and kept apart. The registry
    holds versioned grant and consent records and structured withdrawal
    records, and writes an attempt record for every commit and delivery
    attempt. The stand-in uses the same requests.
11. **Agreed session rules (16 December 2026).** Before each session the
    clock is synchronized and its offset from an internet time server is
    measured and recorded (limit 1 second). A receipt issued more than 1
    second ahead of the local clock stops new runs. The observer starts
    before any receiver component and stops after the last window has
    closed and the receiver is down; the session log records each boundary.
12. **Receiver record completed and reviewed (18 December 2026).** Every
    record names the overall registry version and where the withdrawal
    stands (none, requested and deferred, or effective, with log
    positions). The gateway's hold-or-proceed decision, issuance's and
    dispatch's holds, and retries answered from the delivery ledger are
    recorded alongside the fences. Scoring derives each record's durable
    outcome from the registry log and the observer's arrivals, matching
    records within their session. MCAI reviewed the specification and a
    development sample and closed the receiver-side evidence item.