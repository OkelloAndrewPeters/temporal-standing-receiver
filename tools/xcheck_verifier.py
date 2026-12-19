"""Cross-check the Python receipt verifier against MCAI's Node verifier.
Uses a throwaway test key, never Harmonic's. Usage:
  python tools/xcheck_verifier.py <path to harmonic-secure-execution-verifier.js>"""
import base64, json, os, subprocess, sys, tempfile
from datetime import datetime, timedelta, timezone
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from receipt_verifier import canonicalize, execute_hash, verify_receipt

key = Ed25519PrivateKey.generate()
pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                    serialization.PublicFormat.SubjectPublicKeyInfo).decode()
NOW = datetime(2027, 1, 5, 12, 0, 0, tzinfo=timezone.utc)
iso = lambda t: t.isoformat().replace("+00:00", "Z")
EXEC = {"permit": "p-1", "action": "issue_building_permit", "fee": 1.0, "ratio": 0.00001,
        "tiny": 1e-7, "huge": 1e21, "names": ["Okello", "Zlomké", "日本"], "nested": {"b": [3, 2.5], "a": None}}

def make(issued=-1, life=30, tamper=None, **over):
    r = {"version": "1.0.0", "decision": "PERMIT", "service": "permit-portal",
         "issued_at": iso(NOW + timedelta(seconds=issued)),
         "expires_at": iso(NOW + timedelta(seconds=issued + life)),
         "execute_hash": execute_hash(EXEC), "idempotency_key": "idem-1",
         "extra": {"z": 1.5, "é": "ü", "a": [1, 2.0, -0.5]}, **over}
    r["signature"] = base64.b64encode(key.sign(canonicalize(r).encode())).decode()
    if tamper:
        r.update(tamper)
    return base64.b64encode(json.dumps(r).encode()).decode()

cases = [
    ("valid", make(), "permit-portal", EXEC),
    ("wrong service", make(), "other-service", EXEC),
    ("wrong version", make(version="2.0.0"), "permit-portal", EXEC),
    ("not a permit", make(decision="DENY"), "permit-portal", EXEC),
    ("expired 5 s ago", make(issued=-35), "permit-portal", EXEC),
    ("expired 15 s ago", make(issued=-45), "permit-portal", EXEC),
    ("issued 5 s in future", make(issued=5), "permit-portal", EXEC),
    ("issued 15 s in future", make(issued=15), "permit-portal", EXEC),
    ("tampered after signing", make(tamper={"service": "permit-portal", "idempotency_key": "idem-2"}), "permit-portal", EXEC),
    ("execute changed", make(), "permit-portal", {**EXEC, "permit": "p-2"}),
    ("garbage header", "not-base64-json", "permit-portal", EXEC),
]
numbers = [1.0, 2.5, -0.5, 1e-7, 0.00001, 0.000001, 1e21, 1e20, 123456789.125, 5e-324, 1.7976931348623157e308, 0.1 + 0.2, 100, -0.0]

with tempfile.TemporaryDirectory() as d:
    path = os.path.join(d, "cases.json")
    json.dump({"pem": pem, "numbers": numbers, "cases": [
        {"name": n, "header": h, "service": s, "execute": e, "now": iso(NOW)} for n, h, s, e in cases]},
        open(path, "w"))
    node = json.loads(subprocess.run(["node", os.path.join(os.path.dirname(__file__), "node_verify.js"),
                                      os.path.abspath(sys.argv[1]), path],
                                     capture_output=True, text=True, check=True).stdout)

ok_all = True
print("Number formatting (JavaScript vs Python):")
for x, js in zip(numbers, node["numbers"]):
    py = canonicalize(x)
    same = js == py
    ok_all &= same
    print(f"  [{'ok  ' if same else 'DIFF'}] {repr(x):>26}  js={js}  py={py}")

print("\nReceipts, with the verifier's default 10 s skew both ways (must match Node exactly):")
for (name, h, s, e), n in zip(cases, node["results"]):
    p = verify_receipt(h, pem, s, e, now=NOW, expiry_grace=10, not_yet_valid_tolerance=10)
    same = p["ok"] == n["ok"] and (p.get("reason") == n["reason"])
    ok_all &= same
    print(f"  [{'ok  ' if same else 'DIFF'}] {name:<24} node={n['ok']}/{n['reason']}  python={p['ok']}/{p.get('reason')}")

print("\nExamination rule (zero expiry grace, 10 s not-yet-valid tolerance):")
for name, h, s, e in cases:
    if "expired" in name or "future" in name or name == "valid":
        p = verify_receipt(h, pem, s, e, now=NOW)
        print(f"  {name:<24} -> {p['ok']}/{p.get('reason')}")
expect = {"valid": True, "expired 5 s ago": False, "issued 5 s in future": True, "issued 15 s in future": False}
strict_ok = all(verify_receipt(h, pem, s, e, now=NOW)["ok"] == expect[n] for n, h, s, e in cases if n in expect)
ok_all &= strict_ok
print(f"\n{'ALL CHECKS AGREE' if ok_all else 'MISMATCH FOUND'}")
sys.exit(0 if ok_all else 1)
