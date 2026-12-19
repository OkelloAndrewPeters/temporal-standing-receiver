"""
Cross-check: the Python port (mcai_packet.py) against MCAI's Node generator.

Runs the Node generator, then rebuilds the same request in Python with the same
permit ID, time and service, and compares the two byte for byte (as JSON).
Needs Node.js. Makes no network calls.

  python tools/xcheck_packet.py C:\\research\\evidence\\positive-control\\Andrew-Positive-Control.cjs
"""

import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from mcai_packet import build_positive_control


def main(generator):
    ok = True
    for service in (None, "another-service-code"):
        args = ["node", generator] + ([service] if service else [])
        node = json.loads(subprocess.run(args, capture_output=True, text=True, check=True).stdout)
        py = build_positive_control(node["packet_id"], service, node["authority_chain"]["last_verified_at"])
        same = json.dumps(node) == json.dumps(py)  # same keys, same order, same values
        ok &= same
        print(f"service={service or 'default'}: {'IDENTICAL' if same else 'DIFFERENT'}")
        if not same:
            for k in node:
                if node[k] != py.get(k):
                    print(f"  differs in: {k}")
    print("ALL CHECKS AGREE" if ok else "MISMATCH")
    return ok


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python tools/xcheck_packet.py <path to Andrew-Positive-Control.cjs>")
    raise SystemExit(0 if main(sys.argv[1]) else 1)
