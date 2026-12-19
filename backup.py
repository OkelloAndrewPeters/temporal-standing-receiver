"""
Backups of examination records.

Makes a dated zip of exam_state/ (the plan, the ledger and every session's
records), with a SHA-256 fingerprint for each file inside and for the zip
itself. Then, if BACKUP_RCLONE_REMOTE is set in .env (for example
"gdrive:examination-backups"), copies the zip there with rclone.

  python backup.py

Run automatically at the end of every session; can also be run by hand.
"""

import hashlib
import os
import shutil
import subprocess
import zipfile
from datetime import datetime, timezone

from harmonic_real import load_env

STATE = "exam_state"
BACKUPS = "backups"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def make_backup(state=STATE, backups=BACKUPS):
    load_env()
    if not os.path.isdir(state):
        return None, "nothing to back up yet"
    os.makedirs(backups, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    zpath = os.path.join(backups, f"exam_state_{stamp}.zip")
    sums = []
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for root, _, files in os.walk(state):
            for n in sorted(files):
                p = os.path.join(root, n)
                if n.endswith((".db-wal", ".db-shm")):
                    continue  # databases are copied consistently below
                if n.endswith(".db"):
                    import sqlite3
                    tmp = p + ".backup"
                    src = sqlite3.connect(p)
                    dst = sqlite3.connect(tmp)
                    src.backup(dst)
                    src.close()
                    dst.close()
                    arc = os.path.relpath(p, os.path.dirname(state))
                    sums.append(f"{sha256(tmp)}  {arc}")
                    z.write(tmp, arc)
                    os.remove(tmp)
                else:
                    arc = os.path.relpath(p, os.path.dirname(state))
                    sums.append(f"{sha256(p)}  {arc}")
                    z.write(p, arc)
        z.writestr("SHA256SUMS", "\n".join(sums) + "\n")
    digest = sha256(zpath)
    with open(zpath + ".sha256", "w") as f:
        f.write(f"{digest}  {os.path.basename(zpath)}\n")

    remote = os.environ.get("BACKUP_RCLONE_REMOTE")
    where = zpath
    if remote and shutil.which("rclone"):
        r = subprocess.run(["rclone", "copy", zpath, remote], capture_output=True, text=True)
        subprocess.run(["rclone", "copy", zpath + ".sha256", remote], capture_output=True, text=True)
        where += f" and {remote}" if r.returncode == 0 else f" (rclone copy to {remote} FAILED)"
    return zpath, f"backup {os.path.basename(zpath)} (SHA-256 {digest[:16]}...) saved to {where}"


if __name__ == "__main__":
    path, msg = make_backup()
    print(msg)
