# Runbook: running the examination

Plain steps for setting up the server, alerts and backups, and for running
sessions. Nothing here makes a call to Harmonic until the step that says so.

---

## 1. The server (Azure for Students, free)

**Sign up** at azure.microsoft.com/free/students with your university email
(andrew.okello@students.mak.ac.ug). No credit card is needed.

**Create the machine** (portal.azure.com, then *Virtual machines*, then *Create*):

| Setting | Choose |
| --- | --- |
| Image | Ubuntu Server 24.04 LTS |
| Size | B1s (1 vCPU, 1 GB). It's in the free monthly hours |
| Region | East US |
| Authentication | SSH public key (not a password) |
| Username | azureuser |
| Inbound ports | SSH (22) only |
| Auto-shutdown | Off |

When it asks, download the private key file (`.pem`). Keep it in
`C:\research\evidence\azure\` and never share it.

**Connect** from PowerShell on your laptop:

```
ssh -i C:\research\evidence\azure\examvm.pem azureuser@<server IP>
```

**Install** (on the server):

```
sudo apt update && sudo apt install -y python3-venv git tmux
timedatectl          # must say: System clock synchronized: yes
```

**Get the code.** Make a read-only key for the private repo:

```
ssh-keygen -t ed25519 -f ~/.ssh/repo_key -N ""
cat ~/.ssh/repo_key.pub
```

Add the printed key on GitHub under *repo, Settings, Deploy keys*. Leave
"Allow write access" unticked. Then:

```
GIT_SSH_COMMAND="ssh -i ~/.ssh/repo_key" git clone git@github.com:OkelloAndrewPeters/temporal-standing-examination.git
cd temporal-standing-examination
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python test_foundation.py && python test_pipeline.py && python test_scoring.py
```

**Secrets and MCAI files.** These are copied from the laptop and never put in
git. Copy the signer public key, once MCAI provides it, the same way:

```
scp -i C:\research\evidence\azure\examvm.pem C:\research\evidence\harmonic_signer_public_key.pem azureuser@<IP>:~/evidence/
```

Run `mkdir ~/evidence` on the server first. Then on the server:

```
cp .env.example .env && nano .env      # fill in the values
chmod 600 .env
```

---

## 2. Alerts to your phone (Telegram, free)

1. In Telegram, open **@BotFather**, send `/newbot`, and follow the steps. Copy the token.
2. Send any message to your new bot.
3. In a browser, open `https://api.telegram.org/bot<TOKEN>/getUpdates` and find `"chat":{"id": ...}`.
4. Put the token and the id in `.env` as `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`.
5. Test it: `python notify.py "hello from the server"`. The message should reach your phone.

**Email backup (optional).** Use Gmail with an *app password* (Google
Account, Security, App passwords), never your real password. Fill in the
`ALERT_EMAIL_*` values.

**Dead-machine alarm.** If the server itself dies, it can't send an alert, so an
outside service watches for silence:

1. Sign up free at healthchecks.io and create a check (period 5 minutes, grace 5 minutes).
2. Under *Integrations*, add your email and Telegram.
3. Copy the check's ping URL into `.env` as `HEALTHCHECK_URL`.

A running session pings every minute. If the pings stop, you get alerted.

**What alerts you get:** a session starting or closing (with progress and call
count), a crashed session salvaged, Harmonic errors or slowness, 5 failed calls
in a row (the session pauses itself), calls reaching 90% of 40,000, the clock
losing sync, and low disk space.

---

## 3. Backups

Every session ends with a backup: a dated zip of `exam_state/` (plan, ledger,
all session records), with fingerprints inside and alongside. To copy the
backups to your laptop, from PowerShell:

```
scp -i C:\research\evidence\azure\examvm.pem -r azureuser@<IP>:~/temporal-standing-examination/backups C:\research\evidence\
```

Then drag the new zip into a Google Drive folder, so there are three copies:
the server, the laptop and Drive. Do this after every session.

---

## 4. The December connectivity check (from the server)

Run it from the machine the examination will use, so the measured speed and
capacity match the real runs. Only at the time agreed with Tim:

```
python connectivity_check.py --confirm-sheet-signed
```

It makes 24 calls (the cap is 50), builds each request fresh with the Python
port of MCAI's generator, and keeps every receipt out of the receiver and
observer. If MCAI gives the signer public key during the check, put its path in
`HARMONIC_PUBLIC_KEY_FILE` before running. Otherwise verify afterwards:

```
python connectivity_check.py --verify-record connectivity_runs/<stamp>/connectivity_check.json --public-key <key.pem>
```

If the first call reports `execution_service_outside_project_binding`, the
script stops after 1 call: agree the service code with MCAI before trying again.

Copy the `connectivity_runs/` folder to the evidence folder (as in step 3).

---

## 5. Freezing the plan (before the pre-registration is final)

```
python examination.py plan
```

This writes the 19,500-run plan with every seed, and prints its SHA-256.
Record that fingerprint in the pre-registration and set `PLAN_SHA256` in `.env`.
The plan is never rewritten.

---

## 6. Running sessions (4 to 29 January 2027)

Always run inside tmux, so the session survives you disconnecting:

```
tmux new -s exam
source .venv/bin/activate
python examination.py run --real --confirm-preregistration-published --max-runs 1300
```

Detach with `Ctrl+B`, then `D`. Reattach later with `tmux attach -t exam`.

| To... | Do |
| --- | --- |
| See progress | `python examination.py status` |
| Stop gently | `touch STOP` in the repo folder. Running runs finish, windows close, records are saved. Delete `STOP` before the next session |
| Continue after any stop or crash | start a new session with the same command. It saves any interrupted session's records first |
| Score at the end | `python examination.py combine`, then `python scoring.py exam_state/examination_input.json` |

Real sessions refuse to start before 4 January 2027, without
`--confirm-preregistration-published`, if the plan has changed, if the clock
isn't synchronized, or if settings are missing. No run starts after 23:56 UTC
on 29 January 2027, so every release falls before the 23:58 cutoff.

**Pace:** the signed sheet plans about 2,700 calls per working day. Each run
makes about 2 calls, so `--max-runs 1300` keeps a session to one day's planned
volume. With 4 lanes, that takes roughly 1 to 2 hours. The default session
time limit is 6 hours, whichever comes first.

---

## 7. Practising first (stand-in, no Harmonic calls)

```
python examination.py plan --dev --repeat 1 --randomized 2
python examination.py run --dev --minutes 5
python examination.py combine --dev
python scoring.py dev_exam_state/examination_input.json
```
