"""
Alerts to the examiner's phone and email, and a dead-machine alarm.

Settings come from .env (all optional; with none set, alerts print to the screen):

  TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID   phone alerts through a Telegram bot
  ALERT_EMAIL_TO, ALERT_EMAIL_FROM,       backup alerts by email (for Gmail, an
  ALERT_SMTP_PASSWORD                     app password, never the account password)
  ALERT_SMTP_HOST (default smtp.gmail.com), ALERT_SMTP_PORT (default 465)
  HEALTHCHECK_URL                         a free healthchecks.io check: pinged every
                                          minute; if the pings stop (machine off,
                                          crash, no internet), healthchecks.io alerts you

Alerts never contain the API key or any credential.

Test:  python notify.py "test message"
"""

import json
import os
import smtplib
import ssl
import sys
import urllib.parse
import urllib.request
from email.message import EmailMessage

from harmonic_real import load_env


def _telegram(text):
    token, chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
    if not (token and chat):
        return False
    data = urllib.parse.urlencode({"chat_id": chat, "text": text}).encode()
    with urllib.request.urlopen(f"https://api.telegram.org/bot{token}/sendMessage", data=data, timeout=15) as r:
        return json.loads(r.read()).get("ok", False)


def _email(text):
    to, frm, pw = (os.environ.get(k) for k in ("ALERT_EMAIL_TO", "ALERT_EMAIL_FROM", "ALERT_SMTP_PASSWORD"))
    if not (to and frm and pw):
        return False
    msg = EmailMessage()
    msg["Subject"] = "[Examination] " + text.splitlines()[0][:80]
    msg["From"], msg["To"] = frm, to
    msg.set_content(text)
    host = os.environ.get("ALERT_SMTP_HOST", "smtp.gmail.com")
    port = int(os.environ.get("ALERT_SMTP_PORT", "465"))
    with smtplib.SMTP_SSL(host, port, context=ssl.create_default_context(), timeout=20) as s:
        s.login(frm, pw)
        s.send_message(msg)
    return True


def alert(text, email_too=False):
    """Send an alert. Never raises: a failed alert must not stop the examination."""
    print(f"[alert] {text}")
    sent = False
    try:
        sent = _telegram(text)
    except Exception as e:
        print(f"[alert] Telegram failed: {type(e).__name__}")
    if email_too or not sent:
        try:
            sent = _email(text) or sent
        except Exception as e:
            print(f"[alert] email failed: {type(e).__name__}")
    return sent


def ping(suffix=""):
    """Dead-machine alarm: tell healthchecks.io we are alive ('/start', '/fail' or '')."""
    url = os.environ.get("HEALTHCHECK_URL")
    if not url:
        return
    try:
        urllib.request.urlopen(url.rstrip("/") + suffix, timeout=10).read()
    except Exception:
        pass


if __name__ == "__main__":
    load_env()
    msg = " ".join(sys.argv[1:]) or "Test alert from the examination receiver."
    ok = alert(msg, email_too=True)
    ping()
    print("sent" if ok else "not sent: check the TELEGRAM_* or ALERT_* settings in .env")
