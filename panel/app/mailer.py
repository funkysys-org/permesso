"""Optional SMTP for scan alerts (same env scheme as nullaosta)."""
from __future__ import annotations

import os
import smtplib
from email.message import EmailMessage


def smtp_configured() -> bool:
    return bool(os.environ.get("SMTP_HOST", "").strip())


SCHEDULE_REASONS = {
    "paused_consent": "consenso mancante o scaduto",
    "paused_plan": "il piano non include più la cadenza",
    "paused_quota": "quota mensile di scansioni esaurita",
}


def send_schedule_notice(to: str, tenant: str, host: str, status: str,
                         target_url: str) -> bool:
    """Tell a tenant user that a schedule needs their attention."""
    host_ = os.environ.get("SMTP_HOST", "").strip()
    if not host_ or not to:
        return False
    port = int(os.environ.get("SMTP_PORT", "587"))
    user = os.environ.get("SMTP_USER", "").strip()
    password = os.environ.get("SMTP_PASS", "").strip()
    sender = os.environ.get("SMTP_FROM", "permesso@localhost").strip()
    reason = SCHEDULE_REASONS.get(status, status)
    msg = EmailMessage()
    msg["From"] = f"permesso <{sender}>"
    msg["To"] = to
    msg["Subject"] = f"[permesso] schedulazione in pausa: {host}"
    msg.set_content(
        f"La schedulazione di {host} è in pausa.\n\n"
        f"Motivo: {reason}.\n\n"
        f"Per riattivarla: {target_url}\n\n"
        f"— permesso platform ({tenant})\n")
    try:
        with smtplib.SMTP(host_, port, timeout=15) as smtp:
            smtp.starttls()
            if user:
                smtp.login(user, password)
            smtp.send_message(msg)
        return True
    except (smtplib.SMTPException, OSError):
        return False


def send_alert(to: str, tenant: str, host: str, scan_url: str,
               new_critical: int, new_high: int) -> bool:
    host_ = os.environ.get("SMTP_HOST", "").strip()
    if not host_ or not to:
        return False
    port = int(os.environ.get("SMTP_PORT", "587"))
    user = os.environ.get("SMTP_USER", "").strip()
    password = os.environ.get("SMTP_PASS", "").strip()
    sender = os.environ.get("SMTP_FROM", "permesso@localhost").strip()
    what = []
    if new_critical:
        what.append(f"{new_critical} CRITICAL")
    if new_high:
        what.append(f"{new_high} HIGH")
    msg = EmailMessage()
    msg["From"] = f"permesso <{sender}>"
    msg["To"] = to
    msg["Subject"] = (f"[permesso] {host}: {' + '.join(what)} nuovi "
                      f"rilievi gravi")
    msg.set_content(
        f"La scansione di {host} ha trovato nuovi rilievi gravi:\n\n"
        f"    {' + '.join(what)}\n\n"
        f"Report e piano di remediation:\n    {scan_url}\n\n"
        f"— permesso platform ({tenant})\n")
    try:
        with smtplib.SMTP(host_, port, timeout=15) as smtp:
            smtp.starttls()
            if user:
                smtp.login(user, password)
            smtp.send_message(msg)
        return True
    except (smtplib.SMTPException, OSError):
        return False
