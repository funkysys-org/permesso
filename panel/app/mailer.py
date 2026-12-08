"""Optional SMTP for scan alerts (same env scheme as nullaosta)."""
from __future__ import annotations

import os
import smtplib
from email.message import EmailMessage

from . import i18n


def smtp_configured() -> bool:
    return bool(os.environ.get("SMTP_HOST", "").strip())


SCHEDULE_REASONS = {
    "paused_consent": "consenso mancante o scaduto",
    "paused_plan": "il piano non include più la cadenza",
    "paused_quota": "quota mensile di scansioni esaurita",
}


def send_schedule_notice(to: str, tenant: str, host: str, status: str,
                         target_url: str, lang: str = "it") -> bool:
    """Tell a tenant user that a schedule needs their attention."""
    host_ = os.environ.get("SMTP_HOST", "").strip()
    if not host_ or not to:
        return False
    port = int(os.environ.get("SMTP_PORT", "587"))
    user = os.environ.get("SMTP_USER", "").strip()
    password = os.environ.get("SMTP_PASS", "").strip()
    sender = os.environ.get("SMTP_FROM", "permesso@localhost").strip()
    lang = i18n.normalize(lang)
    reason = i18n.translate(SCHEDULE_REASONS.get(status, status), lang)
    msg = EmailMessage()
    msg["From"] = f"permesso <{sender}>"
    msg["To"] = to
    msg["Subject"] = i18n.translate(
        "[permesso] schedulazione in pausa: {host}", lang, host=host)
    msg.set_content(i18n.translate(
        "La schedulazione di {host} è in pausa.\n\n"
        "Motivo: {reason}.\n\n"
        "Per riattivarla: {url}\n\n"
        "— permesso platform ({tenant})\n",
        lang, host=host, reason=reason, url=target_url, tenant=tenant))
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
               new_critical: int, new_high: int, lang: str = "it") -> bool:
    host_ = os.environ.get("SMTP_HOST", "").strip()
    if not host_ or not to:
        return False
    port = int(os.environ.get("SMTP_PORT", "587"))
    user = os.environ.get("SMTP_USER", "").strip()
    password = os.environ.get("SMTP_PASS", "").strip()
    sender = os.environ.get("SMTP_FROM", "permesso@localhost").strip()
    lang = i18n.normalize(lang)
    what = []
    if new_critical:
        what.append(f"{new_critical} CRITICAL")
    if new_high:
        what.append(f"{new_high} HIGH")
    msg = EmailMessage()
    msg["From"] = f"permesso <{sender}>"
    msg["To"] = to
    msg["Subject"] = i18n.translate(
        "[permesso] {host}: {what} nuovi rilievi gravi",
        lang, host=host, what=" + ".join(what))
    msg.set_content(i18n.translate(
        "La scansione di {host} ha trovato nuovi rilievi gravi:\n\n"
        "    {what}\n\n"
        "Report e piano di remediation:\n    {url}\n\n"
        "— permesso platform ({tenant})\n",
        lang, host=host, what=" + ".join(what), url=scan_url,
        tenant=tenant))
    try:
        with smtplib.SMTP(host_, port, timeout=15) as smtp:
            smtp.starttls()
            if user:
                smtp.login(user, password)
            smtp.send_message(msg)
        return True
    except (smtplib.SMTPException, OSError):
        return False
