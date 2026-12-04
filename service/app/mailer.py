"""Optional outbound mail: delivers the one-time consent link.

Configured purely via environment (SMTP_HOST etc.). When SMTP_HOST is
empty the service runs in DNS-challenge-only mode and sending is skipped.
"""
from __future__ import annotations

import os
import smtplib
from email.message import EmailMessage

_LINK_MAIL = """Subject: Richiesta di autorizzazione — {grantee}

Ciao,

{grantee} ha chiesto la tua autorizzazione:

    {purpose}

Apri questa pagina per leggere i dettagli e dare (o negare) il consenso:

    {url}

Il link è valido una sola volta e scade il {expires}.
Se non riconosci questa richiesta, ignora questa email.

— nullaosta, servizio di consenso
"""


def smtp_configured() -> bool:
    return bool(os.environ.get("SMTP_HOST", "").strip())


def send_link(to: str, grantee: str, purpose: str, url: str,
              expires: str) -> bool:
    """Send the consent link; returns True when actually delivered."""
    host = os.environ.get("SMTP_HOST", "").strip()
    if not host:
        return False
    port = int(os.environ.get("SMTP_PORT", "587"))
    user = os.environ.get("SMTP_USER", "").strip()
    password = os.environ.get("SMTP_PASS", "").strip()
    sender = os.environ.get("SMTP_FROM", "nullaosta@localhost").strip()
    msg = EmailMessage()
    msg["From"] = f"nullaosta <{sender}>"
    msg["To"] = to
    msg["Subject"] = f"Richiesta di autorizzazione — {grantee}"
    msg.set_content(_LINK_MAIL.format(
        grantee=grantee, purpose=purpose, url=url, expires=expires))
    try:
        with smtplib.SMTP(host, port, timeout=15) as smtp:
            smtp.starttls()
            if user:
                smtp.login(user, password)
            smtp.send_message(msg)
        return True
    except (smtplib.SMTPException, OSError):
        return False
