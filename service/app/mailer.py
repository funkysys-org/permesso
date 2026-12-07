"""Optional outbound mail: delivers the one-time consent link.

Configured purely via environment (SMTP_HOST etc.). When SMTP_HOST is
empty the service runs in DNS-challenge-only mode and sending is skipped.
The email is self-sufficient: it carries the DNS challenge (when the
target has one) and the one-time link. Approval itself always happens
on the consent page (POST) — never by opening the link — because mail
security scanners pre-open links.
"""
from __future__ import annotations

import html
import os
import smtplib
from email.message import EmailMessage

_LINK_TEXT = """Ciao,

{grantee} ha chiesto la tua autorizzazione:

    {purpose}

Apri questa pagina per leggere i dettagli e autorizzare o rifiutare:

    {url}

{txt_block}
Il link è valido una sola volta e scade il {expires}.
Se non riconosci questa richiesta, ignora questa email.

— nullaosta, servizio di consenso
"""

_LINK_HTML = """<html><body style="font-family:system-ui,sans-serif;
max-width:560px;margin:0 auto;color:#1a2332">
<h2 style="color:#14273d">Richiesta di autorizzazione</h2>
<p><b>{grantee}</b> ha chiesto la tua autorizzazione:</p>
<p>{purpose}</p>
{txt_block}
<p style="margin:24px 0"><a href="{url}" style="background:#14273d;
color:#fff;padding:12px 22px;border-radius:6px;text-decoration:none;
display:inline-block">Apri la richiesta</a></p>
<p style="color:#5b6470;font-size:.9rem">Il link è valido una sola volta
e scade il {expires}.<br>Se non riconosci questa richiesta, ignora
questa email.</p>
</body></html>"""


def smtp_configured() -> bool:
    return bool(os.environ.get("SMTP_HOST", "").strip())


def _txt_text(txt_name: str | None, txt_value: str | None) -> str:
    if not txt_name or not txt_value:
        return ""
    return ("Se preferisci verificare via DNS, pubblica questo record "
            f"sul dominio:\n\n    {txt_name}  TXT  \"{txt_value}\"\n")


def _txt_html(txt_name: str | None, txt_value: str | None) -> str:
    if not txt_name or not txt_value:
        return ""
    return ("<p>Se preferisci verificare via DNS, pubblica questo record "
            "sul dominio:</p>"
            f"<pre>{html.escape(txt_name)} TXT &quot;"
            f"{html.escape(txt_value)}&quot;</pre>")


def build_message(to: str, grantee: str, purpose: str, url: str,
                  expires: str, txt_name: str | None = None,
                  txt_value: str | None = None) -> EmailMessage:
    sender = os.environ.get("SMTP_FROM", "nullaosta@localhost").strip()
    msg = EmailMessage()
    msg["From"] = f"nullaosta <{sender}>"
    msg["To"] = to
    msg["Subject"] = f"Richiesta di autorizzazione — {grantee}"
    msg.set_content(_LINK_TEXT.format(
        grantee=grantee, purpose=purpose, url=url, expires=expires,
        txt_block=_txt_text(txt_name, txt_value)))
    msg.add_alternative(_LINK_HTML.format(
        grantee=html.escape(grantee), purpose=html.escape(purpose),
        url=html.escape(url), expires=html.escape(expires),
        txt_block=_txt_html(txt_name, txt_value)), subtype="html")
    return msg


def send_link(to: str, grantee: str, purpose: str, url: str,
              expires: str, txt_name: str | None = None,
              txt_value: str | None = None) -> bool:
    """Send the consent link; returns True when actually delivered."""
    host = os.environ.get("SMTP_HOST", "").strip()
    if not host:
        return False
    port = int(os.environ.get("SMTP_PORT", "587"))
    user = os.environ.get("SMTP_USER", "").strip()
    password = os.environ.get("SMTP_PASS", "").strip()
    msg = build_message(to, grantee, purpose, url, expires,
                        txt_name, txt_value)
    try:
        with smtplib.SMTP(host, port, timeout=15) as smtp:
            smtp.starttls()
            if user:
                smtp.login(user, password)
            smtp.send_message(msg)
        return True
    except (smtplib.SMTPException, OSError):
        return False