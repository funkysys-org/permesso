"""nullaosta — consent authority (FastAPI service).

A general authorization service: a grantee asks for consent, the grantor
grants it through a verifiable challenge (DNS TXT = domain control, or a
one-time emailed link = person assent), and the service issues signed,
tamper-evident artifacts. The first application profile is "permesso-scan"
(its output is exactly the .auth.json permesso's gate verifies); any other
subject gets a signed generic receipt.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import html as _html
import json
import os
import time
from dataclasses import dataclass

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel

from permesso import ed25519

from . import dnsquery, mailer
from .store import Store, utcnow

PAGE_CSS = """
body{font-family:system-ui,sans-serif;max-width:680px;margin:40px auto;padding:0 20px;color:#1a2332}
h1{font-size:1.5rem}h2{font-size:1.05rem;margin-top:1.6rem}
code{background:#f1f4f8;padding:2px 6px;border-radius:4px;word-break:break-all;display:block;margin:6px 0;font-size:.85rem}
.box{border:1px solid #d8e0ea;border-radius:10px;padding:16px 20px;margin:14px 0}
button{background:#14273d;color:#fff;border:0;padding:10px 18px;border-radius:6px;font-size:1rem;cursor:pointer}
input[type=email]{width:100%;padding:9px;border:1px solid #c6d0dd;border-radius:6px;margin:8px 0}
.muted{color:#5b6470;font-size:.85rem}.ok{color:#2e7d32;font-weight:600}
"""

LOGO = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="26" '
        'height="26" role="img" aria-label="Permesso logo" '
        'style="vertical-align:-5px"><rect width="512" height="512" rx="112" '
        'fill="#0E1B2C"/><g fill="none" stroke="#F4F7FA" stroke-width="28" '
        'stroke-linecap="round" stroke-linejoin="round"><path d="M96 176V136Q96 '
        '96 136 96H176"/><path d="M336 96H376Q416 96 416 136V176"/><path '
        'd="M416 336V376Q416 416 376 416H336"/><path d="M176 416H136Q96 416 96 '
        '376V336"/></g><path transform="translate(0 -3)" fill="#2EE6A6" '
        'd="M222.500 273.600A72 72 0 1 1 289.500 273.600L311 366Q314 380 300 '
        '380H212Q198 380 201 366Z"/></svg>')

FAVICON = ('<link rel="icon" href="data:image/svg+xml;base64,'
           'PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA1MTIgNTEyIiB3aWR0aD0iNTEyIiBoZWlnaHQ9IjUxMiIgcm9sZT0iaW1nIiBhcmlhLWxhYmVsPSJQZXJtZXNzbyBsb2dvIj48cmVjdCB3aWR0aD0iNTEyIiBoZWlnaHQ9IjUxMiIgcng9IjExMiIgZmlsbD0iIzBFMUIyQyIvPjxnIGZpbGw9Im5vbmUiIHN0cm9rZT0iI0Y0RjdGQSIgc3Ryb2tlLXdpZHRoPSIyOCIgc3Ryb2tlLWxpbmVjYXA9InJvdW5kIiBzdHJva2UtbGluZWpvaW49InJvdW5kIj48cGF0aCBkPSJNOTYgMTc2VjEzNlE5NiA5NiAxMzYgOTZIMTc2Ii8+PHBhdGggZD0iTTMzNiA5NkgzNzZRNDExIDk2IDQxNiAxMzZWMTc2Ii8+PHBhdGggZD0iTTQxNiAzMzZWMzc2UTQxNiA0MTYgMzc2IDQxNkgzMzYiLz48cGF0aCBkPSJNMTc2IDQxNkgxMzZROTYgNDE2IDk2IDM3NlYzMzYiLz48L2c+PHBhdGggdHJhbnNmb3JtPSJ0cmFuc2xhdGUoMCAtMykiIGZpbGw9IiMyRUU2QTYiIGQ9Ik0yMjIuNTAwIDI3My42MDBBNzIgNzIgMCAxIDEgMjg5LjUwMCAyNzMuNjAwTDMxMSAzNjZRMzE0IDM4MCAzMDAgMzgwSDIxMlExOTggMzgwIDIwMSAzNjZaIi8+PC9zdmc+">')


@dataclass
class Settings:
    base_url: str = "http://localhost:8321"
    data_dir: str = "/data"
    ttl_hours: float = 72.0
    admin_token: str = ""

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            base_url=os.environ.get("BASE_URL", "http://localhost:8321"),
            data_dir=os.environ.get("DATA_DIR", "/data"),
            ttl_hours=float(os.environ.get("TTL_HOURS", "72")),
            admin_token=os.environ.get("ADMIN_TOKEN", ""),
        )


class CreateRequest(BaseModel):
    grantee: str                     # who asks (agency / person)
    purpose: str                     # human-readable what
    subject: dict                    # machine-readable what ({"app": ..., ...})
    days: int = 30                   # validity of the grant once consented
    grantor_contact: str | None = None


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def _esc(text) -> str:
    return _html.escape(str(text), quote=True)


class ConsentService:
    def __init__(self, settings: Settings):
        self.settings = settings
        os.makedirs(settings.data_dir, exist_ok=True)
        self.store = Store(os.path.join(settings.data_dir, "nullaosta.db"))
        self.seed = self._load_or_create_seed()

    def _load_or_create_seed(self) -> bytes:
        path = os.path.join(self.settings.data_dir, "nullaosta.seed")
        if os.path.exists(path):
            with open(path, "rb") as fh:
                seed = fh.read().strip()
                if len(seed) == 32:
                    return seed
        seed = ed25519.generate_seed()
        with open(path, "wb") as fh:
            fh.write(seed)
        os.chmod(path, 0o600)
        return seed

    @property
    def public_key(self) -> bytes:
        return ed25519.public_key(self.seed)

    @property
    def key_id(self) -> str:
        return ed25519.fingerprint(self.public_key)

    def sign(self, payload: dict) -> str:
        return ed25519.sign(self.seed, _canonical(payload)).hex()

    def artifact_for(self, row, grantor_email: str) -> str:
        """Signed artifact: permesso-scan .auth.json, or generic receipt."""
        subject = json.loads(row["subject"])
        expires = self._grant_expiry(row)
        if subject.get("app") == "permesso-scan":
            payload = {
                "product": "permesso",
                "target": str(subject.get("target", "")).lower().strip(),
                "scope": subject.get("scope", "host"),
                "owner": grantor_email,
                "issuer": "nullaosta",
                "evidence": row["evidence"],
                "issued_at": row["evidence_at"],
                "expires_at": expires,
            }
            doc = {"authorization": payload, "signature": self.sign(payload),
                   "key_id": self.key_id, "scheme": "ed25519"}
        else:
            grant = {
                "service": "nullaosta",
                "grantee": row["grantee"],
                "grantor": grantor_email,
                "purpose": row["purpose"],
                "subject": subject,
                "evidence": row["evidence"],
                "granted_at": row["evidence_at"],
                "expires_at": expires,
            }
            doc = {"grant": grant, "signature": self.sign(grant),
                   "key_id": self.key_id, "scheme": "ed25519"}
        return json.dumps(doc, indent=2)

    @staticmethod
    def _grant_expiry(row) -> str:
        granted = dt.datetime.fromisoformat(row["evidence_at"])
        return (granted + dt.timedelta(days=row["days"])
                ).isoformat(timespec="seconds")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    svc = ConsentService(settings)
    app = FastAPI(title="nullaosta", version="0.1.0",
                  docs_url=None, redoc_url=None)
    hits: dict[str, list[float]] = {}

    @app.middleware("http")
    async def gate(request: Request, call_next):
        ip = request.client.host if request.client else "?"
        now = time.monotonic()
        window = [t for t in hits.get(ip, []) if now - t < 60]
        if request.url.path != "/healthz" and len(window) >= 60:
            return JSONResponse({"error": "rate limit"}, status_code=429)
        window.append(now)
        hits[ip] = window
        response = await call_next(request)
        if response.headers.get("content-type", "").startswith("text/html"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'unsafe-inline'; "
                "form-action 'self'; base-uri 'none'")
            response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    # ------------------------------------------------ public endpoints
    @app.get("/healthz")
    def healthz():
        return {"ok": True, "key_id": svc.key_id}

    @app.get("/.well-known/nullaosta.pub")
    def pubkey():
        return Response(content=svc.public_key,
                        media_type="application/octet-stream")

    @app.post("/requests")
    def create_request(req: CreateRequest):
        if not req.subject.get("app"):
            raise HTTPException(422, "subject.app is required")
        if req.subject.get("app") == "permesso-scan":
            target = str(req.subject.get("target", "")).strip()
            if not target:
                raise HTTPException(422, "permesso-scan needs subject.target")
            req.subject["target"] = target.lower()
            req.subject.setdefault("scope", "host")
        created = svc.store.create_request(
            grantee=req.grantee, purpose=req.purpose, subject=req.subject,
            days=req.days, grantor_contact=req.grantor_contact,
            ttl_hours=settings.ttl_hours)
        row = svc.store.by_id(created["id"])
        txt_name = None
        if req.subject.get("app") == "permesso-scan":
            target = req.subject["target"]
            if "." in target and not target[0].isdigit():
                txt_name = dnsquery.challenge_name(target)
                svc.store.db.execute("UPDATE requests SET txt_name=? WHERE id=?",
                                     (txt_name, created["id"]))
                svc.store.db.commit()
        svc.store.log("request_created", created["id"], {
            "grantee": req.grantee, "purpose": req.purpose,
            "subject": req.subject})
        consent_url = f"{settings.base_url}/consent/{created['consent_token']}"
        emailed = False
        if req.grantor_contact and mailer.smtp_configured():
            emailed = mailer.send_link(
                to=req.grantor_contact, grantee=req.grantee,
                purpose=req.purpose, url=consent_url,
                expires=row["expires_at"])
            if emailed:
                svc.store.mark_emailed(created["id"])
                svc.store.log("email_sent", created["id"],
                              {"to": req.grantor_contact})
        return {
            "request_id": created["id"],
            "consent_url": consent_url,
            "operator_secret": created["operator_secret"],
            "txt_name": txt_name,
            "txt_value": created["txt_value"] if txt_name else None,
            "emailed": emailed,
            "expires_at": row["expires_at"],
        }

    # ------------------------------------------------- consent flow
    def _live_consent(token: str):
        """(row, None) when usable, else (None, 410-response)."""
        row = svc.store.by_consent_token(token)
        if row is None or row["status"] == "consented":
            return None, HTMLResponse(_page_gone(), status_code=410)
        if dt.datetime.now(dt.timezone.utc) > dt.datetime.fromisoformat(row["expires_at"]):
            svc.store.log("link_expired", row["id"], {})
            return None, HTMLResponse(_page_gone(), status_code=410)
        return row, None

    @app.get("/consent/{token}", response_class=HTMLResponse)
    def consent_page(token: str):
        row, err = _live_consent(token)
        if err:
            return err
        return HTMLResponse(_page_consent(row, token))

    @app.post("/consent/{token}/dns")
    def consent_dns(token: str, email: str = Form(...)):
        row, err = _live_consent(token)
        if err:
            return err
        if not row["txt_name"]:
            raise HTTPException(409, "DNS challenge not available for this request")
        found = dnsquery.txt_records(row["txt_name"])
        if row["txt_value"] not in found:
            svc.store.log("dns_check_failed", row["id"], {"name": row["txt_name"]})
            raise HTTPException(422, "TXT record not found yet — publish it and retry")
        _complete(row, "dns_txt", email)
        return HTMLResponse(_page_done(row, "DNS"))

    @app.post("/consent/{token}/email")
    def consent_email(token: str, email: str = Form(...)):
        row, err = _live_consent(token)
        if err:
            return err
        if row["status"] != "emailed":
            raise HTTPException(409, "email confirmation only for emailed links")
        if email.strip().lower() != (row["grantor_contact"] or "").strip().lower():
            raise HTTPException(403, "this link was emailed to a different address")
        _complete(row, "email_click", email)
        return HTMLResponse(_page_done(row, "e-mail"))

    def _complete(row, evidence: str, grantor_email: str):
        grantor_email = grantor_email.strip()
        svc.store.db.execute(
            "UPDATE requests SET evidence=?, evidence_at=? WHERE id=?",
            (evidence, utcnow(), row["id"]))
        svc.store.db.commit()
        fresh = svc.store.by_id(row["id"])
        artifact = svc.artifact_for(fresh, grantor_email)
        svc.store.complete_consent(row["id"], evidence, grantor_email, artifact)
        svc.store.log("consent_granted", row["id"],
                      {"evidence": evidence, "grantor": grantor_email})

    @app.get("/requests/{rid}/artifact")
    def artifact(rid: str, key: str):
        row = svc.store.by_id(rid)
        if row is None:
            raise HTTPException(404, "unknown request id")
        if hashlib.sha256(key.encode()).hexdigest() != row["operator_secret_hash"]:
            raise HTTPException(403, "wrong operator secret")
        if row["status"] != "consented" or not row["artifact"]:
            raise HTTPException(409, "not consented yet")
        return JSONResponse(
            content=json.loads(row["artifact"]),
            headers={"Content-Disposition":
                     f'attachment; filename="nullaosta-{rid}.json"'})

    @app.get("/audit")
    def audit(token: str = ""):
        if not settings.admin_token or token != settings.admin_token:
            raise HTTPException(503, "audit disabled")
        return {"chain_ok": svc.store.verify_chain(),
                "tail": svc.store.log_tail(50)}

    # --------------------------------------------------------- pages
    def _page_gone() -> str:
        return ("<html><head><meta charset='utf-8'>" + FAVICON +
                f"<style>{PAGE_CSS}</style></head><body><h1>{LOGO} nullaosta</h1>"
                "<div class='box'><p>Link scaduto, già usato o non valido.</p>"
                "<p class='muted'>Se aspettavi una richiesta di autorizzazione, "
                "chiedi al richiedente di generarne una nuova.</p>"
                "</div></body></html>")

    def _page_consent(row, token: str) -> str:
        subject = json.loads(row["subject"])
        details = "".join(
            f"<li><b>{_esc(k)}</b>: {_esc(v)}</li>"
            for k, v in subject.items() if k != "app")
        dns_block = ""
        if row["txt_name"]:
            dns_block = f"""
<h2>Opzione A — via DNS (prova il controllo del dominio)</h2>
<div class='box'><p>Pubblica questo record TXT sul tuo dominio:</p>
<code>{_esc(row['txt_name'])}</code>
<code>{_esc(row['txt_value'])}</code>
<p class='muted'>Tempo di propagazione: di solito pochi minuti.</p>
<form method='post' action='/consent/{_esc(token)}/dns'>
<input type='email' name='email' placeholder='la tua email (referente)' required>
<button type='submit'>Ho pubblicato il record — verifica ora</button>
</form></div>"""
        else:
            dns_block = ("<p class='muted'>Sfida DNS non disponibile per "
                         "questo tipo di destinazione.</p>")
        email_block = ""
        if row["status"] == "emailed":
            email_block = f"""
<h2>Opzione B — via e-mail (chi ha ricevuto il link autorizza)</h2>
<div class='box'>
<form method='post' action='/consent/{_esc(token)}/email'>
<input type='email' name='email' placeholder='la tua email' required>
<button type='submit'>Autorizzo</button>
</form></div>"""
        return f"""<html><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width,initial-scale=1'>
{FAVICON}
<style>{PAGE_CSS}</style></head><body>
<h1>{LOGO} nullaosta — richiesta di autorizzazione</h1>
<div class='box'>
<p><b>Chi lo chiede:</b> {_esc(row['grantee'])}</p>
<p><b>Per cosa:</b> {_esc(row['purpose'])}</p>
<p><b>Dettagli</b> <span class='muted'>(applicazione: {_esc(subject.get('app', '?'))})</span></p>
<ul>{details}</ul>
<p class='muted'>Validità del consenso: {row['days']} giorni dal rilascio ·
questo link scade il {_esc(row['expires_at'])}</p>
</div>
{dns_block}{email_block}
<p class='muted'>Il tuo consenso viene registrato con prova crittografica
(riferimento richiesta: {_esc(row['id'])}). Nessun altro dato viene raccolto.
Non riconosci la richiesta? Non fare nulla: il link scade da solo.</p>
</body></html>"""

    def _page_done(row, how: str) -> str:
        return f"""<html><head><meta charset='utf-8'>{FAVICON}<style>{PAGE_CSS}</style></head>
<body><h1>{LOGO} nullaosta</h1><div class='box'>
<p class='ok'>✓ Autorizzazione concessa (via {_esc(how)})</p>
<p>Il richiedente ora può scaricare l'autorizzazione firmata
e usarla per: {_esc(row['purpose'])}.</p>
<p class='muted'>Riferimento: {_esc(row['id'])} · Evidenza: {_esc(row['evidence'])}
· Validità: {row['days']} giorni.</p>
</div></body></html>"""

    return app


app = create_app()
