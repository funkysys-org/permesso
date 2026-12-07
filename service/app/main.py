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
button.sec{background:#fff;color:#14273d;border:1px solid #c6d0dd}
input[type=email],input[type=text]{width:100%;padding:9px;border:1px solid #c6d0dd;border-radius:6px;margin:8px 0}
.muted{color:#5b6470;font-size:.85rem}.ok{color:#2e7d32;font-weight:600}
"""

LOGO = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="26" '
        'height="26" role="img" aria-label="Logo Nullaosta" '
        'style="vertical-align:-5px"><rect width="512" height="512" rx="112" '
        'fill="#0E1B2C"/><rect x="68" y="166" width="376" height="180" rx="90" '
        'fill="none" stroke="#F4F7FA" stroke-width="28"/><circle cx="158" '
        'cy="256" r="14" fill="#F4F7FA" opacity="0.45"/><circle cx="340" '
        'cy="256" r="62" fill="#2EE6A6"/><path fill="none" stroke="#0E1B2C" '
        'stroke-width="22" stroke-linecap="round" stroke-linejoin="round" '
        'd="M312 258L333 279L370 236"/></svg>')

FAVICON = ('<link rel="icon" href="data:image/svg+xml;base64,'
           'PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA1MTIgNTEyIiB3aWR0aD0iNTEyIiBoZWlnaHQ9IjUxMiIgcm9sZT0iaW1nIiBhcmlhLWxhYmVsPSJMb2dvIE51bGxhb3N0YSI+CiAgPHJlY3Qgd2lkdGg9IjUxMiIgaGVpZ2h0PSI1MTIiIHJ4PSIxMTIiIGZpbGw9IiMwRTFCMkMiLz4KICA8IS0tIGludGVycnV0b3JlIGRlbCBjb25zZW5zbyAtLT4KICA8cmVjdCB4PSI2OCIgeT0iMTY2IiB3aWR0aD0iMzc2IiBoZWlnaHQ9IjE4MCIgcng9IjkwIiBmaWxsPSJub25lIiBzdHJva2U9IiNGNEY3RkEiIHN0cm9rZS13aWR0aD0iMjgiLz4KICA8IS0tIHRyYWNjZSBkaSAib2ZmIiBhIHNpbmlzdHJhIC0tPgogIDxjaXJjbGUgY3g9IjE1OCIgY3k9IjI1NiIgcj0iMTQiIGZpbGw9IiNGNEY3RkEiIG9wYWNpdHk9IjAuNDUiLz4KICA8IS0tIHBvbWVsbG8gYXR0aXZvIC0tPgogIDxjaXJjbGUgY3g9IjM0MCIgY3k9IjI1NiIgcj0iNjIiIGZpbGw9IiMyRUU2QTYiLz4KICA8IS0tIHNwdW50YSAtLT4KICA8cGF0aCBmaWxsPSJub25lIiBzdHJva2U9IiMwRTFCMkMiIHN0cm9rZS13aWR0aD0iMjIiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCIgZD0iTTMxMiAyNThMMzMzIDI3OUwzNzAgMjM2Ii8+Cjwvc3ZnPg==">')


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


def _normalize_ports(value) -> str | None:
    """'80,443,22' (or a list) → canonical '22,80,443'; None if invalid.

    Ports are part of WHAT the grantor authorizes: they are shown on
    the consent page and signed into the artifact."""
    if value is None:
        return None
    if isinstance(value, str):
        raw = [p.strip() for p in value.split(",") if p.strip()]
    elif isinstance(value, list):
        raw = [str(p).strip() for p in value]
    else:
        return None
    try:
        nums = [int(p) for p in raw]
    except ValueError:
        return None
    if not nums or any(n < 1 or n > 65535 for n in nums):
        return None
    return ",".join(str(n) for n in sorted(set(nums)))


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
                seed = fh.read()          # binary: NEVER strip — a seed byte
                if len(seed) == 32:        # can hold any value incl. whitespace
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
            ports = _normalize_ports(subject.get("ports"))
            if ports:
                # the grantor saw and authorized THESE ports on the
                # consent page; permesso's gate refuses anything else
                payload["ports"] = [int(p) for p in ports.split(",")]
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
    @app.get("/", response_class=HTMLResponse)
    def home_page():
        return HTMLResponse(_page_home())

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
            # ports: optional but validated — the consent page shows
            # them and the signed artifact enforces them
            if req.subject.get("ports") is not None:
                ports = _normalize_ports(req.subject["ports"])
                if ports is None:
                    raise HTTPException(
                        422, "subject.ports must be comma-separated "
                             "integers 1-65535 (e.g. '80,443,22')")
                req.subject["ports"] = ports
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
                expires=row["expires_at"], txt_name=txt_name,
                txt_value=created["txt_value"] if txt_name else None)
            if emailed:
                svc.store.mark_emailed(created["id"])
                svc.store.log("email_sent", created["id"],
                              {"to": req.grantor_contact})
            else:
                svc.store.log("email_failed", created["id"],
                              {"to": req.grantor_contact})
        elif req.grantor_contact:
            svc.store.log("email_skipped", created["id"],
                          {"to": req.grantor_contact,
                           "reason": "smtp_not_configured"})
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
        if row is None:
            return None, HTMLResponse(
                _page_gone("Link non valido."), status_code=410)
        if row["status"] == "consented":
            return None, HTMLResponse(
                _page_gone("Autorizzazione già registrata."),
                status_code=410)
        if row["status"] == "refused":
            return None, HTMLResponse(
                _page_gone("Richiesta rifiutata."), status_code=410)
        if row["status"] == "cancelled":
            return None, HTMLResponse(
                _page_gone("Richiesta annullata."), status_code=410)
        if dt.datetime.now(dt.timezone.utc) > dt.datetime.fromisoformat(row["expires_at"]):
            svc.store.log("link_expired", row["id"], {})
            return None, HTMLResponse(
                _page_gone("Link scaduto."), status_code=410)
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
    def consent_email(token: str, email: str = Form("")):
        row, err = _live_consent(token)
        if err:
            return err
        if row["status"] != "emailed":
            raise HTTPException(409, "email confirmation only for emailed links")
        _complete(row, "email_click", row["grantor_contact"] or email)
        return HTMLResponse(_page_done(svc.store.by_id(row["id"]), "e-mail"))

    @app.post("/consent/{token}/deny")
    def consent_deny(token: str, reason: str = Form("")):
        row, err = _live_consent(token)
        if err:
            return err
        svc.store.mark_refused(row["id"], reason.strip())
        svc.store.log("consent_refused", row["id"],
                      {"reason": reason.strip()})
        return HTMLResponse(_page_refused())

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

    def _operator_row(rid: str, key: str):
        row = svc.store.by_id(rid)
        if row is None:
            raise HTTPException(404, "unknown request id")
        if hashlib.sha256(key.encode()).hexdigest() != row["operator_secret_hash"]:
            raise HTTPException(403, "wrong operator secret")
        return row

    @app.post("/requests/{rid}/resend")
    def resend_request(rid: str, key: str, url: str):
        row = _operator_row(rid, key)
        if row["status"] not in ("pending", "emailed"):
            raise HTTPException(409, "request is closed")
        if not row["grantor_contact"]:
            raise HTTPException(409, "no grantor email on this request")
        token = url.rstrip("/").rsplit("/", 1)[-1]
        if hashlib.sha256(token.encode()).hexdigest() != row["consent_token_hash"]:
            raise HTTPException(403, "url does not match this request")
        if not mailer.smtp_configured():
            return {"emailed": False, "reason": "smtp_not_configured"}
        ok = mailer.send_link(
            to=row["grantor_contact"], grantee=row["grantee"],
            purpose=row["purpose"], url=url, expires=row["expires_at"],
            txt_name=row["txt_name"], txt_value=row["txt_value"])
        if ok:
            svc.store.mark_emailed(rid)
            svc.store.log("email_sent", rid,
                          {"to": row["grantor_contact"], "resend": True})
        else:
            svc.store.log("email_failed", rid,
                          {"to": row["grantor_contact"], "resend": True})
        return {"emailed": ok}

    @app.post("/requests/{rid}/cancel")
    def cancel_request(rid: str, key: str):
        row = _operator_row(rid, key)
        if row["status"] == "consented":
            raise HTTPException(409, "already consented")
        if row["status"] in ("pending", "emailed", "refused"):
            svc.store.mark_cancelled(rid)
            svc.store.log("request_cancelled", rid, {})
        return {"status": "cancelled"}

    @app.get("/requests/{rid}/status")
    def request_status(rid: str, key: str):
        row = _operator_row(rid, key)
        st = row["status"]
        if st in ("pending", "emailed") and \
                dt.datetime.now(dt.timezone.utc) > \
                dt.datetime.fromisoformat(row["expires_at"]):
            st = "expired"
        return {
            "status": st,
            "expires_at": row["expires_at"],
            "evidence": row["evidence"],
            "artifact": (json.loads(row["artifact"])
                         if st == "consented" and row["artifact"] else None),
        }

    @app.get("/audit")
    def audit(token: str = ""):
        if not settings.admin_token or token != settings.admin_token:
            raise HTTPException(503, "audit disabled")
        return {"chain_ok": svc.store.verify_chain(),
                "tail": svc.store.log_tail(50)}

    # --------------------------------------------------------- pages
    def _page_home() -> str:
        big = LOGO.replace('width="26" height="26"', 'width="64" height="64"')
        return f"""<html><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width,initial-scale=1'>
{FAVICON}
<style>{PAGE_CSS}
.hero{{text-align:center;padding:26px 0 8px}}
.hero h1{{font-size:2rem;margin:14px 0 6px}}
.hero .tag{{color:#5b6470;font-size:1.05rem;margin:0 0 26px}}
.grid3{{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}}
.step{{border:1px solid #d8e0ea;border-radius:10px;padding:14px 16px}}
.step h2{{margin:0 0 8px;font-size:1rem}}
.step .n{{display:inline-block;background:#14273d;color:#fff;border-radius:999px;
width:26px;height:26px;line-height:26px;text-align:center;font-size:.85rem;margin-bottom:8px}}
.strip{{background:#f1f4f8;border-radius:10px;padding:14px 18px;margin:16px 0}}
.strip a{{color:#14273d}}
footer{{margin:34px 0 10px;border-top:1px solid #e4e9f0;padding-top:14px;
text-align:center;color:#5b6470;font-size:.82rem}}
</style></head><body>
<div class='hero'>{big}
<h1>nullaosta</h1>
<p class='tag'>Il consenso come prova — l'autorità che certifica chi autorizza cosa.</p>
</div>
<div class='grid3'>
<div class='step'><span class='n'>1</span><h2>Chi chiede</h2>
<p class='muted'>Un richiedente crea la richiesta di autorizzazione: scopo,
perimetro, finestra di validità. Un link monouso — e una sfida — partono da qui.</p></div>
<div class='step'><span class='n'>2</span><h2>Chi concede, prova</h2>
<p class='muted'>Il consenso si completa con una sfida verificabile: il record
TXT sul proprio dominio (controllo del dominio) oppure il link ricevuto per
e-mail (consenso della persona).</p></div>
<div class='step'><span class='n'>3</span><h2>La prova resta</h2>
<p class='muted'>L'autorizzazione firmata (Ed25519) è scaricabile e verificabile
offline da terzi. Ogni evento finisce in un registro a catena di hash che
rileva qualsiasi modifica retroattiva.</p></div>
</div>
<div class='strip'><b>Prima applicazione:</b> <a
href='https://funkysys-org.github.io/permesso/'>permesso</a>, le scansioni di
sicurezza autorizzate — ogni report porta la provenienza del consenso
(«emittente: nullaosta · Ed25519»). Il formato è generale: rilasci
fotografici, consensi GDPR, autorizzazioni d'accesso.</div>
<p class='muted'><b>Cosa conserviamo:</b> i metadati della richiesta (scopo,
target, finestra) e l'email del concedente. Nient'altro — nessun documento,
nessun contenuto di servizio, nessun dato di scansione passa da qui.</p>
<p class='muted'><b>Per gli operatori:</b> API minima e documentata
(<code style='display:inline'>POST /requests</code>, chiave pubblica a
<code style='display:inline'>/.well-known/nullaosta.pub</code>).</p>
<footer>nullaosta — parte dell'ecosistema <a
href='https://funkysys-org.github.io/permesso/'>permesso</a> · funkysys-org</footer>
</body></html>"""

    def _page_gone(message: str | None = None) -> str:
        return ("<html><head><meta charset='utf-8'>" + FAVICON +
                f"<style>{PAGE_CSS}</style></head><body><h1>{LOGO} nullaosta</h1>"
                f"<div class='box'><p>{message or 'Link scaduto, già usato o non valido.'}</p>"
                "<p class='muted'>Se aspettavi una richiesta di autorizzazione, "
                "chiedi al richiedente di generarne una nuova.</p>"
                "</div></body></html>")

    def _page_refused() -> str:
        return f"""<html><head><meta charset='utf-8'>{FAVICON}<style>{PAGE_CSS}</style></head>
<body><h1>{LOGO} nullaosta</h1><div class='box'>
<p><b>Richiesta rifiutata.</b></p>
<p>Il richiedente vedrà che non hai concesso l'autorizzazione.
Puoi chiudere questa pagina.</p>
</div></body></html>"""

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
<p>Stai autorizzando come <b>{_esc(row['grantor_contact'])}</b>.</p>
<form method='post' action='/consent/{_esc(token)}/email'>
<button type='submit'>Autorizza</button>
</form>
<form method='post' action='/consent/{_esc(token)}/deny' style='margin-top:8px'>
<input type='text' name='reason' placeholder='motivo del rifiuto (facoltativo)'>
<button type='submit' class='sec'>Rifiuta</button>
</form></div>"""
        elif row["status"] == "pending":
            email_block = ("<p class='muted'>Per autorizzare via e-mail, chiedi "
                           "al richiedente di inviare il link alla tua "
                           "casella.</p>")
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
