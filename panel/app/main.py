"""permesso platform — multitenant scan interface (Phase A: invited pilots).

No public signup: tenants and users are created by the platform
admin. Scans run through the real permesso CLI with the consent-
authority artifacts — the platform orchestrates, the gate decides.
Billing is Stripe Checkout + webhook when configured.
"""
from __future__ import annotations

import datetime as dt
import html
import json
import os
import time
import urllib.parse
from dataclasses import dataclass

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException

from permesso.adapters import REMOTE_ADAPTERS

from . import billing
from . import consent_state
from . import i18n
from . import nullaosta_client
from . import plans as plan_registry
from . import schedules as schedule_math
from . import security
from .store import Store, new_id
from .worker import Worker

_TEMPLATES = Jinja2Templates(
    directory=os.path.join(os.path.dirname(__file__), "templates"))

SEV_COLORS = {"CRITICAL": "#a4080e", "HIGH": "#d13b10", "MEDIUM": "#b8860b",
              "LOW": "#3a7a2a", "INFO": "#5b6470"}

# tools selectable per target in the web UI (validated allowlist)
PANEL_ADAPTERS = REMOTE_ADAPTERS

# plan registry lives in .plans (shared with the worker, fail-closed)


@dataclass
class Settings:
    base_url: str = "http://localhost:8322"
    data_dir: str = "/data"
    nullaosta_url: str = "http://localhost:8321"
    nullaosta_admin_token: str = ""      # enables the consent-registry view
    admin_email: str = ""
    admin_password: str = ""
    scan_adapters: str = "passive,wordpress,testssl"
    scan_timeout: int = 900             # testssl + nuclei can stack up
    stripe_secret_key: str = ""
    stripe_webhook_secret: str = ""
    stripe_price_base: str = ""
    stripe_price_pro: str = ""
    billing_success_url: str = ""
    billing_cancel_url: str = ""
    legal_entity: str = "[ragione sociale]"
    legal_address: str = "[indirizzo]"
    legal_email: str = "[email privacy]"
    legal_vat: str = "[P.IVA/CF]"
    legal_jurisdiction: str = "[foro/legge applicabile]"
    legal_updated: str = "2026-12-08"

    def legal_dict(self) -> dict:
        return {
            "entity": self.legal_entity,
            "address": self.legal_address,
            "email": self.legal_email,
            "vat": self.legal_vat,
            "jurisdiction": self.legal_jurisdiction,
            "updated": self.legal_updated,
        }

    @property
    def billing_enabled(self) -> bool:
        return bool(self.stripe_secret_key and self.stripe_webhook_secret
                    and self.stripe_price_base and self.stripe_price_pro)

    def price_for_plan(self, plan: str) -> str:
        return {"base": self.stripe_price_base,
                "pro": self.stripe_price_pro}.get(plan, "")

    def plan_for_price(self, price_id: str) -> str | None:
        return {self.stripe_price_base: "base",
                self.stripe_price_pro: "pro"}.get(price_id or "")

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            base_url=os.environ.get("BASE_URL", "http://localhost:8322"),
            data_dir=os.environ.get("DATA_DIR", "/data"),
            nullaosta_url=os.environ.get("NULLAOSTA_URL",
                                         "http://localhost:8321"),
            nullaosta_admin_token=os.environ.get("NULLAOSTA_ADMIN_TOKEN", ""),
            admin_email=os.environ.get("ADMIN_EMAIL", ""),
            admin_password=os.environ.get("ADMIN_PASSWORD", ""),
            scan_adapters=os.environ.get("SCAN_ADAPTERS",
                                         "passive,wordpress,testssl"),
            scan_timeout=int(os.environ.get("SCAN_TIMEOUT", "900")),
            stripe_secret_key=os.environ.get("STRIPE_SECRET_KEY", ""),
            stripe_webhook_secret=os.environ.get(
                "STRIPE_WEBHOOK_SECRET", ""),
            stripe_price_base=os.environ.get("STRIPE_PRICE_BASE", ""),
            stripe_price_pro=os.environ.get("STRIPE_PRICE_PRO", ""),
            billing_success_url=os.environ.get("BILLING_SUCCESS_URL", ""),
            billing_cancel_url=os.environ.get("BILLING_CANCEL_URL", ""),
            legal_entity=os.environ.get("LEGAL_ENTITY", "[ragione sociale]"),
            legal_address=os.environ.get("LEGAL_ADDRESS", "[indirizzo]"),
            legal_email=os.environ.get("LEGAL_EMAIL", "[email privacy]"),
            legal_vat=os.environ.get("LEGAL_VAT", "[P.IVA/CF]"),
            legal_jurisdiction=os.environ.get(
                "LEGAL_JURISDICTION", "[foro/legge applicabile]"),
            legal_updated=os.environ.get("LEGAL_UPDATED", "2026-12-08"),
        )


def _local_path(value: str) -> str:
    """Only allow same-site absolute paths in redirect targets."""
    if not value.startswith("/") or value.startswith("//"):
        return "/"
    if "\\" in value:
        return "/"
    return value


def _validate_ports(ports: str) -> str | None:
    """Normalized 'a,b,c' (or the default); None when invalid."""
    cleaned = (ports or "").strip().replace(" ", "")
    if not cleaned:
        return "80,443"
    try:
        nums = [int(p) for p in cleaned.split(",")]
    except ValueError:
        return None
    if not nums or any(n < 1 or n > 65535 for n in nums):
        return None
    return ",".join(str(n) for n in nums)


def _validate_adapters(values: list, allowed: tuple) -> str | None:
    """Comma string from checkbox values, filtered by the tenant's plan
    allowlist; None when nothing valid remains (one tool must run)."""
    picked = [a for a in allowed if a in values]
    return ",".join(picked) if picked else None


def _plan_violations(values: list, allowed: tuple) -> list:
    """Requested tools the tenant's plan does not include (forged or
    stale forms) — rejected explicitly, never silently filtered."""
    return [v for v in values if v in PANEL_ADAPTERS and v not in allowed]


def create_app(settings: Settings | None = None,
               run_worker: bool = True) -> FastAPI:
    settings = settings or Settings.from_env()
    import logging
    logging.basicConfig(level=logging.INFO)   # worker logs visible in docker
    os.makedirs(settings.data_dir, exist_ok=True)
    store = Store(os.path.join(settings.data_dir, "platform.db"))
    recovered = store.fail_stale_running_scans()
    if recovered:
        logging.getLogger("permesso.panel").info(
            "startup: marked %d stale running scan(s) as failed", recovered)
    throttle = security.LoginThrottle()

    app = FastAPI(title="permesso platform", docs_url=None, redoc_url=None)

    # ---- issuer pubkey (boot fetch, retried lazily when the consent
    # authority wasn't up yet — docker compose startup ordering)
    state = {"pubkey": None, "error": ""}

    def issuer_pubkey() -> bytes | None:
        if state["pubkey"] is None:
            try:
                state["pubkey"] = nullaosta_client.fetch_public_key(
                    settings.nullaosta_url)
                worker.issuer_pubkey = state["pubkey"]
                state["error"] = ""
            except nullaosta_client.ConsentError as exc:
                state["error"] = str(exc)
        return state["pubkey"]

    worker = Worker(store, b"", settings.base_url,
                    scan_timeout=settings.scan_timeout,
                    adapters=settings.scan_adapters)
    if run_worker:
        worker.start()
    issuer_pubkey()  # best-effort at boot; retried on consent requests
    app.state.store = store
    app.state.worker = worker
    app.state.settings = settings

    # ---- bootstrap platform admin (invited-only model: no signup route)
    if settings.admin_email and not store.user_by_email(settings.admin_email):
        store.create_user(settings.admin_email,
                          security.hash_password(settings.admin_password),
                          role="platform", tenant_id=None)

    # ---- helpers -------------------------------------------------------
    def current_user(request: Request):
        token = request.cookies.get("pp_session")
        return store.user_for_session(token) if token else None

    def ctx(request: Request, **extra):
        user = current_user(request)
        tenant = store.tenant(user["tenant_id"]) if user and user["tenant_id"] else None
        lang = i18n.request_lang(request, user, tenant)

        def t(text, **values):
            return i18n.translate(text, lang, **values)

        return {"request": request, "user": user, "tenant": tenant or {"name": ""},
                "lang": lang, "t": t,
                "flash": i18n.translate(request.query_params.get("m", ""), lang),
                "year": dt.datetime.now().year,
                "legal": settings.legal_dict(),
                "cookie_notice": request.cookies.get("pp_cookie_notice") == "1",
                **extra}

    def require_user(request: Request):
        user = current_user(request)
        if not user:
            raise HTTPException(302, headers={"Location": "/login"})
        return user

    def require_tenant_user(request: Request):
        user = require_user(request)
        if not user["tenant_id"]:
            raise HTTPException(403, "platform admins use /admin")
        return user

    def require_tenant_admin(request: Request):
        user = require_tenant_user(request)
        if user["role"] != "admin":
            raise HTTPException(403)
        return user

    def require_platform(request: Request):
        user = require_user(request)
        if user["role"] != "platform":
            raise HTTPException(403)
        return user

    def _tenant_plan_key(user):
        tenant = store.tenant(user["tenant_id"])
        return tenant["plan"] if tenant else None

    def _allowed_tools(user) -> tuple:
        """Adapters the user's tenant may use (plan-gated, fail-closed)."""
        return plan_registry.allowed_for(_tenant_plan_key(user))

    def page(request, template: str, status: int = 200, **extra):
        return _TEMPLATES.TemplateResponse(
            request, template, ctx(request, **extra), status_code=status)

    # ---- auth ----------------------------------------------------------
    @app.get("/healthz")
    def healthz():
        return {"ok": True,
                "consent_authority": bool(issuer_pubkey())}

    @app.post("/lang/{code}")
    def set_language(request: Request, code: str, next: str = Form("/")):
        if code not in i18n.SUPPORTED:
            raise HTTPException(404)
        dest = _local_path(next)
        token = request.cookies.get("pp_session")
        user = store.user_for_session(token) if token else None
        if user and user["tenant_id"]:
            store.set_tenant_lang(user["tenant_id"], code)
        resp = RedirectResponse(dest, status_code=303)
        resp.set_cookie("pp_lang", code, max_age=365 * 24 * 3600,
                        httponly=True, samesite="lax")
        return resp

    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request):
        return page(request, "login.html")

    @app.post("/login")
    def login(request: Request, email: str = Form(...),
              password: str = Form(...)):
        ip = request.client.host if request.client else "?"
        if throttle.blocked(ip):
            return RedirectResponse("/login?m=Troppi+tentativi,+riprova+pi%C3%B9+tardi",
                                    status_code=303)
        user = store.user_by_email(email)
        if not user or not security.verify_password(password, user["pw_hash"]):
            throttle.record_failure(ip)
            return RedirectResponse("/login?m=Credenziali+non+valide",
                                    status_code=303)
        throttle.reset(ip)
        token = store.create_session(user["id"])
        dest = "/admin" if user["role"] == "platform" and not user["tenant_id"] else "/"
        resp = RedirectResponse(dest, status_code=303)
        resp.set_cookie("pp_session", token, httponly=True, samesite="lax")
        if user["tenant_id"]:
            tenant = store.tenant(user["tenant_id"])
            if tenant:
                resp.set_cookie(
                    "pp_lang", i18n.normalize(tenant["lang"]),
                    max_age=365 * 24 * 3600, httponly=True, samesite="lax")
        return resp

    @app.post("/logout")
    def logout(request: Request):
        token = request.cookies.get("pp_session")
        if token:
            store.drop_session(token)
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie("pp_session")
        return resp

    # ---- home ----------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    def home(request: Request):
        user = current_user(request)
        if user is None:
            return page(
                request, "site_home.html",
                plans=[plan_registry.plan_for(k)
                       for k in ("free", "base", "pro")])
        if user["role"] == "platform" and not user["tenant_id"]:
            return RedirectResponse("/admin", status_code=303)
        require_tenant_user(request)
        rows = []
        sched_map = {s["target_id"]: s for s in
                     store.schedules_for_tenant(user["tenant_id"])}
        lang = i18n.request_lang(
            request, user, store.tenant(user["tenant_id"]))
        for t in store.targets(user["tenant_id"]):
            consent = store.consent_for_target(user["tenant_id"], t["id"])
            scans = store.scans_of_target(user["tenant_id"], t["id"])
            last = scans[0] if scans else None
            if consent and consent["status"] == "authorized":
                badge = '<span class="badge b-ok">' + i18n.translate(
                    "✓ autorizzato", lang) + '</span>'
            elif consent and consent["status"] == "pending":
                badge = '<span class="badge b-wait">' + i18n.translate(
                    "in attesa", lang) + '</span>'
            else:
                badge = '<span class="badge b-bad">' + i18n.translate(
                    "da richiedere", lang) + '</span>'
            rows.append({"id": t["id"], "host": t["host"], "label": t["label"],
                         "ports": t["ports"], "consent_badge": badge,
                         "last_scan": (last["created_at"][:16].replace("T", " ")
                                       if last else "—"),
                         "next_run": (schedule_math.format_local(
                             sched_map[t["id"]]["next_run_at"])
                             if t["id"] in sched_map
                             and sched_map[t["id"]]["enabled"] else "—")})
        allowed = _allowed_tools(user)
        plan_key = _tenant_plan_key(user)
        max_targets, scan_limit = plan_registry.limits_for(plan_key)
        return page(request, "home.html", targets=rows,
                    panel_adapters=allowed,
                    default_adapters=[a for a in
                                      settings.scan_adapters.split(",")
                                      if a in allowed],
                    usage={"plan": plan_key or "—",
                           "targets": len(rows),
                           "max_targets": max_targets,
                           "scans_month": store.scan_count_for_month(
                               user["tenant_id"]),
                           "scans_limit": scan_limit})

    # ---- public site ---------------------------------------------------
    @app.get("/faq", response_class=HTMLResponse)
    def faq(request: Request):
        return page(request, "faq.html")

    @app.get("/privacy", response_class=HTMLResponse)
    def privacy(request: Request):
        return page(request, "privacy.html")

    @app.get("/cookies", response_class=HTMLResponse)
    def cookies(request: Request):
        return page(request, "cookies.html")

    @app.get("/terms", response_class=HTMLResponse)
    def terms(request: Request):
        return page(request, "terms.html")

    @app.get("/dpa", response_class=HTMLResponse)
    def dpa(request: Request):
        return page(request, "dpa.html")

    @app.post("/cookie-notice")
    def cookie_notice(next: str = Form("/")):
        resp = RedirectResponse(_local_path(next), status_code=303)
        resp.set_cookie("pp_cookie_notice", "1", max_age=180 * 24 * 3600,
                        httponly=True, samesite="lax")
        return resp

    @app.get("/sitemap.xml")
    def sitemap():
        base = settings.base_url.rstrip("/")
        paths = ("/", "/faq", "/privacy", "/cookies", "/terms", "/dpa")
        urls = "".join(f"<url><loc>{base}{path}</loc></url>" for path in paths)
        xml = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
               "<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">"
               f"{urls}</urlset>")
        return Response(xml, media_type="application/xml")

    @app.get("/robots.txt")
    def robots():
        base = settings.base_url.rstrip("/")
        return Response(
            "User-agent: *\nAllow: /\nDisallow: /admin\n"
            "Disallow: /billing\nDisallow: /targets\nDisallow: /scans\n"
            f"Sitemap: {base}/sitemap.xml\n",
            media_type="text/plain")

    @app.exception_handler(StarletteHTTPException)
    async def _http_errors(request: Request, exc: StarletteHTTPException):
        if exc.status_code == 404:
            return page(request, "not_found.html", status=404)
        return await http_exception_handler(request, exc)

    @app.post("/targets")
    async def create_target(request: Request, host: str = Form(...),
                            label: str = Form(""),
                            ports: str = Form("80,443")):
        user = require_tenant_user(request)
        max_targets, _ = plan_registry.limits_for(_tenant_plan_key(user))
        if max_targets is not None and \
                store.target_count(user["tenant_id"]) >= max_targets:
            return RedirectResponse(
                "/?m=Limite+target+del+piano+raggiunto", status_code=303)
        host = host.strip().lower().rstrip("/")
        if "://" in host:
            host = host.split("://", 1)[1]
        ports_ok = _validate_ports(ports)
        if ports_ok is None:
            return RedirectResponse(
                "/?m=Porte+non+valide:+numeri+separati+da+virgola+"
                "(es.+80,443)", status_code=303)
        form = await request.form()
        allowed = _allowed_tools(user)
        values = form.getlist("adapters")
        bad = _plan_violations(values, allowed)
        if bad:
            return RedirectResponse(
                "/?m=Strumenti+non+inclusi+nel+tuo+piano:+"
                + "%2C".join(bad), status_code=303)
        adapters_ok = _validate_adapters(values, allowed)
        if adapters_ok is None:
            return RedirectResponse(
                "/?m=Seleziona+almeno+uno+strumento+di+scansione",
                status_code=303)
        try:
            store.create_target(user["tenant_id"], host, label.strip(),
                                ports_ok, adapters_ok)
        except Exception:
            return RedirectResponse("/?m=Target+gi%C3%A0+presente", status_code=303)
        return RedirectResponse("/?m=Target+aggiunto", status_code=303)

    @app.post("/targets/{tid}/adapters")
    async def set_adapters(request: Request, tid: str):
        user = require_tenant_user(request)
        target = store.target(user["tenant_id"], tid)
        if not target:
            raise HTTPException(404)
        form = await request.form()
        allowed = _allowed_tools(user)
        values = form.getlist("adapters")
        bad = _plan_violations(values, allowed)
        if bad:
            return RedirectResponse(
                f"/targets/{tid}?m=Strumenti+non+inclusi+nel+tuo+piano:+"
                + "%2C".join(bad), status_code=303)
        adapters_ok = _validate_adapters(values, allowed)
        if adapters_ok is None:
            return RedirectResponse(
                f"/targets/{tid}?m=Seleziona+almeno+uno+strumento",
                status_code=303)
        store.set_target_adapters(user["tenant_id"], tid, adapters_ok)
        return RedirectResponse(
            f"/targets/{tid}?m=Strumenti+aggiornati:+{adapters_ok.replace(',', ',+')}",
            status_code=303)

    # ---- target detail / consent / scan -------------------------------
    @app.get("/targets/{tid}", response_class=HTMLResponse)
    def target_page(request: Request, tid: str):
        user = require_tenant_user(request)
        target = store.target(user["tenant_id"], tid)
        if not target:
            raise HTTPException(404)
        consent = store.consent_for_target(user["tenant_id"], tid)
        if consent and consent["status"] == "pending":
            consent = _sync_consent(user["tenant_id"], consent)
        exp = consent_state.expires_at(consent)
        expires = exp.date().isoformat() if exp else None
        consent_expired = bool(
            consent and consent["status"] == "authorized"
            and consent_state.is_expired(consent))
        lang = i18n.request_lang(
            request, user, store.tenant(user["tenant_id"]))
        scans = []
        for s in store.scans_of_target(user["tenant_id"], tid):
            counts_html = ""
            if s["counts"]:
                c = json.loads(s["counts"])
                order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
                counts_html = "".join(
                    f'<span style="color:{SEV_COLORS[k]}">{k[0]}:{c.get(k, 0)}</span>'
                    for k in order if c.get(k))
            status_badge = {
                "done": '<span class="badge b-ok">' + i18n.translate(
                    "completata", lang) + '</span>',
                "queued": '<span class="badge b-wait">' + i18n.translate(
                    "in coda", lang) + '</span>',
                "running": '<span class="badge b-wait">' + i18n.translate(
                    "in corso", lang) + '</span>',
                "failed": '<span class="badge b-bad">' + i18n.translate(
                    "fallita", lang) + '</span>',
            }.get(s["status"], f'<span class="badge b-mut">{html.escape(str(s["status"]))}</span>')
            if s["origin"] == "import":
                status_badge += ' <span class="badge b-mut">⤓ ' + \
                    i18n.translate("importata", lang) + '</span>'
            drift_html = ""
            if s["drift"]:
                d = json.loads(s["drift"])
                # tolerate legacy rows where json.dumps(None) stored "null"
                if isinstance(d, dict):
                    drift_html = f"+{d['added']} / -{d['resolved']}"
            scans.append({"id": s["id"], "created_at": s["created_at"],
                          "status": s["status"], "status_badge": status_badge,
                          "counts_html": counts_html, "drift_html": drift_html})
        allowed = _allowed_tools(user)
        # what will actually run: the stored selection ∩ the plan
        current = [a for a in
                   (target["adapters"] or settings.scan_adapters).split(",")
                   if a in allowed]
        plan_key = _tenant_plan_key(user)
        plan = plan_registry.plan_for(plan_key)
        schedule = store.schedule_for_target(user["tenant_id"], tid)
        schedule_view = None
        if schedule:
            schedule_view = dict(schedule)
            schedule_view["next_local"] = schedule_math.format_local(
                schedule["next_run_at"])
            schedule_view["last_local"] = schedule_math.format_local(
                schedule["last_run_at"])
        _, scan_limit = plan_registry.limits_for(plan_key)
        events = []
        for e in store.schedule_events(user["tenant_id"], tid):
            item = dict(e)
            item["ts_local"] = schedule_math.format_local(e["ts"])
            events.append(item)
        return page(request, "target.html", target=target, consent=consent,
                    consent_expires=expires,
                    consent_expired=consent_expired, scans=scans,
                    panel_adapters=allowed, current_adapters=current,
                    schedule=schedule_view,
                    schedule_events=events,
                    schedule_event_labels={
                        "queued": "scansione accodata",
                        "retry_active": "scansione attiva, retry tra 5 min",
                        "paused_quota": "pausa: quota esaurita",
                        "paused_consent": "pausa: consenso mancante/scaduto",
                        "paused_plan": "pausa: piano/cadenza non valida",
                        "target_missing": "target rimosso",
                        "notified": "notifica inviata",
                        "scan_done": "scansione completata",
                        "scan_failed": "scansione fallita",
                        "saved": "Schedulazione salvata",
                        "disabled": "Schedulazione disattivata",
                    },
                    cadences=(plan.cadences if plan else ()),
                    cadence_labels=schedule_math.CADENCE_LABELS,
                    cadence_estimates=schedule_math.ESTIMATED_MONTHLY,
                    weekdays=schedule_math.WEEKDAYS,
                    estimate=(schedule_math.estimate_monthly(
                        schedule["cadence"]) if schedule else 0),
                    scans_limit=scan_limit,
                    schedule_status={
                        "queued": "in coda",
                        "done": "completata",
                        "failed": "fallita",
                        "skipped_active": "scansione già in corso — nuovo tentativo tra 5 min",
                        "paused_quota": "in pausa: quota mensile esaurita",
                        "skipped_quota": "saltata: quota mensile esaurita",
                        "paused_consent": "in pausa: consenso mancante/scaduto",
                        "paused_plan": "in pausa: piano non include la cadenza",
                        "target_missing": "target rimosso",
                    })

    @app.post("/targets/{tid}/schedule")
    def save_schedule(request: Request, tid: str,
                      cadence: str = Form(...),
                      run_time: str = Form("03:00"),
                      weekday: int = Form(0),
                      day: int = Form(1)):
        user = require_tenant_user(request)
        target = store.target(user["tenant_id"], tid)
        if not target:
            raise HTTPException(404)
        if cadence == "off":
            store.delete_schedule(user["tenant_id"], tid)
            store.log_schedule_event(
                user["tenant_id"], tid, "disabled", user["email"])
            return RedirectResponse(
                f"/targets/{tid}?m=Schedulazione+disattivata",
                status_code=303)
        if cadence not in schedule_math.CADENCES:
            return RedirectResponse(
                f"/targets/{tid}?m=Cadenza+non+valida", status_code=303)
        if not plan_registry.allows_cadence(
                _tenant_plan_key(user), cadence):
            return RedirectResponse(
                f"/targets/{tid}?m=Cadenza+non+inclusa+nel+tuo+piano",
                status_code=303)
        try:
            parsed = time.strptime(run_time, "%H:%M")
        except ValueError:
            return RedirectResponse(
                f"/targets/{tid}?m=Orario+non+valido", status_code=303)
        if not (0 <= weekday <= 6 and 1 <= day <= 28):
            return RedirectResponse(
                f"/targets/{tid}?m=Giorno+non+valido", status_code=303)
        next_run = schedule_math.compute_next_run(
            cadence, parsed.tm_hour, parsed.tm_min, weekday, day)
        store.save_schedule(user["tenant_id"], tid, cadence,
                            parsed.tm_hour, parsed.tm_min, weekday, day,
                            next_run)
        store.log_schedule_event(
            user["tenant_id"], tid, "saved",
            f"{cadence} {run_time} ({user['email']})")
        return RedirectResponse(
            f"/targets/{tid}?m=Schedulazione+salvata", status_code=303)

    @app.post("/targets/{tid}/delete")
    def delete_target(request: Request, tid: str):
        user = require_tenant_user(request)
        target = store.target(user["tenant_id"], tid)
        if not target:
            raise HTTPException(404)
        result = store.delete_target(user["tenant_id"], tid)
        if result == "busy":
            return RedirectResponse(
                f"/targets/{tid}?m=Scansione+in+corso:+"
                "attendi+prima+di+eliminare", status_code=303)
        if result == "not_found":
            raise HTTPException(404)
        return RedirectResponse("/?m=Target+eliminato", status_code=303)

    def _sync_consent(tenant_id: str, consent):
        """Refresh a pending consent from the authority (best effort).

        Mirrors refused/expired/cancelled into the panel so a request
        does not stay "in attesa" forever; returns the fresh row.
        """
        try:
            st = nullaosta_client.fetch_status(
                settings.nullaosta_url, consent["request_id"],
                consent["operator_secret"])
        except nullaosta_client.ConsentError:
            return consent
        status = st.get("status")
        if status == "consented" and st.get("artifact"):
            store.mark_consent_authorized(
                tenant_id, consent["id"], json.dumps(st["artifact"]))
        elif status in ("refused", "expired", "cancelled"):
            note = {"refused": "rifiutata dal proprietario",
                    "expired": "scaduta",
                    "cancelled": "annullata"}[status]
            store.mark_consent_failed(tenant_id, consent["id"], note)
        elif status == "emailed" and not consent["emailed"]:
            store.mark_consent_emailed(tenant_id, consent["id"])
        else:
            return consent
        return store.consent_for_target(
            tenant_id, consent["target_id"]) or consent

    @app.post("/targets/{tid}/consent/request")
    def consent_request(request: Request, tid: str,
                        grantor_contact: str = Form(""),
                        days: int = Form(90)):
        user = require_tenant_user(request)
        target = store.target(user["tenant_id"], tid)
        if not target:
            raise HTTPException(404)
        if not issuer_pubkey():
            return RedirectResponse(
                f"/targets/{tid}?m=Servizio+di+consenso+non+raggiungibile",
                status_code=303)
        try:
            req = nullaosta_client.create_request(
                settings.nullaosta_url,
                grantee=f"{store.tenant(user['tenant_id'])['name']} — permesso platform",
                purpose=(f"Scansione di sicurezza autorizzata del sito "
                         f"{target['host']} (porte: {target['ports']})"),
                subject={"app": "permesso-scan", "target": target["host"],
                         "scope": "host", "ports": target["ports"]},
                days=max(1, min(days, 365)),
                grantor_contact=(grantor_contact.strip() or None))
        except nullaosta_client.ConsentError as exc:
            return RedirectResponse(
                f"/targets/{tid}?m={str(exc)[:120]}", status_code=303)
        store.create_consent(user["tenant_id"], tid, req["request_id"],
                             req["consent_url"], req["operator_secret"],
                             req.get("txt_name"), req.get("txt_value"),
                             emailed=bool(req.get("emailed")))
        if req.get("emailed"):
            return RedirectResponse(
                f"/targets/{tid}?m=Email+inviata+al+proprietario+-+"
                "in+attesa+di+autorizzazione", status_code=303)
        return RedirectResponse(
            f"/targets/{tid}?m=Richiesta+creata:+email+non+inviata,"
            "+condividi+il+link", status_code=303)

    @app.post("/targets/{tid}/consent/check")
    def consent_check(request: Request, tid: str):
        user = require_tenant_user(request)
        target = store.target(user["tenant_id"], tid)
        if not target:
            raise HTTPException(404)
        consent = store.consent_for_target(user["tenant_id"], tid)
        if not consent or consent["status"] != "pending":
            return RedirectResponse(f"/targets/{tid}", status_code=303)
        fresh = _sync_consent(user["tenant_id"], consent)
        if fresh["status"] == "authorized":
            return RedirectResponse(
                f"/targets/{tid}?m=Autorizzazione+firmata+ricevuta+%E2%9C%93",
                status_code=303)
        if fresh["status"] == "failed":
            note = fresh["note"] or "non concesso"
            return RedirectResponse(
                f"/targets/{tid}?m=Consenso+{urllib.parse.quote(note)}",
                status_code=303)
        # legacy authority without /status: fall back to the artifact
        try:
            artifact = nullaosta_client.fetch_artifact(
                settings.nullaosta_url, consent["request_id"],
                consent["operator_secret"])
        except nullaosta_client.ConsentError as exc:
            return RedirectResponse(f"/targets/{tid}?m={str(exc)[:120]}",
                                    status_code=303)
        if artifact is None:
            return RedirectResponse(
                f"/targets/{tid}?m=Consenso+non+ancora+concesso", status_code=303)
        store.mark_consent_authorized(user["tenant_id"], consent["id"],
                                      json.dumps(artifact))
        return RedirectResponse(
            f"/targets/{tid}?m=Autorizzazione+firmata+ricevuta+%E2%9C%93",
            status_code=303)

    @app.post("/targets/{tid}/consent/resend")
    def consent_resend(request: Request, tid: str):
        user = require_tenant_user(request)
        target = store.target(user["tenant_id"], tid)
        if not target:
            raise HTTPException(404)
        consent = store.consent_for_target(user["tenant_id"], tid)
        if not consent or consent["status"] != "pending":
            return RedirectResponse(f"/targets/{tid}", status_code=303)
        try:
            res = nullaosta_client.resend_request(
                settings.nullaosta_url, consent["request_id"],
                consent["operator_secret"], consent["consent_url"])
        except nullaosta_client.ConsentError as exc:
            return RedirectResponse(f"/targets/{tid}?m={str(exc)[:120]}",
                                    status_code=303)
        if res.get("emailed"):
            store.mark_consent_emailed(user["tenant_id"], consent["id"])
            return RedirectResponse(
                f"/targets/{tid}?m=Email+reinviata", status_code=303)
        return RedirectResponse(
            f"/targets/{tid}?m=Invio+non+riuscito:+condividi+il+link",
            status_code=303)

    @app.post("/targets/{tid}/consent/cancel")
    def consent_cancel(request: Request, tid: str):
        user = require_tenant_user(request)
        target = store.target(user["tenant_id"], tid)
        if not target:
            raise HTTPException(404)
        consent = store.consent_for_target(user["tenant_id"], tid)
        if not consent or consent["status"] != "pending":
            return RedirectResponse(f"/targets/{tid}", status_code=303)
        try:
            nullaosta_client.cancel_request(
                settings.nullaosta_url, consent["request_id"],
                consent["operator_secret"])
        except nullaosta_client.ConsentError as exc:
            return RedirectResponse(f"/targets/{tid}?m={str(exc)[:120]}",
                                    status_code=303)
        store.mark_consent_failed(user["tenant_id"], consent["id"],
                                  "annullata")
        return RedirectResponse(
            f"/targets/{tid}?m=Richiesta+annullata", status_code=303)

    @app.post("/targets/{tid}/scan")
    def queue_scan(request: Request, tid: str):
        user = require_tenant_user(request)
        target = store.target(user["tenant_id"], tid)
        if not target:
            raise HTTPException(404)
        consent = store.consent_for_target(user["tenant_id"], tid)
        if not consent or consent["status"] != "authorized":
            return RedirectResponse(
                f"/targets/{tid}?m=Serve+prima+un'+autorizzazione+valida",
                status_code=303)
        if consent_state.is_expired(consent):
            return RedirectResponse(
                f"/targets/{tid}?m=Autorizzazione+scaduta:+"
                "richiedi+un+nuovo+consenso", status_code=303)
        _, scan_limit = plan_registry.limits_for(_tenant_plan_key(user))
        if scan_limit is not None and \
                store.scan_count_for_month(user["tenant_id"]) >= scan_limit:
            return RedirectResponse(
                f"/targets/{tid}?m=Quota+scansioni+mensile+raggiunta",
                status_code=303)
        sid = store.create_scan(user["tenant_id"], tid)
        if sid is None:
            # target deleted between the guard and the enqueue
            raise HTTPException(404)
        return RedirectResponse(f"/scans/{sid}", status_code=303)

    @app.get("/scans/{sid}", response_class=HTMLResponse)
    def scan_page(request: Request, sid: str):
        user = require_tenant_user(request)
        scan = store.scan(user["tenant_id"], sid)
        if not scan:
            raise HTTPException(404)
        target = store.target(user["tenant_id"], scan["target_id"])
        counts_items = []
        if scan["counts"]:
            c = json.loads(scan["counts"])
            for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
                if c.get(k) is not None:
                    counts_items.append((k, c.get(k, 0)))
        return page(request, "scan.html", scan=scan, target=target,
                    counts_items=counts_items,
                    drift=(json.loads(scan["drift"]) if scan["drift"] else None),
                    colors=SEV_COLORS)

    @app.get("/scans/{sid}/report")
    def scan_report(request: Request, sid: str):
        user = require_tenant_user(request)
        scan = store.scan(user["tenant_id"], sid)
        if not scan or not scan["report"]:
            raise HTTPException(404)
        return HTMLResponse(scan["report"])

    # ---- lynis: run on the server, import the result ---------------
    @app.get("/targets/{tid}/lynis", response_class=HTMLResponse)
    def lynis_page(request: Request, tid: str):
        user = require_tenant_user(request)
        target = store.target(user["tenant_id"], tid)
        if not target:
            raise HTTPException(404)
        return page(request, "lynis.html", target=target)

    @app.post("/targets/{tid}/scans/import")
    async def import_scan(request: Request, tid: str,
                          scan_json: UploadFile = File(...),
                          report: UploadFile | None = File(None)):
        """A lynis scan ran ON the server (its owner authorized it there,
        with their own permesso gate) lands in the same target history:
        counts + drift + report, marked as imported."""
        user = require_tenant_user(request)
        target = store.target(user["tenant_id"], tid)
        if not target:
            raise HTTPException(404)
        raw = await scan_json.read()
        if len(raw) > 5_000_000:
            return RedirectResponse(
                f"/targets/{tid}/lynis?m=scan.json+troppo+grande"
                "+(max+5MB)", status_code=303)
        try:
            doc = json.loads(raw)
        except ValueError:
            return RedirectResponse(
                f"/targets/{tid}/lynis?m=Il+file+non+%C3%A8+uno+scan.json"
                "+valido", status_code=303)
        if (not isinstance(doc, dict) or not isinstance(doc.get("findings"), list)
                or not isinstance(doc.get("counts"), dict)
                or not doc.get("host")):
            return RedirectResponse(
                f"/targets/{tid}/lynis?m=scan.json+non+valido:+manca"
                "+host/findings/counts", status_code=303)
        if str(doc["host"]).lower().strip() != target["host"].lower().strip():
            return RedirectResponse(
                f"/targets/{tid}/lynis?m=Lo+scan.json+%C3%A8+di"
                f"+%22{str(doc['host'])[:60]}%22,+non+di+{target['host']}",
                status_code=303)
        report_html = None
        if report is not None:
            rraw = await report.read()
            if len(rraw) > 10_000_000:
                return RedirectResponse(
                    f"/targets/{tid}/lynis?m=report.html+troppo+grande"
                    "+(max+10MB)", status_code=303)
            if rraw.strip():
                report_html = rraw.decode("utf-8", "replace")
        # drift vs the previous completed scan of this target
        prev_json = store.previous_scan_json(
            user["tenant_id"], tid, before_scan_id="")
        drift = None
        if prev_json:
            try:
                from permesso import history
                d = history.diff(json.loads(prev_json), doc)
                drift = {"added": len(d["added"]),
                         "resolved": len(d["resolved"]), "kept": d["kept"],
                         "new_critical": sum(
                             1 for f in d["added"]
                             if f.get("severity") == "CRITICAL"),
                         "new_high": sum(
                             1 for f in d["added"]
                             if f.get("severity") == "HIGH")}
            except Exception:
                drift = None
        sid = store.import_scan(user["tenant_id"], tid,
                                doc.get("counts", {}),
                                drift, report_html, raw.decode("utf-8",
                                                              "replace"))
        if drift and (drift.get("new_critical") or drift.get("new_high")):
            worker._maybe_alert(store.tenant(user["tenant_id"]), target,
                                {"id": sid}, drift)
        return RedirectResponse(f"/scans/{sid}?m=Scansione+importata",
                                status_code=303)

    # ---- billing -------------------------------------------------------
    def _billing_tenant_for_object(obj):
        customer = obj.get("customer")
        row = store.tenant_by_billing_customer(customer) if customer else None
        if row:
            return row
        meta = obj.get("metadata") or {}
        tid = meta.get("tenant_id") or obj.get("client_reference_id")
        return store.tenant(tid) if tid else None

    def _iso_epoch(value):
        try:
            return dt.datetime.fromtimestamp(
                int(value), dt.timezone.utc).isoformat(timespec="seconds")
        except (TypeError, ValueError, OSError):
            return None

    @app.get("/billing", response_class=HTMLResponse)
    def billing_page(request: Request):
        user = require_tenant_admin(request)
        tenant = store.tenant(user["tenant_id"])
        current = plan_registry.plan_for(tenant["plan"]) or \
            plan_registry.plan_for("free")
        return page(request, "billing.html",
                    current=current,
                    billing=store.billing_for_tenant(tenant["id"]),
                    plans=[plan_registry.plan_for(k)
                           for k in ("free", "base", "pro")],
                    billing_enabled=settings.billing_enabled)

    @app.post("/billing/checkout")
    def billing_checkout(request: Request, plan: str = Form(...)):
        user = require_tenant_admin(request)
        if plan not in ("base", "pro"):
            return RedirectResponse("/billing?m=Piano+non+valido",
                                    status_code=303)
        if not settings.billing_enabled:
            return RedirectResponse("/billing?m=Billing+non+configurato",
                                    status_code=303)
        existing = store.billing_for_tenant(user["tenant_id"])
        if existing and existing["status"] in (
                "active", "trialing", "past_due"):
            return RedirectResponse(
                "/billing?m=Gestisci+l'abbonamento+dal+portale",
                status_code=303)
        success = settings.billing_success_url or \
            f"{settings.base_url}/billing?m=Checkout+completato"
        cancel = settings.billing_cancel_url or \
            f"{settings.base_url}/billing?m=Checkout+annullato"
        try:
            url = billing.create_checkout_session(
                secret_key=settings.stripe_secret_key,
                price_id=settings.price_for_plan(plan),
                plan=plan, tenant_id=user["tenant_id"],
                customer_email=user["email"],
                success_url=success, cancel_url=cancel,
                customer_id=(existing["customer_id"] if existing else None))
        except billing.BillingError as exc:
            return RedirectResponse(
                f"/billing?m={str(exc)[:120]}", status_code=303)
        return RedirectResponse(url, status_code=303)

    @app.post("/billing/portal")
    def billing_portal(request: Request):
        user = require_tenant_admin(request)
        row = store.billing_for_tenant(user["tenant_id"])
        if not row or not row["customer_id"]:
            return RedirectResponse(
                "/billing?m=Nessun+cliente+Stripe+collegato",
                status_code=303)
        try:
            url = billing.create_portal_session(
                settings.stripe_secret_key, row["customer_id"],
                f"{settings.base_url}/billing")
        except billing.BillingError as exc:
            return RedirectResponse(
                f"/billing?m={str(exc)[:120]}", status_code=303)
        return RedirectResponse(url, status_code=303)

    @app.post("/billing/webhook")
    async def billing_webhook(request: Request):
        payload = await request.body()
        sig = request.headers.get("stripe-signature", "")
        if not billing.verify_webhook(
                payload, sig, settings.stripe_webhook_secret):
            raise HTTPException(400, "invalid signature")
        try:
            event = json.loads(payload)
        except ValueError:
            raise HTTPException(400, "invalid payload")
        eid = event.get("id")
        etype = event.get("type", "")
        if not eid:
            raise HTTPException(400, "missing event id")
        if store.billing_event_seen(eid):
            return {"ok": True, "duplicate": True}
        obj = (event.get("data") or {}).get("object") or {}
        if etype == "checkout.session.completed":
            meta = obj.get("metadata") or {}
            tid = obj.get("client_reference_id") or meta.get("tenant_id")
            plan = meta.get("plan")
            if tid and plan in ("base", "pro"):
                store.upsert_billing(
                    tid, customer_id=obj.get("customer"),
                    subscription_id=obj.get("subscription"),
                    price_id=(meta.get("price_id") or None),
                    status="active")
                store.set_tenant_plan(tid, plan)
        elif etype in ("customer.subscription.updated",
                       "customer.subscription.deleted"):
            tenant = _billing_tenant_for_object(obj)
            if tenant:
                status = obj.get("status") or ""
                price_id = ""
                try:
                    price_id = obj["items"]["data"][0]["price"]["id"]
                except (KeyError, IndexError, TypeError):
                    pass
                plan = settings.plan_for_price(price_id) or \
                    (obj.get("metadata") or {}).get("plan")
                if etype.endswith("deleted") or status in (
                        "canceled", "unpaid", "incomplete_expired"):
                    plan = "free"
                elif status not in ("active", "trialing", "past_due"):
                    plan = None
                store.upsert_billing(
                    tenant["id"], subscription_id=obj.get("id"),
                    price_id=price_id or None, status=status,
                    current_period_end=_iso_epoch(
                        obj.get("current_period_end")))
                if plan:
                    store.set_tenant_plan(tenant["id"], plan)
        store.record_billing_event(eid, etype)
        return {"ok": True}

    # ---- platform admin ------------------------------------------------
    @app.get("/admin", response_class=HTMLResponse)
    def admin_page(request: Request):
        user = require_user(request)
        if user["role"] != "platform":
            raise HTTPException(403)
        tenants = []
        for t in store.tenants():
            tenants.append({
                "id": t["id"], "name": t["name"],
                "created_at": t["created_at"], "plan": t["plan"],
                "n_users": len(store.users_of_tenant(t["id"])),
                "n_targets": len(store.targets(t["id"])),
                "users": [dict(u) for u in store.users_of_tenant(t["id"])],
            })
        temp_pw=request.cookies.get("pp_tmpw", "")
        resp = page(request, "admin.html", tenants=tenants,
                    plan_catalog=plan_registry.catalog(),
                    one_time_code=temp_pw)
        resp.headers["Cache-Control"] = "no-store"
        if temp_pw:
            resp.delete_cookie("pp_tmpw")
        return resp

    @app.get("/admin/audit", response_class=HTMLResponse)
    def admin_audit(request: Request):
        user = require_user(request)
        if user["role"] != "platform":
            raise HTTPException(403)
        # 1) the consent authority's hash-chained log (server-side fetch;
        #    the admin token never reaches the browser)
        consent_log, consent_err = None, ""
        if settings.nullaosta_admin_token:
            try:
                consent_log = nullaosta_client.fetch_audit(
                    settings.nullaosta_url, settings.nullaosta_admin_token)
            except nullaosta_client.ConsentError as exc:
                consent_err = str(exc)
        # 2) platform activity, rebuilt from the database
        lang = i18n.request_lang(request, user, None)
        events = []
        for s in store.recent_scans_all(30):
            c = json.loads(s["counts"]) if s["counts"] else {}
            tot = sum(c.values()) if c else 0
            detail = i18n.translate(
                "scan {host} → {status}", lang,
                host=s["target_host"],
                status=i18n.translate(s["status"], lang))
            if s["status"] == "done":
                detail += i18n.translate(" ({n} rilievi)", lang, n=tot)
            if s["error"]:
                detail += f" · {s['error'][:60]}"
            events.append({"ts": s["created_at"],
                           "kind": i18n.translate("scansione", lang),
                           "tenant": s["tenant_name"], "detail": detail})
        for c in store.recent_consents_all(30):
            ev = ""
            if c["artifact"]:
                try:
                    ev = i18n.translate(
                        " (via {evidence})", lang,
                        evidence=json.loads(c["artifact"])
                        ["authorization"]["evidence"])
                except (ValueError, KeyError):
                    pass
            detail = i18n.translate(
                "consenso {host} → {status}{evidence}", lang,
                host=c["target_host"],
                status=i18n.translate(c["status"], lang), evidence=ev)
            events.append({"ts": c["created_at"],
                           "kind": i18n.translate("consenso", lang),
                           "tenant": c["tenant_name"], "detail": detail})
        for u in store.recent_users_all(30):
            who = u["tenant_name"] or i18n.translate("platform", lang)
            events.append({
                "ts": u["created_at"],
                "kind": i18n.translate("utente", lang),
                "tenant": who,
                "detail": f"{u['email']} ({i18n.translate(u['role'], lang)})"})
        for t in store.tenants():
            events.append({"ts": t["created_at"],
                           "kind": i18n.translate("tenant", lang),
                           "tenant": t["name"],
                           "detail": i18n.translate("creato", lang)})
        events.sort(key=lambda e: e["ts"], reverse=True)
        return page(request, "admin_audit.html", consent_log=consent_log,
                    consent_err=consent_err,
                    token_configured=bool(settings.nullaosta_admin_token),
                    events=events[:60])

    @app.post("/admin/tenants")
    def admin_create_tenant(request: Request, name: str = Form(...),
                            plan: str = Form("free")):
        user = require_user(request)
        if user["role"] != "platform":
            raise HTTPException(403)
        if plan not in plan_registry.PLANS:
            plan = "free"
        store.create_tenant(name.strip(), plan=plan)
        return RedirectResponse("/admin?m=Tenant+creato", status_code=303)

    @app.post("/admin/tenants/{tenant_id}/plan")
    def admin_set_plan(request: Request, tenant_id: str,
                       plan: str = Form(...)):
        user = require_user(request)
        if user["role"] != "platform":
            raise HTTPException(403)
        if plan not in plan_registry.PLANS:
            return RedirectResponse(
                "/admin?m=Piano+sconosciuto", status_code=303)
        store.set_tenant_plan(tenant_id, plan)
        return RedirectResponse(
            "/admin?m=Piano+aggiornato+(" + plan.replace(",", "%2C") + ")",
            status_code=303)

    def _temp_pw_redirect(url: str, pw: str, msg: str):
        """One-time temporary password: an httponly, short-lived cookie
        the admin page consumes on first render — never in the URL
        (history, access logs)."""
        resp = RedirectResponse(url + "?m=" + msg, status_code=303)
        resp.set_cookie("pp_tmpw", pw, httponly=True, samesite="lax",
                        max_age=120)
        return resp

    @app.post("/admin/users")
    def admin_create_user(request: Request, tenant_id: str = Form(...),
                          email: str = Form(...), role: str = Form("member")):
        user = require_user(request)
        if user["role"] != "platform":
            raise HTTPException(403)
        if store.user_by_email(email):
            return RedirectResponse("/admin?m=Email+gi%C3%A0+presente",
                                    status_code=303)
        role = role if role in ("member", "admin") else "member"
        pw = security.temp_password()
        store.create_user(email, security.hash_password(pw), role, tenant_id)
        import urllib.parse
        return _temp_pw_redirect("/admin", pw, "Utente+creato")

    @app.post("/admin/tenants/{tenant_id}/rename")
    def admin_rename_tenant(request: Request, tenant_id: str,
                            name: str = Form(...)):
        require_platform(request)
        name = name.strip()
        if not name:
            return RedirectResponse("/admin?m=Nome+non+valido",
                                    status_code=303)
        if not store.rename_tenant(tenant_id, name):
            raise HTTPException(404)
        return RedirectResponse("/admin?m=Tenant+rinominato",
                                status_code=303)

    @app.post("/admin/tenants/{tenant_id}/delete")
    def admin_delete_tenant(request: Request, tenant_id: str):
        require_platform(request)
        result = store.delete_tenant(tenant_id)
        if result == "not_found":
            raise HTTPException(404)
        if result == "busy":
            return RedirectResponse(
                "/admin?m=Tenant+con+scansioni+in+corso:+attendi",
                status_code=303)
        if result == "billing_active":
            return RedirectResponse(
                "/admin?m=Tenant+con+abbonamento+attivo:+"
                "annulla+prima+il+billing", status_code=303)
        return RedirectResponse("/admin?m=Tenant+eliminato",
                                status_code=303)

    @app.post("/admin/users/{user_id}/update")
    def admin_update_user(request: Request, user_id: str,
                          email: str = Form(...),
                          role: str = Form(...)):
        require_platform(request)
        result = store.update_user(user_id, email, role)
        if result == "not_found":
            raise HTTPException(404)
        if result == "forbidden":
            raise HTTPException(403)
        msg = {"updated": "Utente+aggiornato",
               "email_taken": "Email+gi%C3%A0+presente",
               "bad_role": "Ruolo+non+valido",
               "last_admin": "Impossibile+rimuovere+l'ultimo+admin+"
                             "del+tenant"}[result]
        return RedirectResponse(f"/admin?m={msg}", status_code=303)

    @app.post("/admin/users/{user_id}/password")
    def admin_reset_user_password(request: Request, user_id: str):
        require_platform(request)
        pw = security.temp_password()
        result = store.set_user_password(
            user_id, security.hash_password(pw))
        if result == "not_found":
            raise HTTPException(404)
        if result == "forbidden":
            raise HTTPException(403)
        return _temp_pw_redirect("/admin", pw, "Password+reimpostata")

    @app.post("/admin/users/{user_id}/delete")
    def admin_delete_user(request: Request, user_id: str):
        require_platform(request)
        result = store.delete_user(user_id)
        if result == "not_found":
            raise HTTPException(404)
        if result == "forbidden":
            raise HTTPException(403)
        if result == "last_admin":
            return RedirectResponse(
                "/admin?m=Impossibile+eliminare+l'ultimo+admin+del+tenant",
                status_code=303)
        return RedirectResponse("/admin?m=Utente+eliminato",
                                status_code=303)

    if state["error"]:
        import logging
        logging.getLogger("permesso.platform").warning(
            "consent authority not reachable at boot: %s "
            "(will retry on the first consent request)", state["error"])

    return app


app = create_app()
