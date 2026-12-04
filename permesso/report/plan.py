"""Self-contained HTML remediation plan — same theme as the scan report.

Imports the report's stylesheet so the two artifacts stay in visual
lockstep; localized EN/IT like the report chrome; brandable; print-friendly.
"""
from __future__ import annotations

import html

from .html import _CSS, SEV_COLORS

PRIO_COLORS = {"P0": "#a4080e", "P1": "#d13b10", "P2": "#c78a03",
               "P3": "#5b6470"}

_PLAN_CSS = """
table{width:100%;border-collapse:collapse;margin:12px 0;font-size:13.5px}
th,td{border:1px solid var(--line);padding:7px 10px;text-align:left;vertical-align:top}
th{background:var(--bg)}
ol.steps{margin:8px 0 8px 20px;padding:0}
ol.steps li{margin:5px 0}
.pkg{border:1px solid var(--line);border-radius:8px;padding:16px 18px;margin:14px 0}
.pkg h3{margin:0 0 2px;font-size:16px}
.pkg .sub{font-size:12.5px;color:var(--muted);margin:0 0 10px}
.pkg .label{font-weight:700;font-size:13px;margin:10px 0 2px}
.pkg .fixes{font-size:12px;color:var(--muted);margin-top:10px}
"""

PLAN_STR = {
    "en": {
        "title": "Remediation plan",
        "subtitle": "Prioritized work packages from the authorized scan",
        "scan_data": "Scan data",
        "target": "Target", "ports": "Ports",
        "authorized_for": "Authorized for", "scope_label": "Scope",
        "scan_window": "Scan window",
        "findings_logged": "Findings logged", "unique_issues": "Unique issues",
        "packages": "Work packages",
        "effort": "Effort", "owner": "Owner",
        "why": "Why it matters", "steps": "Steps",
        "verification": "Verification", "acceptance": "Acceptance criteria",
        "fixes_findings": "Findings this package clears",
        "coverage": "Coverage & honesty notes",
        "scan_notes": "Scan notes",
        "unmatched": "No packaged rule matched",
        "skipped": "Checks skipped (tools not available on this machine)",
        "errors": "Adapter errors",
        "honesty": "This plan is generated from the findings of an "
                   "authorized scan, not a pentest — a clean board means "
                   "clean within the checks that ran.",
        "footer": "Remediation plan backed by a signed, expiring "
                  "authorization record. Fixes reference the scan "
                  "report's finding IDs. Scan only what you are "
                  "authorized to test.",
    },
    "it": {
        "title": "Piano di remediation",
        "subtitle": "Pacchetti di lavoro in ordine di priorità dalla "
                    "scansione autorizzata",
        "scan_data": "Dati della scansione",
        "target": "Obiettivo", "ports": "Porte",
        "authorized_for": "Autorizzato per", "scope_label": "Perimetro",
        "scan_window": "Finestra di scansione",
        "findings_logged": "Risultati registrati",
        "unique_issues": "Problemi unici",
        "packages": "Pacchetti di lavoro",
        "effort": "Sforzo", "owner": "Responsabile",
        "why": "Perché conta", "steps": "Passi",
        "verification": "Verifica", "acceptance": "Criteri di accettazione",
        "fixes_findings": "Risultati risolti da questo pacchetto",
        "coverage": "Copertura e note",
        "scan_notes": "Note della scansione",
        "unmatched": "Nessuna regola pronta per",
        "skipped": "Controlli non eseguiti (strumenti non disponibili su "
                   "questa macchina)",
        "errors": "Errori degli adattatori",
        "honesty": "Questo piano deriva da una scansione autorizzata, non "
                   "da un pentest — nessun risultato significa pulito solo "
                   "entro i controlli eseguiti.",
        "footer": "Piano di remediation coperto da un'autorizzazione firmata "
                  "con scadenza. I rimedi referenziano gli ID dei risultati "
                  "del report di scansione. Scansiona solo ciò che sei "
                  "autorizzato a testare.",
    },
}


def _chip(label: str, count: int) -> str:
    return (f'<span class="chip" style="background:{SEV_COLORS[label]}">'
            f'{label} {count}</span>')


def _pkg_card(p: dict, t: dict) -> str:
    color = PRIO_COLORS.get(p.get("priority", "P3"), "#5b6470")
    sub = (f'{html.escape(t["effort"])}: {html.escape(p.get("effort", ""))}'
           f' · {html.escape(t["owner"])}: {html.escape(p.get("owner", ""))}')
    why = (f'<p><b>{html.escape(t["why"])}:</b> '
           f'{html.escape(p.get("why", ""))}</p>') if p.get("why") else ""
    steps = ""
    if p.get("steps"):
        items = "".join(f"<li>{html.escape(s)}</li>" for s in p["steps"])
        steps = f'<div class="label">{html.escape(t["steps"])}</div><ol class="steps">{items}</ol>'
    snippet = ""
    if p.get("snippet"):
        snippet = (f'<div class="label">{html.escape("code")}</div>'
                   f'<pre>{html.escape(p["snippet"])}</pre>')
    verification = ""
    if p.get("verification"):
        verification = (f'<div class="label">{html.escape(t["verification"])}</div>'
                        f'<pre>{html.escape(p["verification"])}</pre>')
    acceptance = ""
    if p.get("acceptance"):
        items = "".join(f"<li>{html.escape(a)}</li>" for a in p["acceptance"])
        acceptance = (f'<div class="label">{html.escape(t["acceptance"])}</div>'
                      f'<ol class="steps">{items}</ol>')
    fixes = ""
    if p.get("findings"):
        rows = []
        for f in p["findings"]:
            sev = f.get("severity", "INFO")
            sev_color = SEV_COLORS.get(sev, "#5b6470")
            ids = " ".join(f'<code>{html.escape(i)}</code>' for i in f.get("ids", []))
            ev = f' <span class="muted">({html.escape(str(f.get("evidence", ""))[:120])})</span>' \
                if f.get("evidence") else ""
            rows.append(
                f'<tr><td><span class="badge" style="background:{sev_color}">'
                f'{html.escape(sev)}</span></td><td>{html.escape(f["title"])}{ev}</td>'
                f'<td>{ids}</td></tr>')
        table = (f'<table><tr><th></th><th>{html.escape(t["fixes_findings"])}</th>'
                 f'<th>ID</th></tr>{"".join(rows)}</table>')
        fixes = table
    return f"""
<div class="pkg">
  <div class="head"><h3>{html.escape(p.get("title", ""))}</h3>
  <span class="badge" style="background:{color}">{html.escape(p.get("priority", "P3"))}</span></div>
  <div class="sub">{sub}</div>
  {why}{steps}{snippet}{verification}{acceptance}{fixes}
</div>"""


def render_plan(plan: dict, branding: dict | None = None) -> str:
    branding = branding or {}
    lang = branding.get("language") or plan.get("lang", "en")
    if lang not in PLAN_STR:
        raise ValueError(f"unknown plan language: {lang!r}")
    t = PLAN_STR[lang]
    agency = branding.get("agency_name", "")
    logo = branding.get("logo_text", "permesso")
    accent = branding.get("accent_color", "#23408e")
    css = _CSS.replace("--accent:#23408e", f"--accent:{accent}") + _PLAN_CSS

    scan = plan.get("scan", {})
    counts = scan.get("counts", {})
    chips = "".join(_chip(s, counts.get(s, 0)) for s in
                    ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))
    authz = scan.get("authorization", {})

    meta = f"""
<div class="meta">
  <div><b>{html.escape(t["target"])}</b> {html.escape(plan.get("host", ""))}</div>
  <div><b>{html.escape(t["ports"])}</b> {html.escape(", ".join(map(str, plan.get("ports", []))))}</div>
  <div><b>{html.escape(t["authorized_for"])}</b> {html.escape(str(authz.get("owner", "?")))}</div>
  <div><b>{html.escape(t["scope_label"])}</b> {html.escape(str(authz.get("scope", "?")))}</div>
  <div><b>{html.escape(t["scan_window"])}</b> {html.escape(str(scan.get("started_at", "?")))} → {html.escape(str(scan.get("finished_at", "?")))}</div>
  <div><b>{html.escape(t["findings_logged"])}</b> {plan.get("finding_count", 0)} · <b>{html.escape(t["unique_issues"])}</b> {plan.get("unique_count", 0)}</div>
</div>"""

    packages_html = "".join(_pkg_card(p, t) for p in plan.get("packages", []))

    cov = plan.get("coverage", {})
    notices = []
    for n in cov.get("notes", []):
        notices.append(f'<li>{html.escape(n)}</li>')
    if cov.get("notes"):
        notices.insert(0, f'<b>{html.escape(t["scan_notes"])}:</b>')
    if cov.get("unmatched"):
        items = "".join(f'<li>{html.escape(f["title"])}</li>'
                       for f in cov["unmatched"])
        notices.append(f'<b>{html.escape(t["unmatched"])}:</b><ul>{items}</ul>')
    if cov.get("skipped"):
        items = "".join(
            f'<li><b>{html.escape(s["adapter"])}</b>: {html.escape(s["reason"])}</li>'
            for s in cov["skipped"])
        notices.append(f'<b>{html.escape(t["skipped"])}:</b><ul>{items}</ul>')
    if cov.get("errors"):
        items = "".join(
            f'<li><b>{html.escape(e["adapter"])}</b>: {html.escape(e["error"])}</li>'
            for e in cov["errors"])
        notices.append(f'<b>{html.escape(t["errors"])}:</b><ul>{items}</ul>')
    coverage_html = ""
    if notices:
        coverage_html = (f'<div class="notice">{"".join(notices)}'
                         f'<p>{html.escape(t["honesty"])}</p></div>')

    byline = f'generated by {html.escape(logo)}'
    if agency:
        byline += f' · prepared by {html.escape(agency)}'
    footer = branding.get("footer") or t["footer"]

    return f"""<!doctype html>
<html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(logo)} — {html.escape(t["title"])} — {html.escape(plan.get("host", ""))}</title>
<style>{css}</style></head>
<body><div class="wrap">
<div class="logo">{html.escape(logo)}</div>
<h1>{html.escape(t["title"])}</h1>
<div class="muted">{html.escape(t["subtitle"])} · {byline}</div>
<div class="chips">{chips}</div>
<div class="summary">{html.escape(scan.get("summary", ""))}</div>
<h2>{html.escape(t["scan_data"])}</h2>
{meta}
{coverage_html}
<h2>{html.escape(t["packages"])}</h2>
{packages_html}
<footer>{html.escape(footer)}</footer>
</div></body></html>"""
