"""Lightweight panel i18n: Italian source strings, English translations.

The panel is server-rendered, so translations live next to the app and
are applied by a small helper — no JS framework, no external service.
Tenant language is stored in ``tenants.lang`` (the same value drives
CLI reports and email); anonymous/platform users use a cookie.
"""
from __future__ import annotations

from .public_i18n import EN_PUBLIC

SUPPORTED = ("it", "en")
DEFAULT = "it"

# source string -> English. Missing entries fall back to the Italian
# source, which keeps the UI usable while translations are completed.
EN = {
    # generic / navigation
    "Accedi": "Log in",
    "Non hai un account? Per registrarti invia una email a":
        "No account? To sign up, send an email to",
    "Home": "Home",
    "FAQ": "FAQ",
    "Privacy": "Privacy",
    "Cookie": "Cookies",
    "Termini": "Terms",
    "DPA": "DPA",
    "Permesso — scansione di sicurezza autorizzata con consenso verificabile.":
        "Permesso — authorized security scanning with verifiable consent.",
    "Accedi al panel": "Open the panel",
    "Accedi per iniziare": "Log in to get started",
    "Domande frequenti": "Frequently asked questions",
    "Leggi le FAQ": "Read the FAQ",
    "Scansione di sicurezza autorizzata": "Authorized security scanning",
    "Permesso verifica siti e server solo dopo un consenso verificabile: scansioni, report chiari e monitoraggio nel tempo.":
        "Permesso checks sites and servers only after verifiable consent: scans, clear reports and monitoring over time.",
    "Sicurezza verificabile, non promesse": "Verifiable security, not promises",
    "Scansione di sicurezza autorizzata, con consenso verificabile":
        "Authorized security scanning with verifiable consent",
    "Permesso controlla siti e server solo dopo un'autorizzazione firmata: header e TLS, WordPress, esposizioni note e hardening. Report chiari, drift nel tempo e monitoraggio programmato.":
        "Permesso checks sites and servers only after a signed authorization: headers and TLS, WordPress, known exposures and hardening. Clear reports, drift over time and scheduled monitoring.",
    "Come funziona": "How it works",
    "Aggiungi il target": "Add the target",
    "Indichi host e porte. Il panel non lancia nulla finché non esiste un consenso valido.":
        "You provide host and ports. The panel runs nothing until a valid consent exists.",
    "Dimostra il consenso": "Prove consent",
    "Il proprietario autorizza via record DNS TXT o link monouso. L'autorizzazione è firmata e verificabile.":
        "The owner authorizes via DNS TXT record or one-time link. The authorization is signed and verifiable.",
    "Leggi il report": "Read the report",
    "La scansione produce rilievi, remediation e confronto nel tempo. Le schedulazioni rispettano consenso, piano e quota.":
        "The scan produces findings, remediation and comparison over time. Schedules respect consent, plan and quota.",
    "Cosa controlla": "What it checks",
    "Header HTTP di sicurezza e configurazione TLS":
        "HTTP security headers and TLS configuration",
    "Fingerprint WordPress, plugin, temi e vulnerabilità note":
        "WordPress fingerprint, plugins, themes and known vulnerabilities",
    "Template nuclei per esposizioni e configurazioni rischiose":
        "Nuclei templates for exposures and risky configurations",
    "Audit Lynis del sistema operativo, importato nel panel":
        "Lynis operating-system audit, imported into the panel",
    "Nessuna exploit: i controlli sono non distruttivi e avviano solo con autorizzazione valida.":
        "No exploitation: checks are non-destructive and start only with valid authorization.",
    "Pronto a verificare il tuo perimetro?":
        "Ready to check your perimeter?",
    "Parti da un target, raccogli il consenso e ottieni un report che puoi condividere con chi deve correggere.":
        "Start from a target, collect consent and get a report you can share with whoever must fix the findings.",
    "Accesso riservato: gli utenti vengono creati dall'amministratore.":
        "Restricted access: users are created by the administrator.",
    "Email": "Email",
    "Password": "Password",
    "Entra": "Sign in",
    "Esci": "Log out",
    "Target": "Targets",
    "Piano": "Plan",
    "Piattaforma": "Platform",
    "Tenant": "Tenants",
    "Audit": "Audit",
    "permesso platform": "permesso platform",
    "Lingua": "Language",
    # home
    "I tuoi target": "Your targets",
    "target": "targets",
    "scansioni questo mese": "scans this month",
    "Host": "Host",
    "Etichetta": "Label",
    "Porte": "Ports",
    "Consenso": "Consent",
    "Ultima scansione": "Last scan",
    "Prossima": "Next",
    "Apri": "Open",
    "Nessun target: aggiungi il primo qui sotto.":
        "No targets yet: add the first one below.",
    "Aggiungi target": "Add target",
    "Host (dominio o IP, senza https://)":
        "Host (domain or IP, without https://)",
    "Etichetta": "Label",
    "Porte (default 80,443)": "Ports (default 80,443)",
    "Strumenti di scansione": "Scan tools",
    "Aggiungi": "Add",
    "es. client-site.it": "e.g. client-site.it",
    "es. Cliente Rossi — sito vetrina": "e.g. Rossi Ltd — brochure site",
    "Porte: {ports}": "Ports: {ports}",
    # target / consent
    "Porte: {ports} — aggiunto il {date}":
        "Ports: {ports} — added on {date}",
    "autorizzazione scaduta": "authorization expired",
    "scaduta il {date} — richiedi un nuovo consenso.":
        "expired on {date} — request a new consent.",
    "✓ autorizzato via nullaosta": "✓ authorized via nullaosta",
    "emesso il {issued} · scadenza {expires}":
        "issued on {issued} · expires {expires}",
    "consenso in attesa": "consent pending",
    "consenso non ottenuto": "consent not granted",
    "nessuna autorizzazione": "no authorization",
    "— senza consenso firmato la scansione non parte.":
        "— without signed consent the scan cannot start.",
    "Questi controlli girano su": "These checks run against",
    "— deseleziona ciò che non serve (es. wordpress su siti non-WP: verrà comunque saltato da solo se il fingerprint è negativo).":
        "— deselect what you do not need (e.g. wordpress on non-WP sites: it is skipped automatically when the fingerprint is negative).",
    "Salva strumenti": "Save tools",
    "Audit del server (Lynis) →": "Server audit (Lynis) →",
    "hardening del sistema, lanciato da te sul server e importato qui":
        "system hardening, run by you on the server and imported here",
    "Ottenere il consenso": "Obtain consent",
    "Email inviata al proprietario — in attesa di autorizzazione.":
        "Email sent to the owner — waiting for authorization.",
    "Email non inviata — condividi il link qui sotto.":
        "Email not sent — share the link below.",
    "Link monouso per il proprietario del sito:":
        "One-time link for the site owner:",
    "…oppure digli di pubblicare questo record TXT su":
        "…or ask them to publish this TXT record on",
    "e cliccare «verifica» nella pagina del consenso:":
        "and click «verify» on the consent page:",
    "Ricontrolla ora": "Check now",
    "Reinvia email": "Resend email",
    "Annulla richiesta": "Cancel request",
    "Annullare questa richiesta di consenso?":
        "Cancel this consent request?",
    "Richiedi l'autorizzazione (nullaosta)":
        "Request authorization (nullaosta)",
    "Email del proprietario (opzionale — riceverà il link se SMTP è attivo)":
        "Owner email (optional — they receive the link if SMTP is enabled)",
    "Validità del consenso (giorni)": "Consent validity (days)",
    "Richiedi consenso": "Request consent",
    "Scansioni": "Scans",
    "Data": "Date",
    "Stato": "Status",
    "Rilievi": "Findings",
    "Drift": "Drift",
    "Nessuna scansione ancora.": "No scans yet.",
    "▶ Scansiona ora": "▶ Scan now",
    "scannerà {host} con l'autorizzazione firmata":
        "will scan {host} with the signed authorization",
    "Autorizzazione scaduta: richiedi un nuovo consenso per scansionare.":
        "Authorization expired: request a new consent to scan.",
    "Monitoraggio": "Monitoring",
    "attiva": "active",
    "in pausa": "paused",
    "prossima: {next} · ultima: {last}":
        "next: {next} · last: {last}",
    "Ultimo esito: {status}": "Last result: {status}",
    "Cadenza": "Cadence",
    "Disattivata": "Disabled",
    "Ora (Europe/Rome)": "Time (Europe/Rome)",
    "Giorno della settimana (per settimanale)":
        "Day of week (for weekly)",
    "Giorno del mese (per mensile, 1-28)":
        "Day of month (for monthly, 1-28)",
    "Salva schedulazione": "Save schedule",
    "Scansioni/mese stimate: ~{estimate} · quota piano: {limit}":
        "Estimated scans/month: ~{estimate} · plan quota: {limit}",
    "Il piano {plan} non include schedulazioni. Puoi comunque scansionare manualmente.":
        "The {plan} plan does not include schedules. You can still scan manually.",
    "Storico esecuzioni": "Run history",
    "Quando": "When",
    "Evento": "Event",
    "Dettaglio": "Detail",
    "Nessun evento registrato.": "No events recorded.",
    "Zona pericolosa": "Danger zone",
    "Elimina target": "Delete target",
    "Eliminare definitivamente questo target con consensi e storico scansioni?":
        "Permanently delete this target with its consents and scan history?",
    "rimuove target, consensi e storico scansioni — irreversibile":
        "removes target, consents and scan history — irreversible",
    # scan
    "Scansione di {host}": "Scan of {host}",
    "Drift vs scansione precedente: +{added} nuovi, -{resolved} risolti, {kept} invariati":
        "Drift vs previous scan: +{added} new, -{resolved} resolved, {kept} unchanged",
    "⚠ {critical} CRITICAL e {high} HIGH nuovi (alert inviato)":
        "⚠ {critical} CRITICAL and {high} HIGH new (alert sent)",
    "Prima scansione di questo target: nessun confronto disponibile.":
        "First scan of this target: no comparison available.",
    "Apri il report completo ↗": "Open the full report ↗",
    "fallita": "failed",
    "il worker la esegue entro pochi secondi — ricarica la pagina.":
        "the worker runs it within a few seconds — reload the page.",
    "← Torna al target": "← Back to target",
    "completata": "completed",
    "in coda": "queued",
    "in corso": "running",
    "importata": "imported",
    # billing
    "Piano e billing": "Plan and billing",
    "Il tuo piano": "Your plan",
    "scansioni/mese": "scans/month",
    "Abbonamento:": "Subscription:",
    "rinnovo/scadenza": "renewal/expiry",
    "Billing Stripe non configurato: imposta le variabili d’ambiente per abilitare checkout e portale.":
        "Stripe billing is not configured: set the environment variables to enable checkout and the portal.",
    "Piani": "Plans",
    "Prezzo": "Price",
    "Strumenti": "Tools",
    "attuale": "current",
    "gestisci dal portale": "manage in the portal",
    "Passa a {plan}": "Switch to {plan}",
    "Gestisci abbonamento / metodo di pagamento":
        "Manage subscription / payment method",
    "interno": "internal",
    "€0/mese": "€0/month",
    "€6/mese": "€6/month",
    "€12/mese": "€12/month",
    "active": "active",
    "trialing": "trialing",
    "past_due": "past due",
    "canceled": "canceled",
    "unpaid": "unpaid",
    # admin
    "Registro di audit →": "Audit log →",
    "Target max": "Max targets",
    "· creato {date} · {n} target": "· created {date} · {n} targets",
    "Rinomina": "Rename",
    "Elimina tenant": "Delete tenant",
    "Eliminare definitivamente questo tenant con utenti, target e scansioni?":
        "Permanently delete this tenant with its users, targets and scans?",
    "Utenti": "Users",
    "Salva": "Save",
    "Reset password": "Reset password",
    "Elimina": "Delete",
    "Eliminare definitivamente questo utente?":
        "Permanently delete this user?",
    "Nessun utente.": "No users.",
    "Nuovo tenant": "New tenant",
    "Nuovo tenant (agenzia o cliente pilota)":
        "New tenant (agency or pilot customer)",
    "Piano (strumenti e limiti)": "Plan (tools and limits)",
    "Crea tenant": "Create tenant",
    "Invita un utente": "Invite user",
    "Ruolo": "Role",
    "member (usa il tenant)": "member (uses the tenant)",
    "admin (gestisce il tenant)": "admin (manages the tenant)",
    "Crea utente": "Create user",
    "la password temporanea viene mostrata una sola volta":
        "the temporary password is shown only once",
    "Password temporanea (mostrata solo ora):":
        "Temporary password (shown only now):",
    "es. Studio Rossi": "e.g. Rossi Ltd",
    # audit
    "Registro di audit": "Audit log",
    "Due fonti: la catena di consensi di nullaosta (hash-chained, immutabile) e l'attività del platform (ricostruita dal database).":
        "Two sources: the nullaosta consent chain (hash-chained, immutable) and platform activity (rebuilt from the database).",
    "✓ catena integra": "✓ chain intact",
    "⚠ catena MANOMESSA": "⚠ chain TAMPERED",
    "— {n} eventi recenti da nullaosta": "— {n} recent events from nullaosta",
    "Richiesta": "Request",
    "Il registro di nullaosta non è collegato: imposta":
        "The nullaosta log is not connected: set",
    "nel": "in",
    "del platform (è lo stesso ADMIN_TOKEN del":
        "of the platform (it is the same ADMIN_TOKEN as",
    "Attività del platform": "Platform activity",
    "Tipo": "Type",
    "Ancora nessuna attività.": "No activity yet.",
    "← Torna ad admin": "← Back to admin",
    # lynis
    "Audit del server con Lynis — {host}":
        "Server audit with Lynis — {host}",
    "Lynis analizza l'hardening del sistema operativo":
        "Lynis audits the operating system hardening",
    "sul server stesso": "on the server itself",
    ": SSH, permessi dei file, kernel, servizi. Questo pannello non entra mai nei tuoi server (niente credenziali SSH da queste parti, per scelta di design): l'audit lo lanci tu sul server, poi carichi qui il risultato — finisce nella stessa storia del target, con drift e confronto nel tempo.":
        ": SSH, file permissions, kernel, services. This panel never logs into your servers (no SSH credentials here, by design): you run the audit on the server, then upload the result — it lands in the same target history, with drift and comparison over time.",
    "I passi (sul server, via SSH)": "Steps (on the server, via SSH)",
    "Installa Lynis (Debian/Ubuntu:": "Install Lynis (Debian/Ubuntu:",
    "; altre distribuzioni:": "; other distributions:",
    "Installa permesso:": "Install permesso:",
    "(su Debian:": "(on Debian:",
    "Autorizza la scansione — è il tuo server, l'autorizzazione la firmi tu:":
        "Authorize the scan — it is your server, you sign the authorization:",
    "Lancia l'audit completo (con": "Run the full audit (with",
    ": senza root Lynis è limitato):": ": without root Lynis is limited):",
    "Scarica dal server i due file": "Download the two files from the server",
    ") e caricali qui sotto.": ") and upload them below.",
    "Licenza:": "License:",
    "Lynis è GPLv3 e gira come programma esterno sul tuo server; permesso legge solo il suo report — nessun codice GPL entra in permesso.":
        "Lynis is GPLv3 and runs as an external program on your server; permesso only reads its report — no GPL code enters permesso.",
    "Carica il risultato": "Upload the result",
    "(obbligatorio — generato dal comando qui sopra)":
        "(required — generated by the command above)",
    "(opzionale — così il report si apre anche dal pannello)":
        "(optional — so the report opens from the panel too)",
    "Importa scansione": "Import scan",
    "lo": "the",
    "nello scan.json deve essere": "in scan.json must be",
    "— usa quello nel comando": "— use the one from the command",
    # schedules / statuses
    "Giornaliera": "Daily",
    "Settimanale": "Weekly",
    "Mensile": "Monthly",
    "Lunedì": "Monday",
    "Martedì": "Tuesday",
    "Mercoledì": "Wednesday",
    "Giovedì": "Thursday",
    "Venerdì": "Friday",
    "Sabato": "Saturday",
    "Domenica": "Sunday",
    "scansione accodata": "scan queued",
    "scansione attiva, retry tra 5 min":
        "scan already running, retry in 5 min",
    "pausa: quota esaurita": "paused: quota exhausted",
    "pausa: consenso mancante/scaduto":
        "paused: consent missing/expired",
    "pausa: piano/cadenza non valida":
        "paused: plan/cadence no longer valid",
    "target rimosso": "target removed",
    "notifica inviata": "notification sent",
    "scansione completata": "scan completed",
    "scansione fallita": "scan failed",
    "Schedulazione salvata": "Schedule saved",
    "Schedulazione disattivata": "Schedule disabled",
    "scansione già in corso — nuovo tentativo tra 5 min":
        "a scan is already running — retrying in 5 min",
    "in pausa: quota mensile esaurita":
        "paused: monthly quota exhausted",
    "saltata: quota mensile esaurita":
        "skipped: monthly quota exhausted",
    "in pausa: consenso mancante/scaduto":
        "paused: consent missing/expired",
    "in pausa: piano non include la cadenza":
        "paused: plan does not include the cadence",
    # route flash messages
    "Troppi tentativi, riprova più tardi": "Too many attempts, try again later",
    "Credenziali non valide": "Invalid credentials",
    "Limite target del piano raggiunto": "Plan target limit reached",
    "Porte non valide: numeri separati da virgola (es. 80,443)":
        "Invalid ports: comma-separated numbers (e.g. 80,443)",
    "Strumenti non inclusi nel tuo piano:":
        "Tools not included in your plan:",
    "Seleziona almeno uno strumento di scansione":
        "Select at least one scan tool",
    "Seleziona almeno uno strumento": "Select at least one tool",
    "Target già presente": "Target already exists",
    "Target aggiunto": "Target added",
    "Strumenti aggiornati:": "Tools updated:",
    "Schedulazione disattivata": "Schedule disabled",
    "Cadenza non valida": "Invalid cadence",
    "Cadenza non inclusa nel tuo piano":
        "Cadence not included in your plan",
    "Orario non valido": "Invalid time",
    "Giorno non valido": "Invalid day",
    "Schedulazione salvata": "Schedule saved",
    "Scansione in corso:": "Scan in progress:",
    "Target eliminato": "Target deleted",
    "Servizio di consenso non raggiungibile":
        "Consent service unreachable",
    "Email inviata al proprietario - in attesa di autorizzazione.":
        "Email sent to the owner - waiting for authorization.",
    "Richiesta creata: email non inviata, condividi il link":
        "Request created: email not sent, share the link",
    "Autorizzazione firmata ricevuta ✓": "Signed authorization received ✓",
    "Consenso:": "Consent:",
    "Consenso non ancora concesso": "Consent not granted yet",
    "Email reinviata": "Email resent",
    "Invio non riuscito: condividi il link":
        "Sending failed: share the link",
    "Richiesta annullata": "Request canceled",
    "Serve prima un'autorizzazione valida":
        "A valid authorization is required first",
    "Autorizzazione scaduta:": "Authorization expired:",
    "Quota scansioni mensile raggiunta": "Monthly scan quota reached",
    "scan.json troppo grande": "scan.json is too large",
    "Il file non è uno scan.json": "The file is not a scan.json",
    "scan.json non valido: manca": "invalid scan.json: missing",
    "Lo scan.json è di": "The scan.json belongs to",
    "Lo scan.json è di un altro host": "The scan.json belongs to another host",
    "Consenso rifiutata dal proprietario": "Consent: rejected by the owner",
    "report.html troppo grande": "report.html is too large",
    "Scansione importata": "Scan imported",
    "Piano non valido": "Invalid plan",
    "Billing non configurato": "Billing not configured",
    "Gestisci l'abbonamento dal portale":
        "Manage the subscription from the portal",
    "Checkout completato": "Checkout completed",
    "Checkout annullato": "Checkout canceled",
    "Nessun cliente Stripe collegato": "No Stripe customer linked",
    "Tenant con scansioni in corso: attendi":
        "Tenant has running scans: wait",
    "Tenant con abbonamento attivo: annulla prima il billing":
        "Tenant has an active subscription: cancel billing first",
    "Tenant eliminato": "Tenant deleted",
    "Tenant creato": "Tenant created",
    "Tenant rinominato": "Tenant renamed",
    "Nome non valido": "Invalid name",
    "Piano aggiornato": "Plan updated",
    "Piano sconosciuto": "Unknown plan",
    "Utente eliminato": "User deleted",
    "Email già presente": "Email already exists",
    "Impossibile eliminare l'ultimo admin": "Cannot delete the last admin",
    "e": "and",
    "Utente creato": "User created",
    "Utente aggiornato": "User updated",
    "scansione": "scan",
    "consenso": "consent",
    "utente": "user",
    "tenant": "tenant",
    "creato": "created",
    "platform": "platform",
    "done": "completed",
    "authorized": "authorized",
    "pending": "pending",
    "failed": "failed",
    "queued": "queued",
    "scan {host} → {status}": "scan {host} → {status}",
    " ({n} rilievi)": " ({n} findings)",
    "consenso {host} → {status}{evidence}": "consent {host} → {status}{evidence}",
    " (via {evidence})": " (via {evidence})",
    "running": "running",
    "✓ autorizzato": "✓ authorized",
    "in attesa": "pending",
    "da richiedere": "to request",
    "Scansioni/mese": "Scans/month",
    "~{n}/mese": "~{n}/month",
    "corrente": "current",
    "{sent} inviate, {failed} non inviate": "{sent} sent, {failed} failed",
    # mailer
    "consenso mancante o scaduto": "missing or expired consent",
    "il piano non include più la cadenza":
        "the plan no longer includes the cadence",
    "quota mensile di scansioni esaurita": "monthly scan quota exhausted",
    "[permesso] schedulazione in pausa: {host}":
        "[permesso] schedule paused: {host}",
    "La schedulazione di {host} è in pausa.\n\nMotivo: {reason}.\n\nPer riattivarla: {url}\n\n— permesso platform ({tenant})\n":
        "The schedule for {host} is paused.\n\nReason: {reason}.\n\nTo reactivate it: {url}\n\n— permesso platform ({tenant})\n",
    "[permesso] {host}: {what} nuovi rilievi gravi":
        "[permesso] {host}: {what} new critical findings",
    "La scansione di {host} ha trovato nuovi rilievi gravi:\n\n    {what}\n\nReport e piano di remediation:\n    {url}\n\n— permesso platform ({tenant})\n":
        "The scan of {host} found new critical findings:\n\n    {what}\n\nReport and remediation plan:\n    {url}\n\n— permesso platform ({tenant})\n",
}

# Merge public-site/legal translations into the main dictionary.
EN.update(EN_PUBLIC)

# Dynamic messages whose variable tail must survive translation.
EN_PREFIXES = {
    "Consenso ": "Consent: ",
    "Lo scan.json è di": "The scan.json belongs to",
    "Piano aggiornato (": "Plan updated (",
}


def normalize(lang: str | None) -> str:
    return lang if lang in SUPPORTED else DEFAULT


def translate(text: str, lang: str | None, **values) -> str:
    """Translate a source string, formatting ``{placeholders}`` if given."""
    if not text:
        return text
    lang = normalize(lang)
    out = text
    if lang == "en":
        if text in EN:
            out = EN[text]
        else:
            for prefix, translated in EN_PREFIXES.items():
                if text.startswith(prefix):
                    out = translated + text[len(prefix):]
                    break
            else:
                # dynamic flash messages keep their variable tail
                for key in sorted(EN, key=len, reverse=True):
                    if key.endswith(":") and text.startswith(key):
                        out = EN[key] + text[len(key):]
                        break
    if values:
        try:
            out = out.format(**values)
        except (KeyError, IndexError, ValueError):
            pass
    return out


def request_lang(request, user=None, tenant=None) -> str:
    """Tenant language wins for tenant users; cookie for everyone else."""
    if user is not None and user["tenant_id"] and tenant is not None:
        return normalize(tenant["lang"])
    return normalize(request.cookies.get("pp_lang"))
