# permesso platform — multitenant scan interface (Phase A)

Il pannello che fa girare **permesso** per tenant pilota (agenzie o
clienti diretti): login invitato, target, consenso via **nullaosta**,
scansioni on-demand con il CLI vero, report nel viewer, alert email su
nuovi rilievi gravi. Niente registrazione pubblica; billing Stripe
opzionale (Checkout + webhook). Ogni scansione gira con
l'autorizzazione firmata —
**il platform non può falsificare un consenso più di quanto possa farlo
permesso**: la chiave privata resta su nullaosta.

```
tenant ──login──► platform ──richiesta consenso──► nullaosta
   │                    │                            │ sfida DNS / link email
   │                    ◄──── artefatto firmato ─────┘
   │                worker: permesso scan (HOME usa-one-shot:
   │                       artifact + chiave pubblica pinnata)
   └── report nel viewer · drift · alert email (nuove C/H)
```

## Deploy (permesso.funkysys.org, docker + nginx tuo)

Il deploy è **un solo stack** dalla root del repo (nullaosta + platform
insieme; niente compose dentro `platform/`):

```bash
git clone https://github.com/funkysys-org/permesso.git
cd permesso
cp service/.env.example service/.env     # se non già fatto per nullaosta
cp panel/.env.example panel/.env && nano panel/.env
                                          # ADMIN_EMAIL/PASSWORD (cambiali!), SMTP opzionale
docker compose up -d --build              # entrambi i servizi
curl http://127.0.0.1:8322/healthz        # {"ok":true,"consent_authority":true}
```

Snippet **nginx** (il compose pubblica solo su `127.0.0.1:8322`):

```nginx
server {
    server_name permesso.funkysys.org;
    listen 80;
    location / {
        proxy_pass http://127.0.0.1:8322;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Poi `certbot --nginx -d permesso.funkysys.org`. Il DNS del terzo
livello deve puntare al VPS prima del deploy.

Il container raggiunge nullaosta via `NULLAOSTA_URL` (URL pubblico:
passa dal tuo nginx) e ne pinnia la chiave pubblica al primo avvio:
`healthz` dice `consent_authority: true` quando c'è riuscita.

## Primo uso

1. `ADMIN_EMAIL`/`ADMIN_PASSWORD` dal `.env` → login come admin di
   platform → **/admin**: crea il tenant pilota → invita l'utente
   (password temporanea mostrata una volta sola).
2. Login come utente del tenant → aggiungi il target → **Richiedi
   l'autorizzazione**: il proprietario del sito riceve/il link (via
   nullaosta: sfida DNS TXT o link email) → **Ricontrolla** → quando ha
   concesso, **▶ Scansiona ora**.
3. Il report (brandizzabile in seguito per tenant) è nel viewer;
   le scansioni successive mostrano il drift, e nuovi CRITICAL/HIGH
   generano l'email di alert (se SMTP configurato).

## Note di sicurezza oneste (fase A)

- sessioni server-side, cookie httpOnly SameSite=Lax; mutationi solo
  POST; login throttled per IP; **ogni query è scoped per tenant**
- password PBKDF2 (300k iterazioni, stdlib)
- il worker gira `permesso scan` in subprocess con HOME monouso:
  artifact + trusted key scritti lì, **cancellati con la workdir a fine
  scan** (niente artefatti firmati che lingeriscono su disco);
  adapter **passive + wordpress (integrati) + testssl.sh (nell'immagine,
  processo esterno GPL) + nuclei (MIT, binario pinato v3.11.1, template
  al build) + ssh_audit (MIT, pip ssh-audit==3.9.0)** —
  selezionabili **per target** dalla UI (checkbox alla creazione e
  dalla pagina target, allowlist, almeno uno obbligatorio), con
  default pannello via `SCAN_ADAPTERS` (nuclei e ssh_audit sono
  opt-in: le deep scan sono pesanti e ssh-audit richiede la porta 22
  tra le porte del target); timeout 900s configurabile (`SCAN_TIMEOUT`)
- **consenso per-porte**: la richiesta di consenso dichiara le porte
  del target nel purpose E nel subject — la pagina del consenso le
  mostra al concedente e l'artefatto firmato le contiene; il gate di
  permesso rifiuta scansioni su porte non coperte. Cambiare le porte
  di un target dopo il consenso = scan rifiutata finché non si
  ri-richiede il consenso (corretto: le porte sono parte di ciò che
  è stato autorizzato)
- il platform NON implementa crittografia: verifica il gate di
  permesso con la chiave pinnata, esattamente come farebbe a mano
- backup di `./data/` (db platform); la chiave di nullaosta resta un
  problema di nullaosta (`service/`)

## Piani, prezzi e limiti (monetizzazione)

La selezione per-target È il listino: ogni piano (`panel/app/plans.py`,
registro `PLANS`) dichiara adapter, prezzo e limiti. Tier attuali:
`free` (€0: passive, testssl; 1 target, 5 scansioni/mese), `base`
(€6/mese: + nuclei; 5 target, 50 scansioni/mese), `pro` (€12/mese:
+ wordpress; 20 target, 200 scansioni/mese) e `pilot` (interno:
tutti gli strumenti, limiti illimitati). I nuovi tenant partono da
`free`; i tenant esistenti conservano il piano che avevano. I prezzi
sono metadati mostrati in /admin; il billing (fase B) si limiterà a
scrivere qui il piano pagato.

Enforcement: la UI offre solo gli strumenti del piano; le form
**rifiutano** esplicitamente strumenti fuori piano (mai filtro
silenzioso: "Strumenti non inclusi nel tuo piano: wordpress"); il
worker **clampa** a scan-time la selezione archiviata sul piano
corrente (difesa in profondità: un downgrade non può lasciare attivi
tool non più pagati). I limiti di target e di scansioni/mese bloccano
rispettivamente la creazione di nuovi target e l'accodamento delle
scansioni; gli import Lynis non consumano quota. **Fail-closed**: un
piano sconosciuto/errato degrada al set minimo (solo passive) e ai
limiti free — mai il contrario. L'admin cambia piano a un tenant
esistente dalla tabella /admin.

## Schedulazioni e monitoraggio

Ogni target può avere una schedulazione (una per target) gestita dal
worker: `daily`, `weekly` o `monthly`, orario scelto in Europe/Rome e
`next_run_at` salvato in UTC. Il worker accoda normali scansioni:
stessa coda, stesso gate di consenso e stesso clamp degli adapter.
Lo storico/drift e gli alert esistenti (nuovi CRITICAL/HIGH) valgono
quindi anche per le scansioni schedulate.

Piani: `free` solo scansioni manuali; `base` schedulazione
settimanale; `pro` e `pilot` giornaliera/settimanale/mensile. La UI
mostra la stima di scansioni/mese e la quota del piano. Se al momento
della run c'è già una scansione attiva, la schedulazione riprova dopo
5 minuti invece di saltare allo slot successivo. Se la quota è
esaurita, il consenso manca/scade o il piano non include più la
cadenza, la schedulazione va in pausa e i tenant users ricevono una
notifica e-mail (SMTP) con motivo e link alla pagina del target.
Dopo un downtime il worker esegue al massimo un recupero, mai il
backfill. Le schedulazioni seguono il ciclo di vita di target e
tenant (cascade).

La card Monitoraggio contiene anche lo **storico esecuzioni**:
accodamenti, retry, pause, notifiche inviate, esiti delle scansioni e
modifiche alla schedulazione, con timestamp locale e dettaglio. Gli
eventi seguono il ciclo di vita di target e tenant.

Anche le scansioni manuali controllano la scadenza dell'artefatto:
la pagina target mostra il badge "autorizzazione scaduta" con la
data reale e il modulo di rinnovo, il pulsante di scansione sparisce
e la route rifiuta l'accodamento con un messaggio esplicito. Il
worker ricontrolla prima di invocare il CLI, così una scansione
scaduta non arriva nemmeno allo scanner.

Al boot il panel recupera anche le scansioni orfane: una riga rimasta
`running` dal processo precedente viene marcata `failed` (le `queued`
restano in coda e verranno eseguite). Questo evita che una scansione
interrotta da un riavvio blocchi per sempre schedulazione ed
eliminazione del target.

## Sito pubblico, lingue e GDPR

La home `/` è pubblica per i visitatori e resta la dashboard per gli
utenti autenticati. Il sito pubblico include `/faq`, `/privacy`,
`/cookies`, `/terms` e `/dpa`; tutte le pagine sono IT/EN.

La lingua si cambia da **IT/EN** in alto. Per gli utenti di un tenant
il valore è salvato in `tenants.lang` e guida UI, report CLI ed email;
per visitatori e platform admin vale il cookie `pp_lang`.

I dati legali sono segnaposto configurabili in `panel/.env`:
`LEGAL_ENTITY`, `LEGAL_ADDRESS`, `LEGAL_EMAIL`, `LEGAL_VAT`,
`LEGAL_JURISDICTION`, `LEGAL_UPDATED`. I testi legali sono bozze
tecniche da completare e far verificare prima della pubblicazione.

Il banner cookie usa `pp_cookie_notice` (180 giorni): il panel impiega
solo cookie tecnici (`pp_session`, `pp_lang`, `pp_cookie_notice`) e non
carica analytics o profilazione. `sitemap.xml` e `robots.txt` sono
pubblici.

## Billing (Stripe, opzionale)

Il panel non vede mai carte: usa **Stripe Checkout** e il **Customer
Portal** hosted. Il webhook firmato è la fonte di verità e scrive il
piano nel registro del tenant.

Configurazione in `panel/.env`:

- `STRIPE_SECRET_KEY` e `STRIPE_WEBHOOK_SECRET`;
- `STRIPE_PRICE_BASE` / `STRIPE_PRICE_PRO` (Price ID Stripe dei due
  abbonamenti);
- `BILLING_SUCCESS_URL` / `BILLING_CANCEL_URL` (opzionali, default
  `BASE_URL/billing`).

Nel dashboard Stripe configura il webhook verso
`https://permesso.funkysys.org/billing/webhook` con gli eventi
`checkout.session.completed`, `customer.subscription.updated`,
`customer.subscription.deleted`. Parti in **test mode**.

Nel **Customer Portal** (Stripe → Settings → Billing → Customer
portal) abilita **Switch plan** e aggiungi i prodotti `Permesso Base`
e `Permesso Pro` con i rispettivi Price. Senza questa configurazione
il portale offre la cancellazione ma non upgrade/downgrade. La
configurazione del portale è separata fra sandbox/test e live.

Flusso: admin del tenant → **/billing** → Checkout → pagamento →
webhook che attiva `base`/`pro`; cambio piano e cancellazione dal
Customer Portal; `customer.subscription.deleted` riporta il tenant a
`free`. Gli eventi sono idempotenti (dedup per event id). Un tenant
con abbonamento attivo non è eliminabile finché il billing non è
annullato.

## Lynis: audit del server, lanciato dal cliente

Lynis (GPLv3) audita l'hardening del **sistema operativo sul server
target** — per design il panel NON entra mai nei server dei clienti
(nessuna credenziale SSH, nessuna esecuzione remota). La pagina
`/targets/<id>/lynis` guida il proprietario: installare lynis sul
server, autorizzare (`permesso authorize`, è la sua macchina), lanciare
`sudo permesso scan --adapters lynis` lì, e caricare qui i due file
(`POST /targets/<id>/scans/import`: scan.json obbligatorio, report.html
opzionale). La scansione importata entra nella **stessa storia del
target** (counts, drift con history.diff, report servibile, badge
"⤓ importata") e gli alert via email su nuovi CRITICAL/HIGH valgono
anche per le import. Validazioni: JSON permesso riconosciuto
(host/findings/counts), host combaciante col target (rifiuto esplicito
nomitando entrambi), cap 5MB/10MB. L'adapter lynis della CLI (0.6.5)
non ha silenzi: report mancante o non riconosciuto = skip con motivo, e
i finding portano l'id del test lynis (fix dedup: i titoli generici
collassavano warning distinti in uno solo).

## Attribuzione (richiesta dalla licenza di testssl.sh)

testssl.sh è GPLv2 e gira come processo esterno; chi offre uno scanner
basato su testssl come servizio pubblico/pagato è invitato
esplicitamente a dirlo. Il panel lo dichiara qui e i report mostrano
la fonte di ogni finding; la nota visibile nel footer dei report va
aggiunta nella lucidatura client-facing. Upstream:
https://github.com/testssl/testssl.sh
