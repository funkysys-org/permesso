# nullaosta — consent authority

Un servizio di **consenso con prova crittografica**, generale per design:
un richiedente (grantee) chiede un'autorizzazione, il concedente
(grantor) la dà attraverso una sfida verificabile, e il servizio emette
artefatti firmati Ed25519 con audit log hash-chained. Non è legato alla
sicurezza informatica: la prima applicazione è l'autorizzazione di
scansione di permesso, ma qualsiasi consenso con valore probatorio
(foto, GDPR, accessi, attività quotidiane) usa gli stessi endpoint.

## Come funziona

```
POST /requests         il richiedente crea la richiesta → link one-time
                       (256-bit, monouso, TTL 72h) + sfida DNS TXT
        │              + (se SMTP configurato e contatto fornito) email col link
        ▼
GET  /consent/<token>  pagina di consenso informata: chi chiede, per cosa,
                       scope esatto, finestra — nessun JS, CSP rigorosa
        │
        ├── POST .../dns     Opzione A: TXT `_permesso-verify.<domain>`
        │                    pubblicato → verifica → consenso (evidenza: dns_txt)
        └── POST .../email   Opzione B: solo per link arrivati via email
                             → consenso (evidenza: email_click)
        ▼
GET  /requests/<id>/artifact?key=<segreto-operatore>
                       l'artefatto firmato: per app=permesso-scan è
                       ESATTAMENTE il .auth.json che il gate di permesso
                       verifica (issuer: "nullaosta"); per ogni altro
                       subject è una ricevuta generica firmata
```

Regole di base: link monouso reale, scadenza verificata server-side,
consenso email solo se il link è stato davvero inviato a quell'indirizzo,
rate-limit per IP, ogni evento nel log hash-chained (`/audit` con token
admin; la catena rileva qualsiasi modifica retroattiva).

## Deploy (docker compose + nginx tuo)

Il deploy è **un solo stack** dalla root del repo (niente compose dentro
`service/` o `platform/`):

```bash
git clone https://github.com/funkysys-org/permesso.git
cd permesso
cp service/.env.example service/.env && nano service/.env   # ADMIN_TOKEN, SMTP (opzionale)
docker compose up -d --build                                 # nullaosta + platform
curl http://127.0.0.1:8321/healthz     # {"ok": true, "key_id": "..."}
```

Il volume di nullaosta è `./service/data` (seed + db): **backuppalo**.

Snippet **nginx** per `nullaosta.funkysys.org` (il compose pubblica solo su
`127.0.0.1:8321`, quindi è nginx l'unico a raggiungere il servizio):

```nginx
server {
    server_name nullaosta.funkysys.org;
    listen 80;
    location / {
        proxy_pass http://127.0.0.1:8321;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Poi HTTPS: `certbot --nginx -d nullaosta.funkysys.org` (il DNS del terzo
livello deve puntare al VPS prima del deploy — è roba tua, questa).

**Al primo avvio** il servizio genera la chiave emittente in
`./data/nullaosta.seed` (0600): **backuppala** — è l'identità del
servizio. La chiave pubblica è servita a
`https://nullaosta.funkysys.org/.well-known/nullaosta.pub`.

## Agganciare permesso (una volta per macchina che scannerizza)

```bash
curl -o nullaosta.pub https://nullaosta.funkysys.org/.well-known/nullaosta.pub
permesso authority add nullaosta.pub --name nullaosta
# poi salva l'artefatto scaricato come:
# ~/.permesso/authorizations/<target>.auth.json
```

Da quel momento `permesso scan` verifica le autorizzazioni emesse da
nullaosta **offline** (chiave pubblica pinnata) e riporta la provenienza
(`nullaosta · Ed25519 · key …`) in ogni report. La chiave privata non
lascerà mai il server: permesso verifica ciò che non può falsificare.

## Sicurezza & limiti (onesta, v0.1)

- l'email prova il controllo della **casella**, il DNS prova il controllo
  del **dominio**: entrambi registrati nell'evidenza — nessuna delle due
  è un'identità legale certificata (per quello, il tier documentale con
  firma elettronica è la fase 3 del piano)
- il richiedente dichiara il contatto del concedente: nessuna derivazione
  automatica da RDAP/DNS in v0.1 (antimerania: un email dichiarata da A
  per B può essere sbagliata — la sfida DNS non soffre di questo)
- il log è hash-chained ma non ancora timbrato RFC 3161 (fase successiva)
- il seed emittente su volume: proteggitelo come una chiave privata
  qualunque (permessi, backup, nessuna copia in repo)
