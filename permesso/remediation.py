"""Remediation plans: turn scan findings into prioritized work packages.

Offline and deterministic by design (stdlib only, no API keys): rules map
findings to concrete packages with snippets, effort, ownership and
acceptance criteria. Findings no rule covers are never dropped — they land
in an explicit "investigate" package so a plan never overclaims coverage.
"""
from __future__ import annotations

SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
PRIORITY_ORDER = ("P0", "P1", "P2", "P3")

# Package chrome is localized EN/IT like the report; technical steps and
# code snippets stay English (same convention as the report's fix hints).
TITLES = {
    "security-headers": {"en": "HTTP security headers",
                         "it": "Intestazioni di sicurezza HTTP"},
    "server-banner": {"en": "Suppress the server banner",
                      "it": "Riduci il banner del server"},
    "wp-disclosure": {"en": "WordPress version disclosure",
                      "it": "Esposizione della versione di WordPress"},
    "wp-components": {"en": "Plugin and theme hygiene",
                      "it": "Igiene di plugin e temi"},
    "wp-secrets": {"en": "WordPress secrets exposure (logs, backups, users)",
                   "it": "Esposizione di segreti WordPress (log, backup, utenti)"},
    "investigate": {"en": "Investigate and remediate (no packaged rule)",
                    "it": "Analizzare e rimediare (nessuna regola pronta)"},
}


def _title(pkg_id: str, lang: str) -> str:
    return TITLES.get(pkg_id, {}).get(lang) or TITLES[pkg_id]["en"]


APACHE_HEADERS = """<IfModule mod_headers.c>
Header always set Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
Header always set X-Content-Type-Options "nosniff"
Header always set X-Frame-Options "SAMEORIGIN"
Header always set Permissions-Policy "geolocation=(), microphone=(), camera=()"
</IfModule>"""

APACHE_BANNER = """# httpd.conf / vhost (server level, not .htaccess)
ServerTokens Prod
ServerSignature Off"""

NGINX_BANNER = """# nginx.conf http/server block (server level)
server_tokens off;"""

WP_MU_PLUGIN = """<?php
// wp-content/mu-plugins/hardening.php — survives theme/plugin updates.
remove_action('wp_head', 'wp_generator');
foreach (array('rss2_head', 'atom_head', 'commentsrss2_head') as $hook) {
    remove_action($hook, 'the_generator');
}"""

WP_REST_USERS = """<?php
// wp-content/mu-plugins/hardening.php (append) — hide users from anonymous REST.
add_filter('rest_endpoints', function ($endpoints) {
    if (!is_user_logged_in()) {
        unset($endpoints['/wp/v2/users'],
              $endpoints['/wp/v2/users/(?P<id>[\\d]+)']);
    }
    return $endpoints;
});"""


def _key(f: dict) -> tuple:
    """Same dedupe identity as findings.Finding.key, from raw dicts."""
    return (f.get("source", ""), str(f.get("title", "")).strip().lower())


def _dedupe(findings: list[dict]) -> list[dict]:
    """Merge per-port duplicates: same source + title (case-insensitive).

    The passive adapter checks each port separately, so the same issue
    arrives once per scheme/port; a plan package should see it once.
    """
    merged: dict[tuple, dict] = {}
    for f in findings:
        key = _key(f)
        if key not in merged:
            merged[key] = {
                "id": f.get("id", ""),
                "title": f.get("title", ""),
                "severity": f.get("severity", "INFO"),
                "source": f.get("source", ""),
                "category": f.get("category", ""),
                "evidence": f.get("evidence", ""),
                "remediation": f.get("remediation", ""),
                "targets": [],
                "ids": [],
            }
        m = merged[key]
        if f.get("target") and f["target"] not in m["targets"]:
            m["targets"].append(f["target"])
        if f.get("id") and f["id"] not in m["ids"]:
            m["ids"].append(f["id"])
        if f.get("evidence") and not m["evidence"]:
            m["evidence"] = f["evidence"]
    return list(merged.values())


def _banner_snippet(banner_findings: list[dict]) -> str:
    evidence = " ".join(f.get("evidence", "") for f in banner_findings).lower()
    if "nginx" in evidence:
        return NGINX_BANNER
    if "apache" in evidence or "iis" in evidence or "microsoft" in evidence:
        return APACHE_BANNER
    return APACHE_BANNER + "\n\n# (nginx equivalent:)\n" + NGINX_BANNER


def _priority(findings: list[dict]) -> str:
    worst = max((SEV_RANK.get(f["severity"], 0) for f in findings), default=0)
    return ("P0" if worst >= 4 else "P1" if worst == 3 else
            "P2" if worst == 2 else "P3")


def build_plan(doc: dict, lang: str = "en") -> dict:
    """Build a remediation plan from a scan JSON document."""
    raw = doc.get("findings", [])
    issues = _dedupe(raw)

    packages: list[dict] = []

    headers = [f for f in issues
               if f["title"].lower().startswith("missing security header:")
               or f["title"].lower().startswith("cookie without")]
    if headers:
        packages.append({
            "id": "security-headers",
            "title": _title("security-headers", lang),
            "priority": _priority(headers),
            "effort": "~30 min",
            "owner": "site admin",
            "why": "The site sends none of the standard browser security "
                   "headers; one web-server block clears them all.",
            "steps": ["Add the block below to the site's Apache vhost (or "
                      ".htaccess when the host allows overrides; nginx "
                      "equivalent: add_header directives in the server block).",
                      "Remove lines for headers the site already sends.",
                      "Prefer a Content-Security-Policy-Report-Only week "
                      "first: check the browser console on the main user "
                      "journeys, then enforce."],
            "snippet": APACHE_HEADERS,
            "verification": "curl -sI https://<host>/ | grep -iE "
                            "'content-security|referrer-policy|x-content-type|x-frame-options|permissions-policy'",
            "acceptance": ["All expected headers present on every port/scheme.",
                           "No CSP violation reports on main user journeys."],
            "findings": headers,
        })

    wp_secrets = [f for f in issues
                  if f["title"].lower().startswith("wordpress debug.log is exposed")
                  or f["title"].lower().startswith("wordpress config backup exposed")
                  or f["title"].lower().startswith("wordpress user enumeration")]
    if wp_secrets:
        steps = [
            "Exposed debug.log: delete the file, set WP_DEBUG_LOG to false, "
            "and deny access to *.log in the web server config.",
            "Exposed wp-config backup: delete it IMMEDIATELY and rotate the "
            "database credentials AND the authentication keys/salts — treat "
            "the exposed ones as burned.",
            "User enumeration via REST: apply the snippet below so anonymous "
            "visitors cannot list users.",
        ]
        packages.append({
            "id": "wp-secrets",
            "title": _title("wp-secrets", lang),
            "priority": _priority(wp_secrets),
            "effort": "~1 h (rotation included)",
            "owner": "site admin",
            "why": "Logs, config backups and user lists are direct leaks of "
                   "credentials or attack-planning data — the plan's "
                   "highest-urgency WordPress package.",
            "steps": steps,
            "snippet": WP_REST_USERS,
            "verification": "GET /wp-content/debug.log and the config "
                            "backups return 404/403; /wp-json/wp/v2/users "
                            "returns 401/empty for anonymous visitors.",
            "acceptance": ["No credential-bearing file reachable.",
                           "Re-scan shows these findings cleared."],
            "findings": wp_secrets,
        })

    banner = [f for f in issues
              if f["title"].lower().startswith("server banner discloses")]
    if banner:
        packages.append({
            "id": "server-banner",
            "title": _title("server-banner", lang),
            "priority": _priority(banner),
            "effort": "1 email + hoster action",
            "owner": "hosting provider / server admin",
            "why": "The Server header hands attackers the exact software "
                   "build — free reconnaissance for CVE matching.",
            "steps": ["Ask the hosting provider to apply the snippet at the "
                      "server level (managed panels expose the same setting).",
                      "If the banner advertises a dated stack, ask for the "
                      "provider's update path in the same request."],
            "snippet": _banner_snippet(banner),
            "verification": "curl -sI https://<host>/ | grep -i '^server'",
            "acceptance": ["Server header shows the product name only, "
                          "no version tokens."],
            "findings": banner,
        })

    wp_core = [f for f in issues
               if f["title"].lower().startswith("wordpress core version disclosed")]
    if wp_core:
        packages.append({
            "id": "wp-disclosure",
            "title": _title("wp-disclosure", lang),
            "priority": _priority(wp_core),
            "effort": "~30 min",
            "owner": "site admin",
            "why": "WordPress advertises its exact core version through the "
                   "generator meta tag, readme and feeds — free "
                   "reconnaissance for exploit selection.",
            "steps": ["Create wp-content/mu-plugins/hardening.php with the "
                      "snippet (must-use plugins survive updates).",
                      "Delete readme.html and license.txt from the webroot — "
                      "they come back with every core update, so add the "
                      "deletion to the post-update checklist."],
            "snippet": WP_MU_PLUGIN,
            "verification": "view-source: no <meta name=generator>; "
                            "https://<host>/readme.html returns 404",
            "acceptance": ["Re-scan shows the core-version finding cleared."],
            "findings": wp_core,
        })

    components = [f for f in issues
                  if f["title"].lower().startswith("wordpress plugin:")
                  or f["title"].lower().startswith("wordpress theme referenced:")]
    if components:
        steps = [
            "Inventory every detected plugin/theme in wp-admin → Plugins "
            "and confirm each is at its current release; write the update "
            "policy down.",
            "Bundled-by-theme commercial components (page builders, sliders) "
            "often cannot auto-update without a license key — verify the "
            "license state or replace with a maintained alternative.",
        ]
        if any("(version unknown)" in f["title"].lower() for f in components):
            steps.append(
                "Identify the versions flagged 'version unknown' first: an "
                "unversioned component cannot be matched against CVE "
                "databases — treat it as unverified.")
        packages.append({
            "id": "wp-components",
            "title": _title("wp-components", lang),
            "priority": _priority(components),
            "effort": "1–2 h",
            "owner": "site admin (+ license owner)",
            "why": "The scan enumerated the plugin set from public artifacts; "
                   "unknown versions cannot be cleared against vulnerability "
                   "databases.",
            "steps": steps,
            "snippet": "",
            "verification": "Re-scan: plugin enumeration returns no unknown "
                            "versions.",
            "acceptance": ["Every component at its current release.",
                           "Update policy written down."],
            "findings": components,
        })

    claimed = set()
    for p in packages:
        for f in p["findings"]:
            claimed.add(_key(f))
    notes = [f["title"] for f in issues
             if f["title"].lower().startswith("no http service answered")]
    unmatched = [f for f in issues
                 if _key(f) not in claimed
                 and not f["title"].lower().startswith("no http service answered")]
    if unmatched:
        packages.append({
            "id": "investigate",
            "title": _title("investigate", lang),
            "priority": _priority(unmatched),
            "effort": "case by case",
            "owner": "site admin / security contact",
            "why": "These findings have no packaged fix — the plan does not "
                   "overclaim: each needs a case-by-case decision.",
            "steps": ["Read each finding's evidence and any references.",
                      "Decide the fix, apply it, then re-scan to confirm."],
            "snippet": "",
            "verification": "Re-scan with permesso after remediation.",
            "acceptance": ["Every finding below is either fixed or "
                           "explicitly accepted as a risk."],
            "findings": unmatched,
        })

    # Highest-severity packages first; stable within the same priority.
    packages.sort(key=lambda p: PRIORITY_ORDER.index(p["priority"]))

    return {
        "kind": "remediation-plan",
        "host": doc.get("host", ""),
        "ports": doc.get("ports", []),
        "lang": lang,
        "scan": {
            "started_at": doc.get("started_at", ""),
            "finished_at": doc.get("finished_at", ""),
            "summary": doc.get("summary", ""),
            "counts": doc.get("counts", {}),
            "authorization": doc.get("authorization", {}),
        },
        "finding_count": len(raw),
        "unique_count": len(issues),
        "packages": packages,
        "coverage": {"unmatched": unmatched, "notes": notes,
                     "skipped": doc.get("skipped", []),
                     "errors": doc.get("errors", [])},
    }
