"""permesso command line interface."""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
import time

from . import __version__, authorization as authz, ed25519
from .branding import load as load_branding
from .history import diff as diff_scans
from .history import render_text as render_diff
from .pipeline import run_scan
from .report.html import render
from .targets import TargetSpec


def _cmd_keygen(args) -> int:
    path = args.key_path or authz.DEFAULT_KEY_PATH
    if args.scheme == "ed25519":
        seed, pub = authz.load_or_create_keypair(path)
        print(f"Ed25519 keypair ready: {path} (+ {path}.pub)")
        print(f"public key : {pub.hex()}")
        print(f"key id     : {ed25519.fingerprint(pub)}")
        print("share the .pub file — whoever pins it can verify your authorizations")
        return 0
    authz.load_or_create_key(path)
    print(f"signing key ready: {path}")
    return 0


def _cmd_authorize(args) -> int:
    key_path = args.key_path or authz.DEFAULT_KEY_PATH
    scheme = authz.detect_scheme(key_path)
    key = (authz.load_or_create_keypair(key_path)[0]
           if scheme == "ed25519" else authz.load_or_create_key(key_path))
    ports = None
    if getattr(args, "ports", None):
        try:
            ports = [int(p) for p in args.ports.split(",") if p.strip()]
        except ValueError:
            print("error: --ports must be comma-separated integers "
                  "(e.g. 80,443,22)")
            return 2
    doc = authz.authorize(
        target=args.target, owner=args.owner, key=key,
        scope=args.scope, days=args.days,
        auth_dir=args.auth_dir or authz.DEFAULT_AUTH_DIR,
        scheme=scheme, issuer=args.issuer, ports=ports,
    )
    payload = doc["authorization"]
    print(f"authorization saved for {payload['target']} "
          f"(scheme={doc['scheme']}, issuer={payload['issuer']}, "
          f"scope={payload['scope']}, expires {payload['expires_at']})")
    return 0


def _cmd_authority_add(args) -> int:
    kid = authz.authority_add(args.pubkey_file, name=args.name)
    print(f"trusted issuer pinned: {kid} ({args.name or args.pubkey_file})")
    return 0


def _cmd_authority_list(args) -> int:
    entries = authz.authorities_list()
    if not entries:
        print("no trusted issuer keys — add one with: "
              "permesso authority add <pubkey-file> --name <authority>")
        return 0
    for e in entries:
        print(f"{e['key_id']}  {e.get('name', '?')}  (added {e.get('added_at', '?')})")
    return 0


def _plan_out_path(out_path: str | None, host: str, stamp: str) -> str:
    """Remediation plan path: derived from the report path, else default."""
    if out_path:
        p = pathlib.Path(out_path)
        return str(p.with_name(p.stem + "-remediation.html"))
    return f"remediation-{host}-{stamp}.html"


def _cmd_scan(args) -> int:
    try:
        spec = TargetSpec.parse(args.target, args.ports)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    key = authz.load_or_create_key(args.key_path or authz.DEFAULT_KEY_PATH)
    opts = {
        "adapters": args.adapters,
        "auth_dir": args.auth_dir or authz.DEFAULT_AUTH_DIR,
        "key_path": args.key_path or authz.DEFAULT_KEY_PATH,
        "adapter_timeout": args.adapter_timeout,
        "nuclei_profile": args.nuclei_profile,
        "lynis_report": args.lynis_report,
        "plain_language": args.plain_language,
        "lang": args.lang,
        "validate": getattr(args, "validate", False),
    }
    try:
        result, doc = run_scan(spec, key, opts)
    except authz.AuthorizationError as exc:
        print(f"UNAUTHORIZED: {exc}", file=sys.stderr)
        return 2
    stamp = time.strftime("%Y%m%d-%H%M%S")
    json_path = args.json or f"scan-{spec.host}-{stamp}.json"
    out_path = args.out or f"report-{spec.host}-{stamp}.html"
    pathlib.Path(json_path).write_text(json.dumps(doc, indent=2))
    branding = load_branding(args.branding)
    # explicit assignment: load() pre-fills language from DEFAULTS, so a
    # setdefault here never fires and --lang silently stopped driving the
    # chrome (regression vs the documented 0.3.0 behavior) — the flag wins.
    branding["language"] = args.lang
    pathlib.Path(out_path).write_text(render(doc, branding))
    counts = doc["counts"]
    total = len(doc["findings"])
    print(f"scan complete: {total} finding(s) "
          f"(C:{counts.get('CRITICAL', 0)} H:{counts.get('HIGH', 0)} "
          f"M:{counts.get('MEDIUM', 0)} L:{counts.get('LOW', 0)} "
          f"I:{counts.get('INFO', 0)})")
    if doc.get("used"):
        print(f"used: {', '.join(doc['used'])}")
    for s in doc["skipped"]:
        print(f"skipped {s['adapter']}: {s['reason']}")
    print(f"report: {out_path}\njson:   {json_path}")
    if getattr(args, "remediation", False):
        from .remediation import build_plan
        from .report.plan import render_plan
        plan_path = _plan_out_path(args.out, spec.host, stamp)
        pathlib.Path(plan_path).write_text(
            render_plan(build_plan(doc, lang=args.lang), branding))
        print(f"remediation plan: {plan_path}")
    return 0


def _cmd_report(args) -> int:
    doc = json.loads(pathlib.Path(args.json).read_text())
    pathlib.Path(args.out).write_text(render(doc, load_branding(args.branding)))
    print(f"report: {args.out}")
    return 0


def _cmd_remediation(args) -> int:
    doc = json.loads(pathlib.Path(args.json).read_text())
    branding = load_branding(args.branding)
    branding["language"] = args.lang  # CLI flag wins over branding defaults
    from .remediation import build_plan
    from .report.plan import render_plan
    plan = build_plan(doc, lang=args.lang)
    pathlib.Path(args.out).write_text(render_plan(plan, branding))
    counts = {p["priority"]: 0 for p in plan["packages"]}
    for p in plan["packages"]:
        counts[p["priority"]] += 1
    print(f"remediation plan: {args.out}")
    print(f"packages: {len(plan['packages'])} "
          f"(P0:{counts.get('P0', 0)} P1:{counts.get('P1', 0)} "
          f"P2:{counts.get('P2', 0)} P3:{counts.get('P3', 0)}) — "
          f"{plan['unique_count']} unique issues from "
          f"{plan['finding_count']} findings")
    unmatched = len(plan["coverage"]["unmatched"])
    if unmatched:
        print(f"note: {unmatched} finding(s) have no packaged rule — "
              f"listed in the plan's coverage section, never dropped.")
    return 0


def _cmd_diff(args) -> int:
    old = diff_scans(json.loads(pathlib.Path(args.old).read_text()),
                     json.loads(pathlib.Path(args.new).read_text()))
    text = render_diff(old)
    print(text)
    if args.out:
        pathlib.Path(args.out).write_text(text + "\n")
    return 10 if old["has_new_high"] else 0


def _cmd_doctor(args) -> int:
    from .doctor import render
    print(render())
    return 0


def _cmd_portal(args) -> int:
    from .portal import build_portal
    from .monitor import DEFAULT_HISTORY_DIR
    history_dir = args.history_dir or DEFAULT_HISTORY_DIR
    out = args.out or None
    if out is None:
        import pathlib
        out = str(pathlib.Path(history_dir).expanduser() / "portal")
    from .branding import load as load_branding
    branding = load_branding(args.branding) if args.branding else None
    try:
        written = build_portal(history_dir, out, branding, title=args.title)
    except SystemExit as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for p in written:
        print(f"wrote: {p}")
    return 0


def _cmd_pdf(args) -> int:
    from . import pdf
    out = args.out or str(pathlib.Path(args.html).with_suffix(".pdf"))
    ok, detail = pdf.to_pdf(args.html, out)
    print(detail)
    return 0 if ok else 3


def _cmd_monitor(args) -> int:
    try:
        spec = TargetSpec.parse(args.target, args.ports)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    key = authz.load_or_create_key(args.key_path or authz.DEFAULT_KEY_PATH)
    opts = {
        "adapters": args.adapters,
        "auth_dir": args.auth_dir or authz.DEFAULT_AUTH_DIR,
        "key_path": args.key_path or authz.DEFAULT_KEY_PATH,
        "adapter_timeout": args.adapter_timeout,
        "lynis_report": args.lynis_report,
        "plain_language": args.plain_language,
        "lang": args.lang,
        "validate": getattr(args, "validate", False),
        "branding": args.branding,
        "history_dir": args.history_dir,
        "out": args.out,
    }
    try:
        from .monitor import run_monitor
        r = run_monitor(spec, key, opts)
    except authz.AuthorizationError as exc:
        print(f"UNAUTHORIZED: {exc}", file=sys.stderr)
        return 2
    print(f"scan: {r['scan_path']}")
    print(f"report: {r['report_path']}")
    if r["baseline"]:
        print("baseline saved — next runs will show the drift.")
    elif r["drift"]:
        print(r["drift"]["text"])
        return 10 if r["drift"]["has_new_high"] else 0
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="permesso",
        description="Authorized scan + hardening reports for websites and servers",
    )
    parser.add_argument("--version", action="version",
                        version=f"permesso {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("keygen", help="create the local signing key")
    p.add_argument("--key-path", default=None)
    p.add_argument("--scheme", choices=("hmac", "ed25519"), default="hmac",
                   help="hmac (default, self-use) or ed25519 (separate-consent ready)")
    p.set_defaults(fn=_cmd_keygen)

    p = sub.add_parser("authorize", help="authorize a target you own")
    p.add_argument("--target", required=True)
    p.add_argument("--owner", required=True, help="email of the authorizing person")
    p.add_argument("--scope", choices=("host", "domain"), default="host")
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--key-path", default=None)
    p.add_argument("--auth-dir", default=None)
    p.add_argument("--issuer", default="self",
                   help="identity of the signer (default: self)")
    p.add_argument("--ports", default=None,
                   help="ports the grantor authorizes, comma-separated "
                        "(e.g. 80,443,22) — enforced at scan time")
    p.set_defaults(fn=_cmd_authorize)

    p = sub.add_parser("authority", help="manage trusted consent-issuer keys")
    asub = p.add_subparsers(dest="authority_cmd", required=True)
    pa = asub.add_parser("add", help="pin an issuer's public key (raw 32B or 64 hex chars)")
    pa.add_argument("pubkey_file")
    pa.add_argument("--name", default="", help="issuer name, e.g. nullaosta")
    pa.set_defaults(fn=_cmd_authority_add)
    pl = asub.add_parser("list", help="list pinned issuer keys")
    pl.set_defaults(fn=_cmd_authority_list)

    p = sub.add_parser("scan", help="scan an authorized target")
    p.add_argument("--target", required=True, help="bare host or IP (no URL)")
    p.add_argument("--ports", default=None, help="comma-separated, default 80,443")
    p.add_argument("--adapters", default="auto",
                   help="auto or comma list: passive,nuclei,testssl,ssh_audit,lynis")
    p.add_argument("--key-path", default=None)
    p.add_argument("--auth-dir", default=None)
    p.add_argument("--adapter-timeout", type=int, default=600)
    p.add_argument("--nuclei-profile", choices=("safe", "deep"),
                   default="safe",
                   help="nuclei profile: safe (default, bounded) or deep "
                        "(all severities, same safety rails)")
    p.add_argument("--lynis-report", default=None,
                   help="path to a lynis-report.dat from the target server")
    p.add_argument("--branding", default=None, help="branding.json path")
    p.add_argument("--out", default=None, help="HTML report path")
    p.add_argument("--json", default=None, help="machine-readable scan path")
    p.add_argument("--plain-language", action="store_true",
                   help="add customer-friendly 'what this means' text per finding")
    p.add_argument("--validate", action="store_true",
                   help="non-destructive validation: re-check every passive finding "
                        "with an independent second observation")
    p.add_argument("--remediation", action="store_true",
                   help="also write a remediation-plan HTML next to the report")
    p.add_argument("--lang", default="en", choices=("en", "it"),
                   help="language for plain-language text")
    p.set_defaults(fn=_cmd_scan)

    p = sub.add_parser("report", help="re-render a report from a scan JSON")
    p.add_argument("--json", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--branding", default=None, help="branding.json path")
    p.set_defaults(fn=_cmd_report)

    p = sub.add_parser("remediation",
                       help="generate a prioritized remediation plan "
                            "(work packages + snippets) from a scan JSON — "
                            "offline, no target contact")
    p.add_argument("--json", required=True, help="scan JSON to build from")
    p.add_argument("--out", required=True, help="HTML plan path")
    p.add_argument("--branding", default=None, help="branding.json path")
    p.add_argument("--lang", default="en", choices=("en", "it"),
                   help="language for the plan chrome and package titles")
    p.set_defaults(fn=_cmd_remediation)

    p = sub.add_parser("diff", help="compare two scan JSONs (drift)")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--out", default=None, help="save the drift text to a file")
    p.set_defaults(fn=_cmd_diff)

    p = sub.add_parser("doctor", help="check installed adapters, show install recipes")
    p.set_defaults(fn=_cmd_doctor)

    p = sub.add_parser("portal", help="build the static client portal / agency "
                                      "console from scan history")
    p.add_argument("--history-dir", default=None,
                   help="default: ~/.permesso/history")
    p.add_argument("--out", default=None, help="output dir (default: <history>/portal)")
    p.add_argument("--branding", default=None)
    p.add_argument("--title", default=None, help="index page title")
    p.set_defaults(fn=_cmd_portal)

    p = sub.add_parser("pdf", help="export an HTML report to PDF "
                                   "(wkhtmltopdf or headless Chromium, external)")
    p.add_argument("html")
    p.add_argument("--out", default=None)
    p.set_defaults(fn=_cmd_pdf)

    p = sub.add_parser("monitor", help="scan + keep history + drift vs previous run "
                                       "(exit 10 on new CRITICAL/HIGH — cron/CI ready)")
    p.add_argument("--target", required=True)
    p.add_argument("--ports", default=None)
    p.add_argument("--adapters", default="auto")
    p.add_argument("--key-path", default=None)
    p.add_argument("--auth-dir", default=None)
    p.add_argument("--adapter-timeout", type=int, default=600)
    p.add_argument("--lynis-report", default=None)
    p.add_argument("--plain-language", action="store_true")
    p.add_argument("--validate", action="store_true",
                   help="non-destructive finding validation")
    p.add_argument("--lang", default="en", choices=("en", "it"))
    p.add_argument("--branding", default=None)
    p.add_argument("--history-dir", default=None,
                   help="default: ~/.permesso/history/<host>/")
    p.add_argument("--out", default=None, help="HTML report path (default: history dir)")
    p.set_defaults(fn=_cmd_monitor)

    args = parser.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
