"""Remediation-plan builder: findings -> prioritized work packages."""
import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest

from permesso import cli
from permesso.remediation import build_plan
from permesso.report.plan import render_plan


def _f(title, severity="INFO", source="passive", category="info",
       evidence="", target="https://t.example", remediation="", metadata=None):
    fid = "SEC-" + hashlib.sha1(
        f"{source}|{title.strip().lower()}|{target}".encode()).hexdigest()[:10]
    return {"id": fid, "title": title, "severity": severity, "source": source,
            "target": target, "category": category, "evidence": evidence,
            "remediation": remediation, "references": [],
            "metadata": metadata or {}}


BANNER = "Apache/2.4.37 (AlmaLinux) OpenSSL/1.1.1k mod_fcgid/2.3.9"

DOC = {
    "version": "0.1.0",
    "host": "www.catalyst.it",
    "ports": [80, 443],
    "started_at": "2026-12-04T18:03:31+00:00",
    "finished_at": "2026-12-04T18:04:26+00:00",
    "authorization": {"owner": "dario@funkysys.org", "scope": "host",
                      "issued_at": "2026-12-04T18:03:29+00:00",
                      "expires_at": "2027-01-03T18:03:29+00:00"},
    "summary": "Scan of www.catalyst.it found 0 critical, 0 high, 2 medium "
               "and 6 low severity findings — hardening is recommended.",
    "counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 2, "LOW": 6, "INFO": 12},
    "skipped": [{"adapter": "nuclei", "reason": "nuclei not found on PATH."}],
    "errors": [],
    "findings": [
        _f("Missing security header: content-security-policy", "MEDIUM",
           category="headers", target="http://www.catalyst.it"),
        _f("Missing security header: content-security-policy", "MEDIUM",
           category="headers", target="https://www.catalyst.it"),
        _f("Missing security header: referrer-policy", "LOW",
           category="headers", target="http://www.catalyst.it"),
        _f("Missing security header: referrer-policy", "LOW",
           category="headers", target="https://www.catalyst.it"),
        _f("Server banner discloses version", "INFO",
           evidence=BANNER, target="http://www.catalyst.it"),
        _f("Server banner discloses version", "INFO",
           evidence=BANNER, target="https://www.catalyst.it"),
        _f("WordPress core version disclosed: 9.4.9", "INFO",
           source="wordpress", category="wordpress",
           evidence="meta/readme/feed disclosure"),
        _f("WordPress plugin: elementor 4.4.2", "INFO",
           source="wordpress", category="wordpress",
           metadata={"plugin": "elementor", "version": "4.4.2"}),
        _f("WordPress plugin: revslider (version unknown)", "INFO",
           source="wordpress", category="wordpress",
           metadata={"plugin": "revslider", "version": ""}),
        _f("WordPress theme referenced: oceanwp", "INFO",
           source="wordpress", category="wordpress", evidence="HTML reference"),
        _f("Odd custom scanner output", "LOW", source="nuclei",
           category="vuln", evidence="some template match"),
    ],
}


class HeadersPackageTest(unittest.TestCase):
    def setUp(self):
        self.plan = build_plan(DOC)

    def test_headers_findings_land_in_one_package(self):
        pkgs = [p for p in self.plan["packages"] if p["id"] == "security-headers"]
        self.assertEqual(len(pkgs), 1)
        titles = [f["title"] for f in pkgs[0]["findings"]]
        self.assertEqual(
            titles.count("Missing security header: content-security-policy"), 1)
        self.assertEqual(
            titles.count("Missing security header: referrer-policy"), 1)

    def test_unique_count_dedupes_across_ports(self):
        self.assertEqual(self.plan["finding_count"], 11)
        self.assertEqual(self.plan["unique_count"], 8)

    def test_package_snippet_is_apache_block(self):
        pkg = next(p for p in self.plan["packages"]
                   if p["id"] == "security-headers")
        self.assertIn("Header always set", pkg["snippet"])


class BannerAndWpDisclosureTest(unittest.TestCase):
    def setUp(self):
        self.plan = build_plan(DOC)

    def test_banner_package_uses_apache_hint_and_keeps_evidence(self):
        pkg = next(p for p in self.plan["packages"]
                   if p["id"] == "server-banner")
        self.assertIn("ServerTokens Prod", pkg["snippet"])
        self.assertEqual(pkg["findings"][0]["evidence"], BANNER)

    def test_banner_package_nginx_hint(self):
        doc = json.loads(json.dumps(DOC))
        for f in doc["findings"]:
            if f["title"] == "Server banner discloses version":
                f["evidence"] = "nginx/1.31.10"
        plan = build_plan(doc)
        pkg = next(p for p in plan["packages"]
                   if p["id"] == "server-banner")
        self.assertIn("server_tokens off", pkg["snippet"])
        self.assertNotIn("ServerTokens", pkg["snippet"])

    def test_wp_core_package_has_mu_plugin_snippet(self):
        pkg = next(p for p in self.plan["packages"]
                   if p["id"] == "wp-disclosure")
        self.assertIn("remove_action('wp_head', 'wp_generator')",
                      pkg["snippet"])
        self.assertIn("readme.html", " ".join(pkg["steps"]))


class ComponentsCoverageTest(unittest.TestCase):
    def setUp(self):
        self.plan = build_plan(DOC)

    def test_plugins_and_themes_land_in_components_package(self):
        pkg = next(p for p in self.plan["packages"]
                   if p["id"] == "wp-components")
        titles = [f["title"] for f in pkg["findings"]]
        self.assertIn("WordPress plugin: elementor 4.4.2", titles)
        self.assertIn("WordPress plugin: revslider (version unknown)", titles)
        self.assertIn("WordPress theme referenced: oceanwp", titles)

    def test_unknown_version_plugins_flagged_in_steps(self):
        pkg = next(p for p in self.plan["packages"]
                   if p["id"] == "wp-components")
        self.assertIn("version unknown", " ".join(pkg["steps"]))

    def test_unmatched_finding_lands_in_investigate_package(self):
        pkg = next(p for p in self.plan["packages"]
                   if p["id"] == "investigate")
        self.assertEqual([f["title"] for f in pkg["findings"]],
                         ["Odd custom scanner output"])
        cov = self.plan["coverage"]
        self.assertEqual([f["title"] for f in cov["unmatched"]],
                         ["Odd custom scanner output"])

    def test_no_http_service_is_coverage_note_not_package(self):
        doc = {"host": "x", "ports": [80, 443],
               "findings": [_f("No HTTP service answered on the requested "
                               "ports", "INFO", category="info",
                               evidence="ports tried: [80, 443]")],
               "skipped": [], "errors": [], "counts": {},
               "authorization": {}}
        plan = build_plan(doc)
        ids = [p["id"] for p in plan["packages"]]
        self.assertNotIn("investigate", ids)
        self.assertEqual(plan["coverage"]["notes"][0],
                         "No HTTP service answered on the requested ports")


class PriorityAndLangTest(unittest.TestCase):
    def test_wp_secrets_package_sorts_first_and_demands_rotation(self):
        doc = json.loads(json.dumps(DOC))
        doc["findings"].append(_f(
            "WordPress config backup exposed: /wp-config.php.bak",
            "CRITICAL", source="wordpress", category="wordpress",
            evidence="contains DB_PASSWORD (database credentials)"))
        plan = build_plan(doc)
        pkg = next(p for p in plan["packages"] if p["id"] == "wp-secrets")
        self.assertEqual(pkg["priority"], "P0")
        self.assertIn("rotate", " ".join(pkg["steps"]).lower())
        self.assertEqual(plan["packages"][0]["id"], "wp-secrets")

    def test_italian_plan_titles_keep_code_snippets(self):
        plan = build_plan(DOC, lang="it")
        pkg = next(p for p in plan["packages"]
                   if p["id"] == "security-headers")
        self.assertEqual(pkg["title"], "Intestazioni di sicurezza HTTP")
        self.assertIn("Header always set", pkg["snippet"])
        self.assertEqual(plan["lang"], "it")


class RenderPlanTest(unittest.TestCase):
    def setUp(self):
        self.plan = build_plan(DOC)
        self.html = render_plan(self.plan)

    def test_contains_host_and_package_sections(self):
        self.assertIn("www.catalyst.it", self.html)
        self.assertIn("HTTP security headers", self.html)
        self.assertIn("Suppress the server banner", self.html)
        self.assertIn("Plugin and theme hygiene", self.html)
        self.assertIn("Header always set Content-Security-Policy",
                      self.html)

    def test_finding_ids_present(self):
        pkg = next(p for p in self.plan["packages"]
                   if p["id"] == "security-headers")
        for fid in pkg["findings"][0]["ids"]:
            self.assertIn(fid, self.html)

    def test_evidence_is_escaped(self):
        doc = json.loads(json.dumps(DOC))
        doc["findings"].append(_f("Evil custom scanner output", "LOW",
                                  source="nuclei", category="vuln",
                                  evidence="<script>alert(1)</script>"))
        rendered = render_plan(build_plan(doc))
        self.assertNotIn("<script>alert(1)</script>", rendered)
        self.assertIn("&lt;script&gt;", rendered)

    def test_branding_accent_agency_and_footer(self):
        rendered = render_plan(self.plan, {
            "accent_color": "#ff0000", "agency_name": "Agencia",
            "logo_text": "ACME", "footer": "custom footer"})
        self.assertIn("--accent:#ff0000", rendered)
        self.assertIn("ACME", rendered)
        self.assertIn("Agencia", rendered)
        self.assertIn("custom footer", rendered)

    def test_italian_chrome(self):
        rendered = render_plan(build_plan(DOC, lang="it"))
        self.assertIn("Piano di remediation", rendered)
        self.assertIn("Intestazioni di sicurezza HTTP", rendered)


class CliTest(unittest.TestCase):
    def _write_doc(self, d: str) -> str:
        src = os.path.join(d, "scan.json")
        with open(src, "w") as f:
            json.dump(DOC, f)
        return src

    def test_remediation_subcommand_writes_plan(self):
        with tempfile.TemporaryDirectory() as d:
            src = self._write_doc(d)
            out = os.path.join(d, "plan.html")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["remediation", "--json", src, "--out", out])
            self.assertEqual(rc, 0)
            with open(out) as f:
                content = f.read()
            self.assertIn("Remediation plan", content)
            self.assertIn("www.catalyst.it", content)
            self.assertIn("remediation plan:", buf.getvalue())

    def test_remediation_subcommand_lang_it(self):
        with tempfile.TemporaryDirectory() as d:
            src = self._write_doc(d)
            out = os.path.join(d, "piano.html")
            with contextlib.redirect_stdout(io.StringIO()):
                rc = cli.main(["remediation", "--json", src, "--out", out,
                               "--lang", "it"])
            self.assertEqual(rc, 0)
            with open(out) as f:
                content = f.read()
            self.assertIn("Piano di remediation", content)
            self.assertIn("Intestazioni di sicurezza HTTP", content)

    def test_plan_out_path_derivation(self):
        self.assertEqual(cli._plan_out_path(None, "h", "stamp"),
                         "remediation-h-stamp.html")
        self.assertEqual(cli._plan_out_path("report.html", "h", "stamp"),
                         "report-remediation.html")


if __name__ == "__main__":
    unittest.main()
