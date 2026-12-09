import tempfile
import unittest
from pathlib import Path

from permesso import authorization as authz


class AuthorizationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.key_path = str(Path(self.tmp) / "secret.key")
        self.auth_dir = str(Path(self.tmp) / "auths")
        self.key = authz.load_or_create_key(self.key_path)

    def _auth(self, target="www.example.com", scope="host", days=30):
        return authz.authorize(
            target=target, owner="owner@example.com", key=self.key,
            scope=scope, days=days, auth_dir=self.auth_dir,
        )

    def test_valid_authorization_passes(self):
        self._auth()
        payload = authz.verify("www.example.com", self.key, self.auth_dir)
        self.assertEqual(payload["target"], "www.example.com")

    def test_domain_scope_covers_subdomain(self):
        self._auth(target="example.com", scope="domain")
        payload = authz.verify("shop.example.com", self.key, self.auth_dir)
        self.assertEqual(payload["scope"], "domain")

    def test_tampered_payload_is_rejected(self):
        doc = self._auth()
        doc["authorization"]["owner"] = "attacker@evil.example"
        out = Path(self.auth_dir) / "www.example.com.auth.json"
        import json
        out.write_text(json.dumps(doc))
        with self.assertRaises(authz.AuthorizationError):
            authz.verify("www.example.com", self.key, self.auth_dir)

    def test_expired_authorization_is_rejected(self):
        self._auth(days=-1)
        with self.assertRaises(authz.AuthorizationError):
            authz.verify("www.example.com", self.key, self.auth_dir)

    def test_wrong_target_is_rejected(self):
        self._auth(target="example.com", scope="host")
        with self.assertRaises(authz.AuthorizationError):
            authz.verify("other-site.example", self.key, self.auth_dir)

    def test_missing_authorization_is_rejected(self):
        with self.assertRaises(authz.AuthorizationError):
            authz.verify("never-authorized.example", self.key, self.auth_dir)

    def test_public_canonical_json_is_stable(self):
        payload = {"b": 2, "a": 1}
        self.assertEqual(authz.canonical_json(payload),
                         b'{"a":1,"b":2}')
        self.assertEqual(authz.canonical_json(payload),
                         authz._canonical(payload))

    def test_expiry_helpers(self):
        future = {"expires_at": "2099-01-01T00:00:00+00:00"}
        past = {"expires_at": "2020-01-01T00:00:00+00:00"}
        naive = {"expires_at": "2020-01-01T00:00:00"}
        self.assertFalse(authz.is_expired(future))
        self.assertTrue(authz.is_expired(past))
        self.assertTrue(authz.is_expired(naive))
        self.assertIsNotNone(authz.expires_at(future))
        self.assertIsNone(authz.expires_at({}))
        self.assertIsNone(authz.expires_at({"expires_at": "not-a-date"}))
        self.assertFalse(authz.is_expired({}))

    # ---- port-scope consent (0.6.4) ---------------------------------
    def _auth_ports(self, ports, target="www.example.com"):
        return authz.authorize(
            target=target, owner="owner@example.com", key=self.key,
            auth_dir=self.auth_dir, ports=ports,
        )

    def test_ports_are_signed_into_payload_sorted(self):
        doc = self._auth_ports([443, 80, 22])
        self.assertEqual(doc["authorization"]["ports"], [22, 80, 443])

    def test_scan_within_authorized_ports_passes(self):
        self._auth_ports([80, 443, 22])
        payload = authz.verify("www.example.com", self.key, self.auth_dir,
                               ports=[443])
        self.assertEqual(payload["ports"], [22, 80, 443])

    def test_scan_outside_authorized_ports_is_refused(self):
        """The grantor consented to specific ports: the gate refuses a
        scan that touches anything else — naming both sets."""
        self._auth_ports([80, 443])
        with self.assertRaises(authz.AuthorizationError) as cm:
            authz.verify("www.example.com", self.key, self.auth_dir,
                         ports=[443, 22])
        msg = str(cm.exception)
        self.assertIn("22", msg)          # the port that is not covered
        self.assertIn("80,443", msg)      # what WAS authorized

    def test_legacy_artifact_without_ports_stays_open(self):
        """Artifacts issued before port-scoped consent carry no ports
        field: they must keep verifying for any requested port."""
        self._auth()  # no ports argument → no ports in payload
        payload = authz.verify("www.example.com", self.key, self.auth_dir,
                               ports=[22, 8080])
        self.assertNotIn("ports", payload)

    def test_invalid_ports_lists_are_refused(self):
        with self.assertRaises(authz.AuthorizationError):
            self._auth_ports([])
        with self.assertRaises(authz.AuthorizationError):
            self._auth_ports([0])
        with self.assertRaises(authz.AuthorizationError):
            self._auth_ports([70000])

    def test_ports_tamper_breaks_signature(self):
        doc = self._auth_ports([80])
        doc["authorization"]["ports"] = [80, 22]  # widen after the fact
        import json
        out = Path(self.auth_dir) / "www.example.com.auth.json"
        out.write_text(json.dumps(doc))
        with self.assertRaises(authz.AuthorizationError):
            authz.verify("www.example.com", self.key, self.auth_dir,
                         ports=[80, 22])


if __name__ == "__main__":
    unittest.main()
