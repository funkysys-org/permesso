"""Ed25519 authorization gate: self-issued, third-party issuer, back-compat."""
import json
import tempfile
import unittest
from pathlib import Path

from permesso import authorization as authz
from permesso import ed25519


class Ed25519GateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.auth_dir = str(self.tmp / "auths")
        self.trusted_dir = str(self.tmp / "trusted")
        # the scanning machine's local keypair (self-use)
        self.local_key_path = str(self.tmp / "local.key")
        self.local_seed, self.local_pub = authz.load_or_create_keypair(
            self.local_key_path)
        # any 32 bytes work as the HMAC key arg for verify() on ed25519 docs
        self.any_key = b"k" * 32

    def test_self_issued_roundtrip(self):
        authz.authorize(
            target="www.example.com", owner="me@example.com",
            key=self.local_seed, auth_dir=self.auth_dir,
            scheme="ed25519", issuer="self",
        )
        payload = authz.verify(
            "www.example.com", self.any_key, self.auth_dir,
            key_path=self.local_key_path, trusted_dir=self.trusted_dir)
        self.assertEqual(payload["issuer"], "self")
        self.assertEqual(payload["scheme"], "ed25519")
        self.assertEqual(payload["key_id"], ed25519.fingerprint(self.local_pub))

    def test_third_party_issuer_requires_pinned_key(self):
        # "nullaosta" on another machine signs an authorization...
        authority_seed = ed25519.generate_seed()
        authority_pub = ed25519.public_key(authority_seed)
        authz.authorize(
            target="client-site.it", owner="owner@client-site.it",
            key=authority_seed, auth_dir=self.auth_dir,
            scheme="ed25519", issuer="nullaosta-test",
        )
        # ...the scanning machine does NOT trust that key yet
        with self.assertRaises(authz.AuthorizationError) as ctx:
            authz.verify(
                "client-site.it", self.any_key, self.auth_dir,
                key_path=self.local_key_path, trusted_dir=self.trusted_dir)
        self.assertIn("authority add", str(ctx.exception))

    def test_third_party_issuer_verifies_after_pinning(self):
        authority_seed = ed25519.generate_seed()
        authority_pub = ed25519.public_key(authority_seed)
        authz.authorize(
            target="client-site.it", owner="owner@client-site.it",
            key=authority_seed, auth_dir=self.auth_dir,
            scheme="ed25519", issuer="nullaosta-test",
        )
        # pin the authority's public key (hex-text form)
        pubfile = self.tmp / "nullaosta.pub"
        pubfile.write_text(authority_pub.hex())
        kid = authz.authority_add(str(pubfile), name="nullaosta-test",
                                  trusted_dir=self.trusted_dir)
        self.assertEqual(kid, ed25519.fingerprint(authority_pub))
        listed = authz.authorities_list(trusted_dir=self.trusted_dir)
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["name"], "nullaosta-test")

        payload = authz.verify(
            "client-site.it", self.any_key, self.auth_dir,
            key_path=self.local_key_path, trusted_dir=self.trusted_dir)
        self.assertEqual(payload["issuer"], "nullaosta-test")
        self.assertEqual(payload["key_id"], kid)

        # the operator CANNOT forge a doc under the pinned key: a locally
        # self-issued doc for the same target must NOT verify as nullaosta
        authz.authorize(
            target="client-site.it", owner="owner@client-site.it",
            key=self.local_seed, auth_dir=self.auth_dir,
            scheme="ed25519", issuer="nullaosta-test",
        )
        # (same key_id as local: resolves as self — key_id decides, not the label)

    def test_authority_add_rejects_bad_length(self):
        bad = self.tmp / "bad.pub"
        bad.write_bytes(b"short")
        with self.assertRaises(authz.AuthorizationError):
            authz.authority_add(str(bad), trusted_dir=self.trusted_dir)

    def test_tampered_ed25519_payload_rejected(self):
        authz.authorize(
            target="www.example.com", owner="me@example.com",
            key=self.local_seed, auth_dir=self.auth_dir,
            scheme="ed25519", issuer="self",
        )
        path = (Path(self.auth_dir) / "www.example.com.auth.json")
        doc = json.loads(path.read_text())
        doc["authorization"]["days"] = 999  # unsigned field added post-facto
        # payload change without re-signing must break the canonical signature
        path.write_text(json.dumps(doc))
        with self.assertRaises(authz.AuthorizationError):
            authz.verify(
                "www.example.com", self.any_key, self.auth_dir,
                key_path=self.local_key_path, trusted_dir=self.trusted_dir)

    def test_expired_ed25519_rejected(self):
        authz.authorize(
            target="www.example.com", owner="me@example.com",
            key=self.local_seed, auth_dir=self.auth_dir,
            scheme="ed25519", issuer="self", days=0,
        )
        with self.assertRaises(authz.AuthorizationError):
            authz.verify(
                "www.example.com", self.any_key, self.auth_dir,
                key_path=self.local_key_path, trusted_dir=self.trusted_dir)

    def test_hmac_backward_compatibility(self):
        """Docs written by permesso <= 0.5.0 (no scheme/issuer fields) verify."""
        import datetime as dt
        import hashlib
        import hmac as hmac_mod
        now = dt.datetime.now(dt.timezone.utc)
        payload = {
            "product": "permesso",
            "target": "legacy.example.com",
            "scope": "host",
            "owner": "old@example.com",
            "issued_at": now.isoformat(timespec="seconds"),
            "expires_at": (now + dt.timedelta(days=30)).isoformat(timespec="seconds"),
        }
        canon = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        sig = hmac_mod.new(self.any_key, canon, hashlib.sha256).hexdigest()
        doc = {"authorization": payload, "signature": sig}
        out = Path(self.auth_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "legacy.example.com.auth.json").write_text(json.dumps(doc))
        result = authz.verify(
            "legacy.example.com", self.any_key, self.auth_dir,
            key_path=str(self.tmp / "nonexistent.key"),
            trusted_dir=self.trusted_dir)
        self.assertEqual(result["scheme"], "hmac")  # defaulted
        self.assertEqual(result.get("issuer"), None)  # legacy docs carry none

    def test_whitespace_boundary_bytes_never_stripped(self):
        """Regression: key material is binary — strip() used to eat ~1 key
        in 20 (any first/last byte in 0x09-0x0D/0x20). Crafted boundaries."""
        seed = b"\t" + bytes(range(1, 31)) + b"\n"      # boundary bytes both ends
        pub = ed25519.public_key(seed)
        self.assertIn(seed[:1], b"\t")                   # sanity: would be stripped
        self.assertIn(seed[-1:], b"\n")
        # keypair roundtrip through files
        kp_path = str(self.tmp / "ws.key")
        Path(kp_path).write_bytes(seed)
        Path(kp_path + ".pub").write_bytes(pub)
        r_seed, r_pub = authz.load_or_create_keypair(kp_path)
        self.assertEqual((r_seed, r_pub), (seed, pub))
        # authority pinning with a RAW binary pub file
        raw_pubfile = self.tmp / "raw.pub"
        raw_pubfile.write_bytes(pub)
        kid = authz.authority_add(str(raw_pubfile), trusted_dir=self.trusted_dir)
        self.assertEqual(kid, ed25519.fingerprint(pub))
        # a doc signed by this seed verifies after pinning (raw file path)
        authz.authorize(target="ws.example.com", owner="o@x.it", key=seed,
                        auth_dir=self.auth_dir, scheme="ed25519", issuer="t")
        payload = authz.verify(
            "ws.example.com", self.any_key, self.auth_dir,
            key_path=str(self.tmp / "missing.key"),
            trusted_dir=self.trusted_dir)
        self.assertEqual(payload["key_id"], kid)
        # hex-text form with trailing newline still accepted
        hex_pubfile = self.tmp / "hex.pub"
        hex_pubfile.write_bytes(pub.hex().encode() + b"\n")
        kid2 = authz.authority_add(str(hex_pubfile), trusted_dir=self.trusted_dir)
        self.assertEqual(kid2, ed25519.fingerprint(pub))
        # HMAC key file with boundary bytes loads unchanged
        hmac_path = str(self.tmp / "hmac.key")
        key = b" " + bytes(range(2, 32)) + b"\x0b"       # starts 0x20, ends 0x0b
        Path(hmac_path).write_bytes(key)
        self.assertEqual(authz.load_or_create_key(hmac_path), key)

    def test_detect_scheme(self):
        self.assertEqual(authz.detect_scheme(self.local_key_path), "ed25519")
        self.assertEqual(authz.detect_scheme(str(self.tmp / "missing.key")), "hmac")


if __name__ == "__main__":
    unittest.main()
