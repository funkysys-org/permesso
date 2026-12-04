"""Ed25519 correctness: RFC 8032 vectors + OpenSSL cross-verification."""
import base64
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from permesso import ed25519

RFC8032_TEST1 = {
    "seed": bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    ),
    "pub": bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    ),
    "msg": b"",
    "sig": bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a"
        "84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46b"
        "d25bf5f0595bbe24655141438e7a100b"
    ),
}


class TestRFC8032(unittest.TestCase):
    def test_vector1_public_key(self):
        self.assertEqual(ed25519.public_key(RFC8032_TEST1["seed"]), RFC8032_TEST1["pub"])

    def test_vector1_signature(self):
        sig = ed25519.sign(RFC8032_TEST1["seed"], RFC8032_TEST1["msg"])
        self.assertEqual(sig, RFC8032_TEST1["sig"])

    def test_vector1_verify(self):
        self.assertTrue(
            ed25519.verify(RFC8032_TEST1["pub"], RFC8032_TEST1["msg"], RFC8032_TEST1["sig"])
        )


class TestProperties(unittest.TestCase):
    def setUp(self):
        self.seed = ed25519.generate_seed()
        self.pub = ed25519.public_key(self.seed)
        self.msg = b"authorize scan of example.com"

    def test_roundtrip(self):
        sig = ed25519.sign(self.seed, self.msg)
        self.assertTrue(ed25519.verify(self.pub, self.msg, sig))

    def test_deterministic_signature(self):
        self.assertEqual(
            ed25519.sign(self.seed, self.msg), ed25519.sign(self.seed, self.msg)
        )

    def test_tampered_message_rejected(self):
        sig = ed25519.sign(self.seed, self.msg)
        self.assertFalse(ed25519.verify(self.pub, self.msg + b"!", sig))

    def test_tampered_signature_rejected(self):
        sig = bytearray(ed25519.sign(self.seed, self.msg))
        sig[0] ^= 0x01
        self.assertFalse(ed25519.verify(self.pub, self.msg, bytes(sig)))

    def test_wrong_key_rejected(self):
        sig = ed25519.sign(self.seed, self.msg)
        other = ed25519.public_key(ed25519.generate_seed())
        self.assertFalse(ed25519.verify(other, self.msg, sig))

    def test_noncanonical_s_rejected(self):
        sig = ed25519.sign(self.seed, self.msg)
        r, s = sig[:32], int.from_bytes(sig[32:], "little")
        malleated = r + (s + ed25519._L).to_bytes(32, "little")
        self.assertFalse(ed25519.verify(self.pub, self.msg, malleated))

    def test_invalid_point_encoding_rejected(self):
        # y >= p must be rejected at decode time
        bad_pub = (ed25519._P).to_bytes(32, "little")
        sig = ed25519.sign(self.seed, self.msg)
        self.assertFalse(ed25519.verify(bad_pub, self.msg, sig))

    def test_bad_lengths_rejected(self):
        sig = ed25519.sign(self.seed, self.msg)
        self.assertFalse(ed25519.verify(self.pub[:-1], self.msg, sig))
        self.assertFalse(ed25519.verify(self.pub, self.msg, sig[:-1]))

    def test_fingerprint_stable(self):
        self.assertEqual(ed25519.fingerprint(self.pub), ed25519.fingerprint(self.pub))
        self.assertEqual(len(ed25519.fingerprint(self.pub)), 12)


def _run(cmd):
    return subprocess.run(cmd, capture_output=True, check=True)


def _openssl_available():
    return shutil.which("openssl") is not None


class TestOpenSSLCrossCheck(unittest.TestCase):
    """Two independent implementations must agree, both directions."""

    msg = b"cross-check: permesso <-> openssl"

    @classmethod
    def setUpClass(cls):
        if not _openssl_available():
            raise unittest.SkipTest("openssl not available")
        cls.tmp = Path(tempfile.mkdtemp(prefix="ed25519-xcheck-"))
        cls.priv = cls.tmp / "priv.pem"
        _run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(cls.priv)])
        der = subprocess.run(
            ["openssl", "pkey", "-in", str(cls.priv), "-pubout", "-outform", "DER"],
            capture_output=True, check=True,
        ).stdout
        cls.openssl_pub_raw = der[-32:]  # SPKI: raw key = last 32 bytes

    def test_openssl_signs_permesso_verifies(self):
        msgf = self.tmp / "msg.bin"
        sigf = self.tmp / "sig.bin"
        msgf.write_bytes(self.msg)
        _run([
            "openssl", "pkeyutl", "-sign", "-inkey", str(self.priv),
            "-rawin", "-in", str(msgf), "-out", str(sigf),
        ])
        self.assertTrue(
            ed25519.verify(self.openssl_pub_raw, self.msg, sigf.read_bytes())
        )

    def test_permesso_signs_openssl_verifies(self):
        seed = ed25519.generate_seed()
        pub_raw = ed25519.public_key(seed)
        sig = ed25519.sign(seed, self.msg)
        # wrap the raw public key into an SPKI PEM for openssl
        der = bytes.fromhex("302a300506032b6570032100") + pub_raw
        b64 = base64.b64encode(der).decode()
        pem = "-----BEGIN PUBLIC KEY-----\n"
        pem += "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + "\n"
        pem += "-----END PUBLIC KEY-----\n"
        pubf = self.tmp / "pub.pem"
        msgf = self.tmp / "msg2.bin"
        sigf = self.tmp / "sig2.bin"
        pubf.write_text(pem)
        msgf.write_bytes(self.msg)
        sigf.write_bytes(sig)
        res = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pubf),
             "-rawin", "-in", str(msgf), "-sigfile", str(sigf)],
            capture_output=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main()
