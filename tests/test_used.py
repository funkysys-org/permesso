"""The report must distinguish checks actually used from skipped ones.

`used` + `skipped` + `errors` are an exact partition of the adapters
selected for a scan: a check that ran and did its job is "used"; one
that declined at runtime (e.g. wordpress on a non-WordPress site) is
skipped with its reason; one that crashed is an error.
"""
import unittest

from permesso import pipeline
from permesso.findings import FindingSet
from permesso.targets import TargetSpec


class _Used:
    NAME = "used_one"
    def available(self):
        return True, ""

    def run(self, target, opts):
        return FindingSet()


class _Unavailable:
    NAME = "unavail"
    def available(self):
        return False, "tool missing (test)"

    def run(self, target, opts):
        raise AssertionError("must not run")


class _Declining:
    """Runs, finds nothing, declines its target (the wordpress-on-a-
    non-wordpress-site case)."""
    NAME = "declining"

    def __init__(self):
        self.skip_reason = ""

    def available(self):
        return True, ""

    def run(self, target, opts):
        self.skip_reason = "not applicable (test)"
        return FindingSet()


class _Boom:
    NAME = "boom"
    def available(self):
        return True, ""

    def run(self, target, opts):
        raise RuntimeError("boom (test)")


def _authz_stub(*a, **k):
    return {"target": "used.test", "scope": "host", "owner": "o@wner",
            "issued_by": "self", "issued_at": "2026-01-01T00:00:00+00:00",
            "expires_at": "2099-01-01T00:00:00+00:00", "scheme": "hmac"}


class UsedPartitionTests(unittest.TestCase):
    def _run(self, adapters):
        spec = TargetSpec(host="used.test", ports=[443])
        real_resolve, real_verify = pipeline.resolve, pipeline.authz.verify
        pipeline.resolve = lambda sel: adapters
        pipeline.authz.verify = _authz_stub
        try:
            return pipeline.run_scan(spec, b"key", {})
        finally:
            pipeline.resolve, pipeline.authz.verify = real_resolve, real_verify

    def test_used_lists_only_checks_that_ran_and_did_not_skip(self):
        _, doc = self._run([_Used(), _Unavailable(), _Declining(), _Boom()])
        self.assertEqual(doc["used"], ["used_one"])
        self.assertEqual([s["adapter"] for s in doc["skipped"]],
                         ["unavail", "declining"])
        self.assertEqual([e["adapter"] for e in doc["errors"]], ["boom"])

    def test_partition_covers_the_whole_selection(self):
        adapters = [_Used(), _Unavailable(), _Declining(), _Boom()]
        _, doc = self._run(adapters)
        selected = {a.NAME for a in adapters}
        used = set(doc["used"])
        skipped = {s["adapter"] for s in doc["skipped"]}
        errors = {e["adapter"] for e in doc["errors"]}
        self.assertEqual(used | skipped | errors, selected)
        self.assertFalse(used & skipped)
        self.assertFalse(used & errors)
        self.assertFalse(skipped & errors)

    def test_order_of_used_follows_the_selection(self):
        _, doc = self._run([_Used(), _Used()])
        self.assertEqual(doc["used"], ["used_one", "used_one"])


if __name__ == "__main__":
    unittest.main()