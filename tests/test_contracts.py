"""Cross-repo contracts: the public surface con-permesso may rely on."""
import unittest

from permesso.adapters import ALL_ADAPTERS, IMPORT_ADAPTERS, REMOTE_ADAPTERS
from permesso.findings import FindingSet
from permesso.pipeline import SCAN_SCHEMA_VERSION, ScanResult


class CoreContractTests(unittest.TestCase):
    def test_scan_schema_version_is_used(self):
        result = ScanResult(
            host="example.com", ports=[443], started_at="",
            finished_at="", authorization={}, findings=FindingSet())
        self.assertEqual(SCAN_SCHEMA_VERSION, "0.1.0")
        self.assertEqual(result.to_dict()["version"], SCAN_SCHEMA_VERSION)

    def test_adapter_catalog_separates_remote_and_import(self):
        self.assertEqual(REMOTE_ADAPTERS,
                         ("passive", "wordpress", "testssl", "nuclei",
                          "ssh_audit"))
        self.assertEqual(IMPORT_ADAPTERS, ("lynis",))
        self.assertEqual(ALL_ADAPTERS, REMOTE_ADAPTERS + IMPORT_ADAPTERS)


if __name__ == "__main__":
    unittest.main()
