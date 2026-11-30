import unittest
from datetime import date
from scripts.source_registry import validate_registry


class RegistryValidationTests(unittest.TestCase):
    def valid(self):
        return {"schema_version":1,"sources":[{"id":"sample","url":"https://example.org/data","owner":"Example","permission":"license","license":"CC0","reviewed_on":"2026-01-01","expires_on":"2027-01-01","redistribution":"allowed"}]}
    def test_valid_entry_passes(self):
        self.assertEqual(validate_registry(self.valid(), today=date(2026,12,1)), [])
    def test_http_rejected(self):
        data=self.valid(); data["sources"][0]["url"]="http://example.org"
        self.assertTrue(any("HTTPS" in e for e in validate_registry(data)))
    def test_expired_approval_rejected(self):
        data=self.valid(); data["sources"][0]["expires_on"]="2025-01-01"
        self.assertTrue(any("expired" in e for e in validate_registry(data, today=date(2026,1,1))))
    def test_unknown_redistribution_rejected(self):
        data=self.valid(); data["sources"][0]["redistribution"]="unknown"
        self.assertTrue(any("must be allowed" in e for e in validate_registry(data)))
    def test_duplicate_ids_rejected(self):
        data=self.valid(); data["sources"].append(data["sources"][0].copy())
        self.assertTrue(any("duplicate id" in e for e in validate_registry(data)))

if __name__ == "__main__": unittest.main()
