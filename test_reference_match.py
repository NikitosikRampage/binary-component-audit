import json
import unittest
from pathlib import Path

from pe_fingerprint import compare_reference_hash


class ReferenceMatchTests(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).with_name("references.json")
        self.references = json.loads(path.read_text(encoding="utf-8"))

    def test_exact_hash_matches_the_reference(self):
        match = compare_reference_hash(self.references[1]["text_sha256"], self.references)
        self.assertEqual([entry["version"] for entry in match], ["43.8.1"])

    def test_unknown_hash_has_no_matches(self):
        self.assertEqual(compare_reference_hash("0" * 64, self.references), [])

    def test_identical_hash_keeps_both_candidates(self):
        references = [
            {"version": "first", "text_sha256": "same"},
            {"version": "second", "text_sha256": "same"},
        ]
        self.assertEqual(compare_reference_hash("same", references), references)
