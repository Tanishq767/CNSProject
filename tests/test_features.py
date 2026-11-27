import unittest
import pandas as pd
from src.feature_extraction import extract_features, shannon_entropy

class FeatureTests(unittest.TestCase):
    def test_entropy_distinguishes_repetition(self):
        self.assertGreater(shannon_entropy("a9x3q7m1z"), shannon_entropy("aaaaaaaaa"))
    def test_missing_response_is_not_nxdomain(self):
        frame = extract_features(pd.DataFrame({"query": ["www.example.com"]}))
        self.assertTrue(pd.isna(frame.loc[0, "nxdomain_ratio"]))
    def test_extracts_known_fields(self):
        frame = extract_features(pd.DataFrame({"query": ["abcd.example.com"], "timestamp": ["2026-01-01T00:00:00Z"], "rcode": [3]}))
        self.assertEqual(frame.loc[0, "label_count"], 3)
        self.assertEqual(frame.loc[0, "nxdomain_ratio"], 1.0)

if __name__ == "__main__": unittest.main()
