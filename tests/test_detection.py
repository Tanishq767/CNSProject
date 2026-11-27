import unittest
import pandas as pd
from src.rule_detector import detect

class DetectionTests(unittest.TestCase):
    def test_high_risk_record_is_explained(self):
        frame = pd.DataFrame([{"query_length": 90, "shannon_entropy": 4.2, "subdomain_length": 60, "digit_ratio": .3, "query_frequency": 40, "unique_query_ratio": .9, "nxdomain_ratio": .8}])
        result = detect(frame).iloc[0]
        self.assertEqual(result.rule_label, "Highly Suspicious")
        self.assertIn("entropy", result.rule_reasons)

if __name__ == "__main__": unittest.main()
