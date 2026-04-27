from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_PATH = PROJECT_ROOT / "src"
if str(SRC_PATH) not in sys.path:
    sys.path.insert(0, str(SRC_PATH))

from pme_secureops.engines.anomaly_detector import AnomalyDetector
from pme_secureops.engines.compliance_engine import ComplianceChecker
from pme_secureops.engines.finops_predictor import FinOpsPredictor
from pme_secureops.engines.security_score_engine import PMESecurityScoreEngine
from pme_secureops.providers.mock_provider import MockAzureDataProvider


class EngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.provider = MockAzureDataProvider()

    def test_security_score_returns_weighted_report(self) -> None:
        report = PMESecurityScoreEngine(self.provider).calculate()
        self.assertIn("global_score", report)
        self.assertLess(report["global_score"], 100)
        self.assertIn("network", report["pillars"])
        self.assertTrue(report["top_recommendations"])
        self.assertIn("assessment_reliability", report)
        self.assertIn("coverage", report)

    def test_compliance_finds_high_risk_items(self) -> None:
        report = ComplianceChecker(self.provider).generate_report()
        self.assertGreater(report["summary"]["total_findings"], 0)
        self.assertIn(report["global_status"], {"critical", "needs_action", "partial"})

    def test_anomaly_detector_flags_outliers(self) -> None:
        anomalies = AnomalyDetector(self.provider).detect_all_vm_anomalies()
        self.assertIn("vm-prod-finance", anomalies)
        self.assertTrue(anomalies["vm-prod-finance"])

    def test_finops_predictor_forecasts_costs(self) -> None:
        forecast = FinOpsPredictor(self.provider).predict_next_month(monthly_budget=500.0)
        self.assertIn("status", forecast)
        self.assertIn("predicted_monthly", forecast)
        self.assertGreater(forecast["predicted_monthly"], 0)
        self.assertIn("budget_status", forecast)


if __name__ == "__main__":
    unittest.main()
