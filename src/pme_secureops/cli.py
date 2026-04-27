from __future__ import annotations

import argparse
import json
from pathlib import Path

from pme_secureops.config import load_settings
from pme_secureops.engines.anomaly_detector import AnomalyDetector
from pme_secureops.engines.compliance_engine import ComplianceChecker
from pme_secureops.engines.finops_predictor import FinOpsPredictor
from pme_secureops.engines.security_score_engine import PMESecurityScoreEngine
from pme_secureops.providers.azure_provider import AzureSDKDataProvider
from pme_secureops.providers.mock_provider import MockAzureDataProvider
from pme_secureops.reporting.report_builder import MarkdownReportBuilder


def main() -> None:
    parser = argparse.ArgumentParser(description="PME SecureOps CLI")
    parser.add_argument("command", choices=["audit", "report"])
    parser.add_argument("--mode", choices=["mock", "azure"], default=load_settings().mode)
    parser.add_argument("--subscription-id", default=load_settings().subscription_id)
    parser.add_argument("--monthly-budget", type=float, default=None)
    parser.add_argument("--output", default="reports/pme-secureops-report.md")
    args = parser.parse_args()

    provider = build_provider(args.mode, args.subscription_id)
    score_engine = PMESecurityScoreEngine(provider)
    anomaly_detector = AnomalyDetector(provider)
    compliance_checker = ComplianceChecker(provider)
    finops_predictor = FinOpsPredictor(provider)

    score_report = score_engine.calculate()
    compliance_report = compliance_checker.generate_report()
    finops_report = finops_predictor.predict_next_month(args.monthly_budget)
    anomalies_report = anomaly_detector.detect_all_vm_anomalies()

    payload = {
        "score_report": score_report,
        "compliance_report": compliance_report,
        "finops_report": finops_report,
        "anomalies_report": anomalies_report,
    }

    if args.command == "audit":
        print(json.dumps(payload, indent=2))
        return

    builder = MarkdownReportBuilder()
    content = builder.build(
        score_report=score_report,
        compliance_report=compliance_report,
        finops_report=finops_report,
        anomalies_report=anomalies_report,
    )
    output_path = builder.write(Path(args.output), content)
    print(json.dumps({"report_path": str(output_path)}, indent=2))


def build_provider(mode: str, subscription_id: str):
    if mode == "azure":
        return AzureSDKDataProvider(subscription_id)
    return MockAzureDataProvider()


if __name__ == "__main__":
    main()

