from __future__ import annotations

from pathlib import Path


class MarkdownReportBuilder:
    def build(
        self,
        score_report: dict,
        compliance_report: dict,
        finops_report: dict,
        anomalies_report: dict,
    ) -> str:
        lines = [
            "# PME SecureOps Report",
            "",
            "## Executive Summary",
            "",
            f"- Global score: {score_report['global_score']}/100 ({score_report['grade']})",
            f"- Compliance status: {score_report['compliance_status']}",
            f"- Predicted monthly cost: {finops_report.get('predicted_monthly', 'n/a')}",
            f"- Cost trend: {finops_report.get('trend', 'n/a')}",
            "",
            "## Pillars",
            "",
        ]

        for pillar, values in score_report["pillars"].items():
            lines.append(f"- {pillar}: {values['score']}/100")

        lines.extend(
            [
                "",
                "## Top Recommendations",
                "",
            ]
        )
        for recommendation in score_report["top_recommendations"]:
            lines.append(f"- {recommendation}")

        lines.extend(
            [
                "",
                "## Compliance Findings",
                "",
            ]
        )
        for section in ("rgpd", "nis2", "iso27001"):
            lines.append(f"### {section.upper()}")
            findings = compliance_report.get(section, [])
            if not findings:
                lines.append("- No findings")
            else:
                for finding in findings:
                    lines.append(
                        f"- [{finding['severity']}] {finding['resource']}: {finding['detail']}"
                    )
            lines.append("")

        lines.extend(
            [
                "## Anomalies",
                "",
            ]
        )
        if not anomalies_report:
            lines.append("- No anomalies detected")
        else:
            for vm_name, entries in anomalies_report.items():
                for entry in entries:
                    lines.append(
                        f"- {vm_name} at {entry['timestamp']}: expected {entry['expected_cpu']} / actual {entry['actual_cpu']}"
                    )

        return "\n".join(lines).strip() + "\n"

    def write(self, output_path: str | Path, content: str) -> Path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

