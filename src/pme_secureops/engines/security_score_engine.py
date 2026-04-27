from __future__ import annotations

from datetime import UTC, datetime

from pme_secureops.engines.compliance_engine import ComplianceChecker
from pme_secureops.models import CapabilityStatus, SecurityFinding, to_plain_data
from pme_secureops.providers.base import CloudDataProvider


class PMESecurityScoreEngine:
    def __init__(self, provider: CloudDataProvider) -> None:
        self.provider = provider
        self.compliance_checker = ComplianceChecker(provider)
        self.capabilities = provider.get_capabilities()

    def calculate(self) -> dict:
        compliance_report = self.compliance_checker.generate_report()
        identity_score, identity_findings = self._score_identity()
        network_score, network_findings = self._score_network()
        data_score, data_findings = self._score_data()
        compliance_score, compliance_findings = self._score_compliance(compliance_report)
        finops_score, finops_findings = self._score_finops()

        pillars = {
            "identity": {
                "score": identity_score,
                "weight": 0.25,
                "findings": to_plain_data(identity_findings),
            },
            "network": {
                "score": network_score,
                "weight": 0.20,
                "findings": to_plain_data(network_findings),
            },
            "data": {
                "score": data_score,
                "weight": 0.25,
                "findings": to_plain_data(data_findings),
            },
            "compliance": {
                "score": compliance_score,
                "weight": 0.15,
                "findings": to_plain_data(compliance_findings),
            },
            "finops": {
                "score": finops_score,
                "weight": 0.15,
                "findings": to_plain_data(finops_findings),
            },
        }

        global_score = round(
            sum(data["score"] * data["weight"] for data in pillars.values()), 1
        )
        reliability = self._assessment_reliability()
        grade = self._grade(global_score)
        if reliability != "high":
            grade = f"{grade} (provisional)"

        all_findings = (
            identity_findings
            + network_findings
            + data_findings
            + compliance_findings
            + finops_findings
        )

        return {
            "generated_at": datetime.now(UTC).isoformat(),
            "global_score": global_score,
            "grade": grade,
            "assessment_reliability": reliability,
            "coverage": to_plain_data(self.capabilities),
            "coverage_gaps": self._coverage_gaps(),
            "pillars": pillars,
            "top_recommendations": self._recommendations(all_findings),
            "compliance_status": compliance_report["global_status"],
        }

    def _score_identity(self) -> tuple[int, list[SecurityFinding]]:
        snapshot = self.provider.get_identity_snapshot()
        findings: list[SecurityFinding] = []
        score = 100

        if snapshot.mfa_enabled_ratio < 0.95:
            score -= int((1 - snapshot.mfa_enabled_ratio) * 45)
            findings.append(
                SecurityFinding(
                    control_id="ID-001",
                    severity="high",
                    title="MFA coverage below target",
                    resource="identity",
                    detail=f"MFA coverage is {snapshot.mfa_enabled_ratio:.0%}.",
                    recommendation="Raise MFA coverage above 95% for admins and business users.",
                )
            )

        if snapshot.stale_credentials:
            score -= min(25, snapshot.stale_credentials * 5)
            findings.append(
                SecurityFinding(
                    control_id="ID-002",
                    severity="medium",
                    title="Stale credentials detected",
                    resource="identity",
                    detail=f"{snapshot.stale_credentials} credentials need rotation.",
                    recommendation="Rotate old credentials and set an expiration policy.",
                )
            )

        if snapshot.hardcoded_secrets:
            score -= min(30, snapshot.hardcoded_secrets * 10)
            findings.append(
                SecurityFinding(
                    control_id="ID-003",
                    severity="critical",
                    title="Hardcoded secrets risk",
                    resource="identity",
                    detail=f"{snapshot.hardcoded_secrets} hardcoded secret patterns were reported.",
                    recommendation="Move secrets to Key Vault and rotate exposed values.",
                )
            )

        if self._capability_status("identity") in {"estimated", "unavailable"}:
            score = min(score, 60)
            findings.append(
                SecurityFinding(
                    control_id="ID-004",
                    severity="medium",
                    title="Identity pillar is estimated",
                    resource="identity",
                    detail=self.capabilities["identity"].detail,
                    recommendation="Connect Microsoft Graph or Entra reporting before trusting the identity score.",
                )
            )

        return max(0, score), findings

    def _score_network(self) -> tuple[int, list[SecurityFinding]]:
        findings: list[SecurityFinding] = []
        score = 100

        for nsg in self.provider.list_network_security_groups():
            for rule in nsg.rules:
                if _is_internet_admin_rule(rule.source, rule.destination_ports, rule.access):
                    score -= 25
                    findings.append(
                        SecurityFinding(
                            control_id="NET-001",
                            severity="critical",
                            title="Administrative port exposed",
                            resource=f"{nsg.name}/{rule.name}",
                            detail="SSH or RDP is reachable from the Internet.",
                            recommendation="Restrict the rule to trusted IPs or Azure Bastion.",
                        )
                    )

        unattached = [ip for ip in self.provider.list_public_ips() if not ip.attached]
        if unattached:
            score -= len(unattached) * 5
            findings.append(
                SecurityFinding(
                    control_id="NET-002",
                    severity="medium",
                    title="Unattached public IPs found",
                    resource=", ".join(ip.name for ip in unattached),
                    detail=f"{len(unattached)} public IPs are not attached to a live resource.",
                    recommendation="Delete unused public IPs to reduce attack surface and cost.",
                )
            )

        return max(0, score), findings

    def _score_data(self) -> tuple[int, list[SecurityFinding]]:
        findings: list[SecurityFinding] = []
        score = 100

        for account in self.provider.list_storage_accounts():
            if account.public_access_enabled:
                score -= 30
                findings.append(
                    SecurityFinding(
                        control_id="DAT-001",
                        severity="critical",
                        title="Public storage access enabled",
                        resource=account.name,
                        detail="Anonymous blob access is enabled.",
                        recommendation="Disable public access and review containers.",
                    )
                )

            if not account.blob_encryption_enabled:
                score -= 25
                findings.append(
                    SecurityFinding(
                        control_id="DAT-002",
                        severity="high",
                        title="Storage encryption disabled",
                        resource=account.name,
                        detail="Encryption at rest is not enabled for blobs.",
                        recommendation="Enable blob encryption at rest.",
                    )
                )

            if account.key_source.lower() != "microsoft.keyvault":
                score -= 10
                findings.append(
                    SecurityFinding(
                        control_id="DAT-003",
                        severity="low",
                        title="Customer managed key not used",
                        resource=account.name,
                        detail="The storage account is not using a Key Vault managed key.",
                        recommendation="Consider CMK for sensitive data sets.",
                    )
                )

            if self._capability_status("storage_backup") in {"measured", "simulated"} and not account.backup_enabled:
                score -= 15
                findings.append(
                    SecurityFinding(
                        control_id="DAT-004",
                        severity="medium",
                        title="Backup posture incomplete",
                        resource=account.name,
                        detail="No backup or versioning signal was detected.",
                        recommendation="Enable soft delete, versioning or backup coverage.",
                    )
                )

        if self._capability_status("storage_backup") not in {"measured", "simulated"}:
            findings.append(
                SecurityFinding(
                    control_id="DAT-005",
                    severity="medium",
                    title="Storage backup signal is incomplete",
                    resource="data",
                    detail=self.capabilities["storage_backup"].detail,
                    recommendation="Read Azure Backup, versioning and soft delete settings directly instead of relying on tags.",
                )
            )

        return max(0, score), findings

    def _score_compliance(self, compliance_report: dict) -> tuple[int, list[SecurityFinding]]:
        findings: list[SecurityFinding] = []
        for section in ("rgpd", "nis2", "iso27001"):
            for raw_finding in compliance_report.get(section, []):
                findings.append(
                    SecurityFinding(
                        control_id=raw_finding["control_id"],
                        severity=raw_finding["severity"],
                        title=raw_finding["title"],
                        resource=raw_finding["resource"],
                        detail=raw_finding["detail"],
                        recommendation=raw_finding["recommendation"],
                    )
                )

        score = 100
        for finding in findings:
            if finding.severity == "critical":
                score -= 20
            elif finding.severity == "high":
                score -= 12
            elif finding.severity == "medium":
                score -= 7
            else:
                score -= 3

        return max(0, score), findings[:8]

    def _score_finops(self) -> tuple[int, list[SecurityFinding]]:
        findings: list[SecurityFinding] = []
        score = 100
        costs = self.provider.get_daily_costs(days=30)

        for vm in self.provider.list_virtual_machines():
            if "environment" not in vm.tags:
                score -= 10
                findings.append(
                    SecurityFinding(
                        control_id="FIN-001",
                        severity="medium",
                        title="Environment tag missing",
                        resource=vm.name,
                        detail="The VM has no environment tag for ownership or lifecycle.",
                        recommendation="Add environment and criticality tags.",
                    )
                )

            if (
                self._capability_status("vm_utilization") in {"measured", "simulated"}
                and vm.avg_cpu_percent < 5
                and not vm.auto_shutdown_enabled
            ):
                score -= 15
                findings.append(
                    SecurityFinding(
                        control_id="FIN-002",
                        severity="medium",
                        title="Idle VM without auto-shutdown",
                        resource=vm.name,
                        detail=f"Average CPU usage is only {vm.avg_cpu_percent:.1f}%.",
                        recommendation="Enable auto-shutdown or resize the VM.",
                    )
                )

        if len(costs) < 7:
            score = min(score, 75)
            findings.append(
                SecurityFinding(
                    control_id="FIN-003",
                    severity="medium",
                    title="Cost history is insufficient",
                    resource="finops",
                    detail=f"Only {len(costs)} daily cost samples are available.",
                    recommendation="Wait for more Cost Management history or export cost data daily.",
                )
            )

        if self._capability_status("vm_utilization") not in {"measured", "simulated"}:
            findings.append(
                SecurityFinding(
                    control_id="FIN-004",
                    severity="medium",
                    title="VM utilization signal is incomplete",
                    resource="finops",
                    detail=self.capabilities["vm_utilization"].detail,
                    recommendation="Hydrate VM utilization from Azure Monitor before trusting idle-resource findings.",
                )
            )

        return max(0, score), findings

    @staticmethod
    def _grade(score: float) -> str:
        if score >= 90:
            return "A"
        if score >= 75:
            return "B"
        if score >= 60:
            return "C"
        if score >= 40:
            return "D"
        return "F"

    @staticmethod
    def _recommendations(findings: list[SecurityFinding]) -> list[str]:
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        top = sorted(findings, key=lambda item: severity_order.get(item.severity, 9))
        recommendations: list[str] = []
        for finding in top:
            message = f"[{finding.severity.upper()}] {finding.recommendation}"
            if message not in recommendations:
                recommendations.append(message)
            if len(recommendations) == 5:
                break
        return recommendations

    def _assessment_reliability(self) -> str:
        scores = {
            "measured": 3,
            "simulated": 2,
            "tag_only": 1,
            "estimated": 1,
            "unavailable": 0,
        }
        critical_keys = ("identity", "storage_backup", "vm_backup", "vm_utilization", "cost_history")
        values = [scores.get(self._capability_status(key), 0) for key in critical_keys]
        average = sum(values) / len(values)
        if average >= 2.5:
            return "high"
        if average >= 1.25:
            return "medium"
        return "low"

    def _coverage_gaps(self) -> list[str]:
        messages: list[str] = []
        for key, capability in self.capabilities.items():
            if capability.status not in {"measured", "simulated"}:
                label = key.replace("_", " ")
                messages.append(f"{label}: {capability.detail}")
        return messages

    def _capability_status(self, key: str) -> str:
        capability = self.capabilities.get(key)
        if capability is None:
            return "unavailable"
        return capability.status


def _is_internet_admin_rule(source: str, ports: list[str], access: str) -> bool:
    internet_sources = {"*", "0.0.0.0/0", "internet", "any"}
    admin_ports = {"22", "3389"}
    return (
        access.lower() == "allow"
        and source.lower() in internet_sources
        and any(port in admin_ports for port in ports)
    )
