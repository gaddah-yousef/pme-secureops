from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime

from pme_secureops.models import SecurityFinding, to_plain_data
from pme_secureops.providers.base import CloudDataProvider


EU_LOCATIONS = {
    "francecentral",
    "francesouth",
    "westeurope",
    "northeurope",
    "germanywestcentral",
    "swedencentral",
    "polandcentral",
    "italynorth",
    "spaincentral",
}


class ComplianceChecker:
    def __init__(self, provider: CloudDataProvider) -> None:
        self.provider = provider
        self.capabilities = provider.get_capabilities()

    def generate_report(self) -> dict:
        rgpd = self.check_rgpd()
        nis2 = self.check_nis2()
        iso27001 = self.check_iso27001()
        all_findings = rgpd + nis2 + iso27001

        return {
            "generated_at": datetime.now(UTC).isoformat(),
            "global_status": self._global_status(all_findings),
            "summary": self._summary(all_findings),
            "rgpd": to_plain_data(rgpd),
            "nis2": to_plain_data(nis2),
            "iso27001": to_plain_data(iso27001),
        }

    def check_rgpd(self) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []

        for resource in self.provider.list_resources():
            if resource.location.lower() not in EU_LOCATIONS:
                findings.append(
                    SecurityFinding(
                        control_id="RGPD-Art44",
                        severity="high",
                        title="Resource outside EU region",
                        resource=resource.name,
                        detail=f"Resource is deployed in {resource.location}.",
                        recommendation="Move personal-data workloads to an EU Azure region.",
                    )
                )

            classification = resource.tags.get("data_classification", "").lower()
            if classification in {"personal", "sensitive"} and "retention_days" not in resource.tags:
                findings.append(
                    SecurityFinding(
                        control_id="RGPD-Art5",
                        severity="medium",
                        title="Retention policy missing",
                        resource=resource.name,
                        detail="Personal or sensitive data is present without retention metadata.",
                        recommendation="Add a retention_days tag and lifecycle policy.",
                    )
                )

        for account in self.provider.list_storage_accounts():
            if not account.blob_encryption_enabled:
                findings.append(
                    SecurityFinding(
                        control_id="RGPD-Art32",
                        severity="high",
                        title="Storage encryption disabled",
                        resource=account.name,
                        detail="Blob encryption at rest is not enabled.",
                        recommendation="Enable encryption at rest for the storage account.",
                    )
                )
            if account.public_access_enabled:
                findings.append(
                    SecurityFinding(
                        control_id="RGPD-Art32",
                        severity="critical",
                        title="Public data exposure",
                        resource=account.name,
                        detail="Blob public access is enabled.",
                        recommendation="Disable public access and review anonymous containers.",
                    )
                )

        return findings

    def check_nis2(self) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []

        for vm in self.provider.list_virtual_machines():
            if self._capability_status("vm_monitoring") == "measured" and not vm.monitoring_enabled:
                findings.append(
                    SecurityFinding(
                        control_id="NIS2-Art21",
                        severity="high",
                        title="VM monitoring missing",
                        resource=vm.name,
                        detail="No Azure Monitor host metrics were returned for this VM.",
                        recommendation="Enable Azure Monitor and verify metric collection for the VM.",
                    )
                )
            if "owner" not in vm.tags:
                findings.append(
                    SecurityFinding(
                        control_id="NIS2-Art21",
                        severity="medium",
                        title="Operational owner missing",
                        resource=vm.name,
                        detail="The VM has no owner tag for incident routing.",
                        recommendation="Add an owner tag with a team or email alias.",
                    )
                )

        for nsg in self.provider.list_network_security_groups():
            for rule in nsg.rules:
                if _is_admin_port_exposed(rule.destination_ports, rule.source, rule.access):
                    findings.append(
                        SecurityFinding(
                            control_id="NIS2-Exposure",
                            severity="critical",
                            title="Administrative port exposed",
                            resource=f"{nsg.name}/{rule.name}",
                            detail="SSH or RDP is exposed to the Internet.",
                            recommendation="Restrict source IPs or place administrative access behind a bastion.",
                        )
                    )

        return findings

    def check_iso27001(self) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []

        for vm in self.provider.list_virtual_machines():
            if "environment" not in vm.tags:
                findings.append(
                    SecurityFinding(
                        control_id="ISO27001-A.5.9",
                        severity="medium",
                        title="Asset labeling is incomplete",
                        resource=vm.name,
                        detail="The VM is missing an environment tag.",
                        recommendation="Tag the VM with environment and criticality values.",
                    )
                )
            if self._capability_status("vm_backup") == "measured" and not vm.backup_enabled:
                findings.append(
                    SecurityFinding(
                        control_id="ISO27001-A.8.13",
                        severity="high",
                        title="Backup control missing",
                        resource=vm.name,
                        detail="The VM was not found in Azure Backup protected items.",
                        recommendation="Enable backup coverage and document restore objectives.",
                    )
                )

        for account in self.provider.list_storage_accounts():
            if self._capability_status("storage_backup") == "measured" and not account.backup_enabled:
                findings.append(
                    SecurityFinding(
                        control_id="ISO27001-A.8.13",
                        severity="medium",
                        title="Storage backup posture weak",
                        resource=account.name,
                        detail="The storage account was not found in Azure Backup protected items.",
                        recommendation="Enable soft delete, versioning and backup procedures.",
                    )
                )

        return findings

    @staticmethod
    def _global_status(findings: list[SecurityFinding]) -> str:
        severities = {finding.severity for finding in findings}
        if "critical" in severities:
            return "critical"
        if "high" in severities:
            return "needs_action"
        if findings:
            return "partial"
        return "good"

    @staticmethod
    def _summary(findings: list[SecurityFinding]) -> dict:
        counts = Counter(finding.severity for finding in findings)
        return {
            "total_findings": len(findings),
            "by_severity": dict(counts),
        }

    def _capability_status(self, key: str) -> str:
        capability = self.capabilities.get(key)
        if capability is None:
            return "unavailable"
        return capability.status


def _is_admin_port_exposed(ports: list[str], source: str, access: str) -> bool:
    admin_ports = {"22", "3389"}
    internet_sources = {"*", "0.0.0.0/0", "internet", "any"}
    return (
        access.lower() == "allow"
        and source.lower() in internet_sources
        and any(port in admin_ports for port in ports)
    )
