from __future__ import annotations

import math
from datetime import date, datetime, time, timedelta

from pme_secureops.models import (
    CapabilityStatus,
    CostSample,
    IdentitySnapshot,
    MetricPoint,
    NetworkSecurityGroup,
    PublicIP,
    ResourceRecord,
    SecurityRule,
    StorageAccount,
    VirtualMachine,
)
from pme_secureops.providers.base import CloudDataProvider


class MockAzureDataProvider(CloudDataProvider):
    def get_capabilities(self) -> dict[str, CapabilityStatus]:
        return {
            "identity": CapabilityStatus(
                status="simulated",
                detail="Identity metrics come from the local demo dataset.",
            ),
            "network_rules": CapabilityStatus(
                status="simulated",
                detail="NSG rules are part of the local demo dataset.",
            ),
            "storage_encryption": CapabilityStatus(
                status="simulated",
                detail="Storage controls are part of the local demo dataset.",
            ),
            "storage_backup": CapabilityStatus(
                status="simulated",
                detail="Backup posture comes from the local demo dataset.",
            ),
            "vm_monitoring": CapabilityStatus(
                status="simulated",
                detail="Monitoring posture comes from the local demo dataset.",
            ),
            "vm_backup": CapabilityStatus(
                status="simulated",
                detail="VM backup posture comes from the local demo dataset.",
            ),
            "vm_utilization": CapabilityStatus(
                status="simulated",
                detail="CPU averages are generated from the local demo dataset.",
            ),
            "cost_history": CapabilityStatus(
                status="simulated",
                detail="Cost history is generated from the local demo dataset.",
            ),
        }

    def get_identity_snapshot(self) -> IdentitySnapshot:
        return IdentitySnapshot(
            mfa_enabled_ratio=0.72,
            stale_credentials=3,
            hardcoded_secrets=1,
        )

    def list_network_security_groups(self) -> list[NetworkSecurityGroup]:
        return [
            NetworkSecurityGroup(
                name="nsg-prod-web",
                resource_group="rg-prod",
                rules=[
                    SecurityRule(
                        name="allow-https",
                        source="Internet",
                        destination_ports=["443"],
                        access="Allow",
                        priority=100,
                    ),
                    SecurityRule(
                        name="allow-rdp-admin",
                        source="*",
                        destination_ports=["3389"],
                        access="Allow",
                        priority=200,
                    ),
                ],
            ),
            NetworkSecurityGroup(
                name="nsg-dev-api",
                resource_group="rg-dev",
                rules=[
                    SecurityRule(
                        name="allow-ssh-temp",
                        source="0.0.0.0/0",
                        destination_ports=["22"],
                        access="Allow",
                        priority=110,
                    )
                ],
            ),
        ]

    def list_public_ips(self) -> list[PublicIP]:
        return [
            PublicIP(name="pip-prod-web", resource_group="rg-prod", attached=True),
            PublicIP(name="pip-orphan-01", resource_group="rg-shared", attached=False),
            PublicIP(name="pip-orphan-02", resource_group="rg-shared", attached=False),
        ]

    def list_storage_accounts(self) -> list[StorageAccount]:
        return [
            StorageAccount(
                name="stprodclientdocs",
                location="francecentral",
                public_access_enabled=False,
                blob_encryption_enabled=True,
                key_source="Microsoft.Storage",
                backup_enabled=True,
                tags={
                    "owner": "it@client.local",
                    "data_classification": "personal",
                    "retention_days": "365",
                },
            ),
            StorageAccount(
                name="starchivelegacy",
                location="eastus",
                public_access_enabled=True,
                blob_encryption_enabled=False,
                key_source="Microsoft.Storage",
                backup_enabled=False,
                tags={"data_classification": "personal"},
            ),
        ]

    def list_virtual_machines(self) -> list[VirtualMachine]:
        return [
            VirtualMachine(
                name="vm-prod-finance",
                resource_group="rg-prod",
                location="francecentral",
                tags={"environment": "production", "owner": "ops@client.local"},
                avg_cpu_percent=12.0,
                auto_shutdown_enabled=False,
                monitoring_enabled=True,
                backup_enabled=True,
                public_ip_attached=True,
            ),
            VirtualMachine(
                name="vm-dev-jumpbox",
                resource_group="rg-dev",
                location="westeurope",
                tags={"owner": "secops@client.local"},
                avg_cpu_percent=2.8,
                auto_shutdown_enabled=False,
                monitoring_enabled=False,
                backup_enabled=False,
                public_ip_attached=True,
            ),
            VirtualMachine(
                name="vm-batch-nightly",
                resource_group="rg-data",
                location="northeurope",
                tags={"environment": "batch", "owner": "data@client.local"},
                avg_cpu_percent=4.1,
                auto_shutdown_enabled=True,
                monitoring_enabled=True,
                backup_enabled=True,
                public_ip_attached=False,
            ),
        ]

    def list_resources(self) -> list[ResourceRecord]:
        return [
            ResourceRecord(
                name="vm-prod-finance",
                resource_type="Microsoft.Compute/virtualMachines",
                location="francecentral",
                tags={
                    "environment": "production",
                    "owner": "ops@client.local",
                    "data_classification": "business",
                },
            ),
            ResourceRecord(
                name="vm-dev-jumpbox",
                resource_type="Microsoft.Compute/virtualMachines",
                location="westeurope",
                tags={"owner": "secops@client.local"},
            ),
            ResourceRecord(
                name="starchivelegacy",
                resource_type="Microsoft.Storage/storageAccounts",
                location="eastus",
                tags={"data_classification": "personal"},
            ),
        ]

    def get_vm_cpu_series(
        self, resource_group: str, vm_name: str, days: int = 7
    ) -> list[MetricPoint]:
        start = datetime.combine(date.today() - timedelta(days=days), time(hour=0))
        points: list[MetricPoint] = []

        for index in range(days * 24):
            ts = start + timedelta(hours=index)
            business_hour = 8 <= ts.hour <= 18
            baseline = 14.0 if business_hour else 3.0
            if vm_name == "vm-dev-jumpbox":
                baseline = 8.0 if business_hour else 1.5
            if vm_name == "vm-batch-nightly":
                baseline = 4.0 if business_hour else 10.0

            wave = math.sin(index / 5.0) * 1.8
            value = round(max(0.2, baseline + wave), 2)
            points.append(MetricPoint(timestamp=ts, value=value))

        if vm_name == "vm-prod-finance":
            points[-4] = MetricPoint(timestamp=points[-4].timestamp, value=48.0)
        if vm_name == "vm-dev-jumpbox":
            points[-2] = MetricPoint(timestamp=points[-2].timestamp, value=26.0)

        return points

    def get_daily_costs(self, days: int = 30) -> list[CostSample]:
        today = date.today()
        costs: list[CostSample] = []
        for offset in range(days):
            current_day = today - timedelta(days=days - offset - 1)
            base = 14.0 + (offset * 0.22)
            if offset > days - 6:
                base += 5.5
            if offset == days - 3:
                base += 12.0
            costs.append(CostSample(day=current_day, cost=round(base, 2)))
        return costs
