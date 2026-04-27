from __future__ import annotations

from collections import defaultdict
from datetime import UTC, date, datetime, timedelta
from json import load as json_load
from statistics import mean
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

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


class AzureSDKDataProvider(CloudDataProvider):
    def __init__(self, subscription_id: str) -> None:
        if not subscription_id:
            raise ValueError("subscription_id is required in azure mode.")

        try:
            from azure.identity import DefaultAzureCredential
            from azure.mgmt.compute import ComputeManagementClient
            from azure.mgmt.monitor import MonitorManagementClient
            from azure.mgmt.network import NetworkManagementClient
            from azure.mgmt.recoveryservices import RecoveryServicesClient
            from azure.mgmt.recoveryservicesbackup import RecoveryServicesBackupClient
            from azure.mgmt.resource import ResourceManagementClient
            from azure.mgmt.storage import StorageManagementClient
        except ImportError as exc:
            raise RuntimeError(
                "Azure SDK dependencies are missing. Install with pip install -e \".[azure]\"."
            ) from exc

        self.subscription_id = subscription_id
        self.credential = DefaultAzureCredential()
        self.resource_client = ResourceManagementClient(self.credential, subscription_id)
        self.compute_client = ComputeManagementClient(self.credential, subscription_id)
        self.storage_client = StorageManagementClient(self.credential, subscription_id)
        self.network_client = NetworkManagementClient(self.credential, subscription_id)
        self.monitor_client = MonitorManagementClient(self.credential, subscription_id)
        self.recovery_client = RecoveryServicesClient(self.credential, subscription_id)
        self.backup_client = RecoveryServicesBackupClient(self.credential, subscription_id)

        try:
            from azure.mgmt.consumption import ConsumptionManagementClient
        except ImportError:
            self.consumption_client = None
        else:
            self.consumption_client = ConsumptionManagementClient(
                self.credential, subscription_id
            )

        self.capabilities = self._initialize_capabilities()
        self._identity_snapshot_cache: IdentitySnapshot | None = None
        self._nsg_cache: list[NetworkSecurityGroup] | None = None
        self._public_ip_cache: list[PublicIP] | None = None
        self._storage_cache: list[StorageAccount] | None = None
        self._vm_cache: list[VirtualMachine] | None = None
        self._resource_cache: list[ResourceRecord] | None = None
        self._cost_cache: dict[int, list[CostSample]] = {}
        self._vm_cpu_series_cache: dict[tuple[str, str, int], list[MetricPoint]] = {}
        self._vm_cpu_average_cache: dict[tuple[str, str, int], float] = {}
        self._protected_resource_ids: set[str] = set()
        self._backup_registry_loaded = False

    def get_capabilities(self) -> dict[str, CapabilityStatus]:
        return self.capabilities

    def _initialize_capabilities(self) -> dict[str, CapabilityStatus]:
        cost_status = "measured" if self.consumption_client is not None else "unavailable"
        cost_detail = (
            "Daily cost samples are retrieved from Azure Cost Management."
            if self.consumption_client is not None
            else "Azure Cost Management SDK is not installed."
        )
        return {
            "identity": CapabilityStatus(
                status="unavailable",
                detail="Microsoft Graph has not been queried yet.",
            ),
            "network_rules": CapabilityStatus(
                status="measured",
                detail="Network rules are read from Azure Network SDK.",
            ),
            "storage_encryption": CapabilityStatus(
                status="measured",
                detail="Storage encryption and public access are read from Azure Storage SDK.",
            ),
            "storage_backup": CapabilityStatus(
                status="unavailable",
                detail="Azure Backup inventory has not been queried yet.",
            ),
            "vm_monitoring": CapabilityStatus(
                status="unavailable",
                detail="Azure Monitor metrics have not been queried yet.",
            ),
            "vm_backup": CapabilityStatus(
                status="unavailable",
                detail="Azure Backup inventory has not been queried yet.",
            ),
            "vm_utilization": CapabilityStatus(
                status="unavailable",
                detail="VM average CPU has not been hydrated from Azure Monitor yet.",
            ),
            "cost_history": CapabilityStatus(
                status=cost_status,
                detail=cost_detail,
            ),
        }

    def get_identity_snapshot(self) -> IdentitySnapshot:
        if self._identity_snapshot_cache is not None:
            return self._identity_snapshot_cache

        try:
            registrations = self._graph_paginated_get(
                "https://graph.microsoft.com/v1.0/reports/authenticationMethods/"
                "userRegistrationDetails?$select=id,isMfaRegistered,isMfaCapable,userType"
            )
            scoped = [
                item
                for item in registrations
                if item.get("userType", "member").lower() != "guest"
            ]
            users = scoped or registrations
            total_users = len(users)
            mfa_registered = sum(
                1
                for item in users
                if item.get("isMfaRegistered") is True or item.get("isMfaCapable") is True
            )
            ratio = (mfa_registered / total_users) if total_users else 1.0

            self.capabilities["identity"] = CapabilityStatus(
                status="measured",
                detail=(
                    "MFA registration coverage is read from Microsoft Graph "
                    "userRegistrationDetails."
                ),
            )
            self._identity_snapshot_cache = IdentitySnapshot(
                mfa_enabled_ratio=ratio,
                stale_credentials=0,
                hardcoded_secrets=0,
            )
        except Exception as exc:
            self.capabilities["identity"] = CapabilityStatus(
                status="unavailable",
                detail=(
                    "Microsoft Graph query failed. Grant AuditLog.Read.All and make sure "
                    f"the signed-in identity can access Graph reports. Error: {exc}"
                ),
            )
            self._identity_snapshot_cache = IdentitySnapshot(
                mfa_enabled_ratio=1.0,
                stale_credentials=0,
                hardcoded_secrets=0,
            )

        return self._identity_snapshot_cache

    def list_network_security_groups(self) -> list[NetworkSecurityGroup]:
        if self._nsg_cache is not None:
            return self._nsg_cache

        nsgs: list[NetworkSecurityGroup] = []
        for nsg in self.network_client.network_security_groups.list_all():
            rules: list[SecurityRule] = []
            for rule in getattr(nsg, "security_rules", []) or []:
                ports = self._extract_ports(rule)
                source = getattr(rule, "source_address_prefix", "") or "Unknown"
                rules.append(
                    SecurityRule(
                        name=rule.name,
                        source=source,
                        destination_ports=ports,
                        access=getattr(rule, "access", "Deny"),
                        priority=getattr(rule, "priority", 100),
                    )
                )
            nsgs.append(
                NetworkSecurityGroup(
                    name=nsg.name,
                    resource_group=self._extract_resource_group(nsg.id),
                    rules=rules,
                )
            )
        self._nsg_cache = nsgs
        return nsgs

    def list_public_ips(self) -> list[PublicIP]:
        if self._public_ip_cache is not None:
            return self._public_ip_cache

        ips: list[PublicIP] = []
        for ip in self.network_client.public_ip_addresses.list_all():
            ips.append(
                PublicIP(
                    name=ip.name,
                    resource_group=self._extract_resource_group(ip.id),
                    attached=getattr(ip, "ip_configuration", None) is not None,
                )
            )
        self._public_ip_cache = ips
        return ips

    def list_storage_accounts(self) -> list[StorageAccount]:
        if self._storage_cache is not None:
            return self._storage_cache

        self._ensure_backup_registry()
        accounts: list[StorageAccount] = []
        for account in self.storage_client.storage_accounts.list():
            encryption = getattr(account, "encryption", None)
            services = getattr(encryption, "services", None)
            blob = getattr(services, "blob", None)
            blob_encryption_enabled = bool(getattr(blob, "enabled", False))
            key_source = getattr(encryption, "key_source", "Unknown")
            account_id = self._normalize_resource_id(getattr(account, "id", None))
            accounts.append(
                StorageAccount(
                    name=account.name,
                    location=account.location,
                    public_access_enabled=bool(
                        getattr(account, "allow_blob_public_access", False)
                    ),
                    blob_encryption_enabled=blob_encryption_enabled,
                    key_source=key_source,
                    backup_enabled=self._is_resource_backed_up(account_id),
                    tags=getattr(account, "tags", {}) or {},
                )
            )
        self._storage_cache = accounts
        return accounts

    def list_virtual_machines(self) -> list[VirtualMachine]:
        if self._vm_cache is not None:
            return self._vm_cache

        self._ensure_backup_registry()
        vms: list[VirtualMachine] = []
        for vm in self.compute_client.virtual_machines.list_all():
            tags = getattr(vm, "tags", {}) or {}
            resource_group = self._extract_resource_group(vm.id)
            cpu_series = self.get_vm_cpu_series(resource_group, vm.name, days=7)
            monitoring_enabled = bool(cpu_series)
            vms.append(
                VirtualMachine(
                    name=vm.name,
                    resource_group=resource_group,
                    location=vm.location,
                    tags=tags,
                    avg_cpu_percent=self._get_vm_average_cpu(resource_group, vm.name, days=7),
                    auto_shutdown_enabled=tags.get("auto_shutdown") == "enabled",
                    monitoring_enabled=monitoring_enabled,
                    backup_enabled=self._is_resource_backed_up(
                        self._normalize_resource_id(getattr(vm, "id", None))
                    ),
                    public_ip_attached=False,
                )
            )
        self._vm_cache = vms
        return vms

    def list_resources(self) -> list[ResourceRecord]:
        if self._resource_cache is not None:
            return self._resource_cache

        resources: list[ResourceRecord] = []
        for resource in self.resource_client.resources.list():
            resources.append(
                ResourceRecord(
                    name=resource.name,
                    resource_type=resource.type,
                    location=resource.location,
                    tags=getattr(resource, "tags", {}) or {},
                )
            )
        self._resource_cache = resources
        return resources

    def get_vm_cpu_series(
        self, resource_group: str, vm_name: str, days: int = 7
    ) -> list[MetricPoint]:
        cache_key = (resource_group, vm_name, days)
        if cache_key in self._vm_cpu_series_cache:
            return self._vm_cpu_series_cache[cache_key]

        resource_uri = (
            f"/subscriptions/{self.subscription_id}/resourceGroups/{resource_group}"
            f"/providers/Microsoft.Compute/virtualMachines/{vm_name}"
        )
        end = datetime.now(UTC)
        start = end - timedelta(days=days)
        try:
            metrics = self.monitor_client.metrics.list(
                resource_uri=resource_uri,
                timespan=f"{start.isoformat()}/{end.isoformat()}",
                interval="PT1H",
                metricnames="Percentage CPU",
                aggregation="Average",
            )

            series: list[MetricPoint] = []
            for metric in metrics.value:
                for ts in metric.timeseries:
                    for point in ts.data:
                        average = getattr(point, "average", None)
                        timestamp = getattr(point, "time_stamp", None)
                        if average is None or timestamp is None:
                            continue
                        series.append(MetricPoint(timestamp=timestamp, value=float(average)))

            self.capabilities["vm_monitoring"] = CapabilityStatus(
                status="measured",
                detail="Azure Monitor host metrics are queried per VM.",
            )
            self.capabilities["vm_utilization"] = CapabilityStatus(
                status="measured",
                detail="Average CPU is derived from Azure Monitor Percentage CPU metrics.",
            )
            self._vm_cpu_series_cache[cache_key] = sorted(series, key=lambda point: point.timestamp)
        except Exception as exc:
            detail = (
                "Azure Monitor metric query failed. Make sure the identity can read "
                f"metrics for VMs. Error: {exc}"
            )
            self.capabilities["vm_monitoring"] = CapabilityStatus(
                status="unavailable",
                detail=detail,
            )
            self.capabilities["vm_utilization"] = CapabilityStatus(
                status="unavailable",
                detail=detail,
            )
            self._vm_cpu_series_cache[cache_key] = []

        return self._vm_cpu_series_cache[cache_key]

    def get_daily_costs(self, days: int = 30) -> list[CostSample]:
        if days in self._cost_cache:
            return self._cost_cache[days]

        if self.consumption_client is None:
            return []

        usage = self.consumption_client.usage_details.list(
            scope=f"/subscriptions/{self.subscription_id}"
        )
        cutoff = date.today() - timedelta(days=days)
        totals: dict[date, float] = defaultdict(float)

        for item in usage:
            usage_start = getattr(item, "usage_start", None)
            pretax_cost = getattr(item, "pretax_cost", None)
            if usage_start is None or pretax_cost is None:
                continue
            current_day = usage_start.date()
            if current_day >= cutoff:
                totals[current_day] += float(pretax_cost)

        self._cost_cache[days] = [
            CostSample(day=day, cost=round(cost, 2))
            for day, cost in sorted(totals.items(), key=lambda item: item[0])
        ]
        return self._cost_cache[days]

    def _graph_paginated_get(self, url: str) -> list[dict[str, Any]]:
        token = self.credential.get_token("https://graph.microsoft.com/.default")
        results: list[dict[str, Any]] = []
        next_url = url

        while next_url:
            request = Request(
                next_url,
                headers={
                    "Authorization": f"Bearer {token.token}",
                    "Accept": "application/json",
                },
            )
            try:
                with urlopen(request, timeout=30) as response:
                    payload = json_load(response)
            except HTTPError as exc:
                raise RuntimeError(
                    f"Graph returned HTTP {exc.code}"
                ) from exc
            except URLError as exc:
                raise RuntimeError(f"Graph request failed: {exc.reason}") from exc

            results.extend(payload.get("value", []))
            next_url = payload.get("@odata.nextLink")

        return results

    def _ensure_backup_registry(self) -> None:
        if self._backup_registry_loaded:
            return

        protected_ids: set[str] = set()
        try:
            vaults = list(self.recovery_client.vaults.list_by_subscription_id())
            for vault in vaults:
                resource_group = self._extract_resource_group(vault.id)
                items = self.backup_client.backup_protected_items.list(
                    vault_name=vault.name,
                    resource_group_name=resource_group,
                )
                for item in items:
                    resource_id = self._extract_protected_resource_id(item)
                    if resource_id:
                        protected_ids.add(resource_id)

            detail = (
                "Recovery Services vaults and backup protected items are queried directly."
                if vaults
                else "No Recovery Services vault was found in the subscription."
            )
            self.capabilities["storage_backup"] = CapabilityStatus(
                status="measured",
                detail=detail,
            )
            self.capabilities["vm_backup"] = CapabilityStatus(
                status="measured",
                detail=detail,
            )
            self._protected_resource_ids = protected_ids
        except Exception as exc:
            detail = (
                "Azure Backup query failed. Make sure Recovery Services permissions and SDKs "
                f"are available. Error: {exc}"
            )
            self.capabilities["storage_backup"] = CapabilityStatus(
                status="unavailable",
                detail=detail,
            )
            self.capabilities["vm_backup"] = CapabilityStatus(
                status="unavailable",
                detail=detail,
            )
            self._protected_resource_ids = set()
        finally:
            self._backup_registry_loaded = True

    def _extract_protected_resource_id(self, item: Any) -> str:
        candidate_sources = [
            getattr(item, "source_resource_id", None),
            getattr(item, "protected_item_data_source_id", None),
        ]
        properties = getattr(item, "properties", None)
        if properties is not None:
            candidate_sources.extend(
                [
                    getattr(properties, "source_resource_id", None),
                    getattr(properties, "protected_item_data_source_id", None),
                ]
            )
        for candidate in candidate_sources:
            normalized = self._normalize_resource_id(candidate)
            if normalized:
                return normalized
        return ""

    def _is_resource_backed_up(self, resource_id: str) -> bool:
        if not resource_id:
            return False
        if resource_id in self._protected_resource_ids:
            return True
        prefix = f"{resource_id}/"
        return any(item.startswith(prefix) for item in self._protected_resource_ids)

    def _get_vm_average_cpu(self, resource_group: str, vm_name: str, days: int = 7) -> float:
        cache_key = (resource_group, vm_name, days)
        if cache_key in self._vm_cpu_average_cache:
            return self._vm_cpu_average_cache[cache_key]

        series = self.get_vm_cpu_series(resource_group, vm_name, days)
        average = round(mean(point.value for point in series), 2) if series else 0.0
        self._vm_cpu_average_cache[cache_key] = average
        return average

    @staticmethod
    def _extract_resource_group(resource_id: str) -> str:
        parts = resource_id.split("/")
        for index, token in enumerate(parts):
            if token.lower() == "resourcegroups" and index + 1 < len(parts):
                return parts[index + 1]
        return "unknown-rg"

    @staticmethod
    def _extract_ports(rule: Any) -> list[str]:
        single = getattr(rule, "destination_port_range", None)
        if single:
            return [str(single)]
        ranges = getattr(rule, "destination_port_ranges", None) or []
        return [str(item) for item in ranges]

    @staticmethod
    def _normalize_resource_id(resource_id: str | None) -> str:
        if not resource_id:
            return ""
        return resource_id.strip().rstrip("/").lower()
