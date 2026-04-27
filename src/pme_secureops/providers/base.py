from __future__ import annotations

from abc import ABC, abstractmethod

from pme_secureops.models import (
    CapabilityStatus,
    CostSample,
    IdentitySnapshot,
    MetricPoint,
    NetworkSecurityGroup,
    PublicIP,
    ResourceRecord,
    StorageAccount,
    VirtualMachine,
)


class CloudDataProvider(ABC):
    @abstractmethod
    def get_capabilities(self) -> dict[str, CapabilityStatus]:
        raise NotImplementedError

    @abstractmethod
    def get_identity_snapshot(self) -> IdentitySnapshot:
        raise NotImplementedError

    @abstractmethod
    def list_network_security_groups(self) -> list[NetworkSecurityGroup]:
        raise NotImplementedError

    @abstractmethod
    def list_public_ips(self) -> list[PublicIP]:
        raise NotImplementedError

    @abstractmethod
    def list_storage_accounts(self) -> list[StorageAccount]:
        raise NotImplementedError

    @abstractmethod
    def list_virtual_machines(self) -> list[VirtualMachine]:
        raise NotImplementedError

    @abstractmethod
    def list_resources(self) -> list[ResourceRecord]:
        raise NotImplementedError

    @abstractmethod
    def get_vm_cpu_series(
        self, resource_group: str, vm_name: str, days: int = 7
    ) -> list[MetricPoint]:
        raise NotImplementedError

    @abstractmethod
    def get_daily_costs(self, days: int = 30) -> list[CostSample]:
        raise NotImplementedError
