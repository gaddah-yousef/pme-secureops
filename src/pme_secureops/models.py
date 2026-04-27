from __future__ import annotations

from dataclasses import asdict, dataclass, is_dataclass
from datetime import date, datetime
from typing import Any


@dataclass(slots=True)
class IdentitySnapshot:
    mfa_enabled_ratio: float
    stale_credentials: int
    hardcoded_secrets: int


@dataclass(slots=True)
class CapabilityStatus:
    status: str
    detail: str


@dataclass(slots=True)
class SecurityRule:
    name: str
    source: str
    destination_ports: list[str]
    access: str
    priority: int = 100


@dataclass(slots=True)
class NetworkSecurityGroup:
    name: str
    resource_group: str
    rules: list[SecurityRule]


@dataclass(slots=True)
class PublicIP:
    name: str
    resource_group: str
    attached: bool


@dataclass(slots=True)
class StorageAccount:
    name: str
    location: str
    public_access_enabled: bool
    blob_encryption_enabled: bool
    key_source: str
    backup_enabled: bool
    tags: dict[str, str]


@dataclass(slots=True)
class VirtualMachine:
    name: str
    resource_group: str
    location: str
    tags: dict[str, str]
    avg_cpu_percent: float
    auto_shutdown_enabled: bool
    monitoring_enabled: bool
    backup_enabled: bool
    public_ip_attached: bool


@dataclass(slots=True)
class ResourceRecord:
    name: str
    resource_type: str
    location: str
    tags: dict[str, str]


@dataclass(slots=True)
class MetricPoint:
    timestamp: datetime
    value: float


@dataclass(slots=True)
class CostSample:
    day: date
    cost: float


@dataclass(slots=True)
class SecurityFinding:
    control_id: str
    severity: str
    title: str
    resource: str
    detail: str
    recommendation: str


@dataclass(slots=True)
class RemediationTask:
    task_id: str
    resource_id: str
    issue_type: str
    proposed_action: str
    status: str
    environment: str
    created_at: datetime
    approval_required: bool


def to_plain_data(value: Any) -> Any:
    if is_dataclass(value):
        return to_plain_data(asdict(value))
    if isinstance(value, dict):
        return {key: to_plain_data(item) for key, item in value.items()}
    if isinstance(value, list):
        return [to_plain_data(item) for item in value]
    if isinstance(value, tuple):
        return [to_plain_data(item) for item in value]
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return value
