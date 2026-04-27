from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass(slots=True)
class ProjectSettings:
    mode: str = field(default_factory=lambda: os.getenv("PME_SECUREOPS_MODE", "mock"))
    subscription_id: str = field(default_factory=lambda: os.getenv("AZURE_SUBSCRIPTION_ID", ""))
    business_hours_start: int = field(
        default_factory=lambda: int(os.getenv("BUSINESS_HOURS_START", "8"))
    )
    business_hours_end: int = field(
        default_factory=lambda: int(os.getenv("BUSINESS_HOURS_END", "18"))
    )
    protected_environments: tuple[str, ...] = ("production", "prod")


def load_settings() -> ProjectSettings:
    return ProjectSettings()

