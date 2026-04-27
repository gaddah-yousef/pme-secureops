from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

from pme_secureops.models import RemediationTask, SecurityFinding, to_plain_data


class RemediationService:
    def __init__(
        self,
        task_store_path: str | Path = "data/remediation_tasks.json",
        protected_environments: tuple[str, ...] = ("production", "prod"),
    ) -> None:
        self.task_store_path = Path(task_store_path)
        self.protected_environments = tuple(env.lower() for env in protected_environments)

    def register_finding(
        self, finding: SecurityFinding, resource_id: str, environment: str = "production"
    ) -> dict:
        approval_required = environment.lower() in self.protected_environments
        status = "PENDING_APPROVAL" if approval_required else "AUTO_FIXED_READY"
        task = RemediationTask(
            task_id=str(uuid.uuid4()),
            resource_id=resource_id,
            issue_type=finding.control_id,
            proposed_action=self._action_for_finding(finding),
            status=status,
            environment=environment,
            created_at=datetime.now(UTC),
            approval_required=approval_required,
        )
        self._append_task(task)
        return to_plain_data(task)

    def list_tasks(self) -> list[dict]:
        if not self.task_store_path.exists():
            return []
        return json.loads(self.task_store_path.read_text(encoding="utf-8"))

    def _append_task(self, task: RemediationTask) -> None:
        self.task_store_path.parent.mkdir(parents=True, exist_ok=True)
        tasks = self.list_tasks()
        tasks.append(to_plain_data(task))
        self.task_store_path.write_text(
            json.dumps(tasks, indent=2),
            encoding="utf-8",
        )

    @staticmethod
    def _action_for_finding(finding: SecurityFinding) -> str:
        mapping = {
            "NET-001": "Close SSH/RDP rule or restrict source IPs",
            "DAT-001": "Disable public access on the storage account",
            "DAT-002": "Enable encryption at rest",
            "FIN-002": "Enable auto-shutdown or resize the VM",
        }
        return mapping.get(finding.control_id, finding.recommendation)
