from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from statistics import mean, stdev

from pme_secureops.providers.base import CloudDataProvider


class AnomalyDetector:
    def __init__(
        self,
        provider: CloudDataProvider,
        business_hours_start: int = 8,
        business_hours_end: int = 18,
    ) -> None:
        self.provider = provider
        self.business_hours_start = business_hours_start
        self.business_hours_end = business_hours_end

    def detect_all_vm_anomalies(self) -> dict[str, list[dict]]:
        results: dict[str, list[dict]] = {}
        for vm in self.provider.list_virtual_machines():
            anomalies = self.detect_vm_anomalies(vm.resource_group, vm.name)
            if anomalies:
                results[vm.name] = anomalies
        return results

    def detect_vm_anomalies(
        self, resource_group: str, vm_name: str, sensitivity: float = 3.0
    ) -> list[dict]:
        series = sorted(
            self.provider.get_vm_cpu_series(resource_group, vm_name), key=lambda item: item.timestamp
        )
        if len(series) < 48:
            return []

        cutoff = series[-1].timestamp - timedelta(hours=24)
        baseline: dict[int, list[float]] = defaultdict(list)
        candidates = []

        for point in series:
            if point.timestamp < cutoff:
                baseline[point.timestamp.hour].append(point.value)
            else:
                candidates.append(point)

        anomalies: list[dict] = []
        for point in candidates:
            values = baseline.get(point.timestamp.hour, [])
            if len(values) < 3:
                continue

            expected = mean(values)
            deviation = stdev(values) if len(values) > 1 else 0.0
            z_score = abs(point.value - expected) / deviation if deviation else 0.0

            if (deviation and z_score >= sensitivity) or (
                not deviation and abs(point.value - expected) >= 15
            ):
                anomalies.append(
                    {
                        "vm_name": vm_name,
                        "timestamp": point.timestamp.isoformat(),
                        "expected_cpu": round(expected, 2),
                        "actual_cpu": round(point.value, 2),
                        "z_score": round(z_score, 2),
                        "severity": self._severity_for_hour(point.timestamp.hour),
                    }
                )

        return anomalies

    def detect_cost_anomalies(self, sensitivity: float = 2.5) -> list[dict]:
        costs = self.provider.get_daily_costs(days=30)
        if len(costs) < 10:
            return []

        anomalies: list[dict] = []
        for index in range(7, len(costs)):
            window = [sample.cost for sample in costs[index - 7 : index]]
            current = costs[index].cost
            expected = mean(window)
            deviation = stdev(window) if len(window) > 1 else 0.0
            z_score = abs(current - expected) / deviation if deviation else 0.0

            if (deviation and z_score >= sensitivity) or (
                not deviation and current > expected * 1.3
            ):
                anomalies.append(
                    {
                        "day": costs[index].day.isoformat(),
                        "expected_cost": round(expected, 2),
                        "actual_cost": round(current, 2),
                        "z_score": round(z_score, 2),
                        "severity": "high" if current > expected * 1.4 else "medium",
                    }
                )

        return anomalies

    def _severity_for_hour(self, hour: int) -> str:
        if self.business_hours_start <= hour <= self.business_hours_end:
            return "medium"
        return "high"

