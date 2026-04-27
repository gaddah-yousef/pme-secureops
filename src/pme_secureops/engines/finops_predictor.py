from __future__ import annotations

from statistics import mean

from pme_secureops.providers.base import CloudDataProvider


class FinOpsPredictor:
    def __init__(self, provider: CloudDataProvider) -> None:
        self.provider = provider

    def predict_next_month(self, monthly_budget: float | None = None) -> dict:
        costs = self.provider.get_daily_costs(days=90)
        if not costs:
            return {
                "status": "insufficient_history",
                "reason": "No daily cost sample is available yet.",
                "days_available": 0,
            }

        values = [sample.cost for sample in costs]
        if len(values) < 3:
            return {
                "status": "insufficient_history",
                "reason": "At least 3 daily samples are needed for an initial run rate.",
                "days_available": len(values),
            }

        avg_daily = mean(values[-7:])
        prediction = avg_daily * 30
        slope = self._linear_slope(values[-30:] if len(values) >= 30 else values)
        trend = self._trend_from_slope(slope)

        status = "ok" if len(values) >= 7 else "limited_history"
        reason = (
            "Forecast based on 7 or more daily samples."
            if len(values) >= 7
            else "Forecast is a provisional run rate because fewer than 7 daily samples are available."
        )

        return {
            "status": status,
            "reason": reason,
            "days_available": len(values),
            "predicted_monthly": round(prediction, 2),
            "daily_average": round(avg_daily, 2),
            "trend": trend,
            "trend_slope": round(slope, 3),
            "budget_status": self._budget_status(prediction, monthly_budget),
            "saving_opportunities": self._saving_opportunities(),
        }

    def detect_cost_spikes(self) -> list[dict]:
        costs = self.provider.get_daily_costs(days=30)
        if len(costs) < 2:
            return []
        spikes: list[dict] = []
        for index in range(1, len(costs)):
            previous = costs[index - 1].cost
            current = costs[index].cost
            if previous == 0:
                continue
            ratio = current / previous
            if ratio >= 1.35:
                spikes.append(
                    {
                        "day": costs[index].day.isoformat(),
                        "previous_cost": previous,
                        "current_cost": current,
                        "ratio": round(ratio, 2),
                    }
                )
        return spikes

    def _saving_opportunities(self) -> list[dict]:
        opportunities: list[dict] = []
        for vm in self.provider.list_virtual_machines():
            if vm.avg_cpu_percent < 5 and not vm.auto_shutdown_enabled:
                opportunities.append(
                    {
                        "resource": vm.name,
                        "type": "idle_vm",
                        "estimated_action": "Enable auto-shutdown or resize",
                        "reason": f"Average CPU is {vm.avg_cpu_percent:.1f}%",
                    }
                )
        return opportunities

    @staticmethod
    def _linear_slope(values: list[float]) -> float:
        if len(values) < 2:
            return 0.0
        count = len(values)
        x_mean = (count - 1) / 2
        y_mean = mean(values)
        numerator = 0.0
        denominator = 0.0
        for index, value in enumerate(values):
            numerator += (index - x_mean) * (value - y_mean)
            denominator += (index - x_mean) ** 2
        return numerator / denominator if denominator else 0.0

    @staticmethod
    def _trend_from_slope(slope: float) -> str:
        if slope >= 0.45:
            return "strong_increase"
        if slope >= 0.15:
            return "increase"
        if slope <= -0.45:
            return "strong_decrease"
        if slope <= -0.15:
            return "decrease"
        return "stable"

    @staticmethod
    def _budget_status(prediction: float, monthly_budget: float | None) -> str:
        if not monthly_budget:
            return "no_budget_defined"
        ratio = prediction / monthly_budget
        if ratio >= 1.2:
            return "over_budget_high_risk"
        if ratio >= 1.0:
            return "over_budget"
        if ratio >= 0.8:
            return "near_budget"
        return "healthy"
