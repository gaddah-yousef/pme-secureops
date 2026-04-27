from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_PATH = PROJECT_ROOT / "src"
if str(SRC_PATH) not in sys.path:
    sys.path.insert(0, str(SRC_PATH))

import streamlit as st

from pme_secureops.engines.anomaly_detector import AnomalyDetector
from pme_secureops.engines.compliance_engine import ComplianceChecker
from pme_secureops.engines.finops_predictor import FinOpsPredictor
from pme_secureops.engines.security_score_engine import PMESecurityScoreEngine
from pme_secureops.providers.azure_provider import AzureSDKDataProvider
from pme_secureops.providers.mock_provider import MockAzureDataProvider

st.set_page_config(
    page_title="PME SecureOps",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .stApp {
        background:
            radial-gradient(circle at top left, rgba(25, 118, 210, 0.12), transparent 28%),
            radial-gradient(circle at top right, rgba(46, 125, 50, 0.10), transparent 22%),
            linear-gradient(180deg, #f4f7fb 0%, #eef3f8 100%);
    }
    .block-container {
        padding-top: 1.6rem;
        padding-bottom: 2rem;
    }
    .hero {
        background: linear-gradient(135deg, #0f172a 0%, #14324f 55%, #105b63 100%);
        color: #f8fafc;
        border: 1px solid rgba(255, 255, 255, 0.10);
        border-radius: 14px;
        padding: 1.4rem 1.6rem;
        box-shadow: 0 20px 45px rgba(15, 23, 42, 0.16);
        margin-bottom: 1rem;
    }
    .hero h1 {
        font-size: 2rem;
        line-height: 1.1;
        margin: 0;
    }
    .hero p {
        color: rgba(248, 250, 252, 0.82);
        margin: 0.45rem 0 0;
        font-size: 0.98rem;
    }
    .card {
        background: rgba(255, 255, 255, 0.82);
        border: 1px solid rgba(15, 23, 42, 0.08);
        border-radius: 12px;
        padding: 1rem 1.1rem;
        box-shadow: 0 10px 30px rgba(15, 23, 42, 0.06);
        height: 100%;
    }
    .card-label {
        color: #475569;
        font-size: 0.82rem;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        margin-bottom: 0.35rem;
    }
    .card-value {
        color: #0f172a;
        font-size: 1.85rem;
        font-weight: 700;
        line-height: 1.1;
        margin: 0;
    }
    .card-sub {
        color: #64748b;
        font-size: 0.92rem;
        margin-top: 0.3rem;
    }
    .badge {
        display: inline-block;
        padding: 0.28rem 0.62rem;
        border-radius: 999px;
        font-size: 0.8rem;
        font-weight: 600;
        margin-right: 0.45rem;
        margin-top: 0.4rem;
    }
    .badge-good {
        background: rgba(22, 163, 74, 0.14);
        color: #166534;
    }
    .badge-warn {
        background: rgba(245, 158, 11, 0.15);
        color: #92400e;
    }
    .badge-risk {
        background: rgba(220, 38, 38, 0.14);
        color: #991b1b;
    }
    .pill {
        display: inline-block;
        border-radius: 999px;
        padding: 0.25rem 0.58rem;
        margin-right: 0.35rem;
        margin-bottom: 0.35rem;
        font-size: 0.78rem;
        font-weight: 600;
    }
    .pill-measured, .pill-simulated {
        background: rgba(22, 163, 74, 0.12);
        color: #166534;
    }
    .pill-estimated, .pill-tag_only {
        background: rgba(245, 158, 11, 0.16);
        color: #92400e;
    }
    .pill-unavailable {
        background: rgba(148, 163, 184, 0.18);
        color: #334155;
    }
    .score-ring {
        width: 170px;
        height: 170px;
        border-radius: 50%;
        display: grid;
        place-items: center;
        margin: 0 auto;
        box-shadow: inset 0 0 0 1px rgba(15, 23, 42, 0.05);
    }
    .score-ring-inner {
        width: 128px;
        height: 128px;
        border-radius: 50%;
        background: #ffffff;
        display: grid;
        place-items: center;
        text-align: center;
        color: #0f172a;
        box-shadow: 0 8px 20px rgba(15, 23, 42, 0.08);
    }
    .score-ring-value {
        font-size: 2rem;
        font-weight: 700;
        line-height: 1;
    }
    .score-ring-label {
        color: #64748b;
        font-size: 0.82rem;
        margin-top: 0.2rem;
    }
    .section-title {
        color: #0f172a;
        font-size: 1.08rem;
        font-weight: 700;
        margin-bottom: 0.55rem;
    }
    .recommendation {
        background: rgba(255, 255, 255, 0.76);
        border: 1px solid rgba(15, 23, 42, 0.08);
        border-left: 4px solid #dc2626;
        border-radius: 10px;
        padding: 0.75rem 0.85rem;
        margin-bottom: 0.55rem;
        color: #0f172a;
    }
    .empty-state {
        background: rgba(255, 255, 255, 0.7);
        border: 1px dashed rgba(100, 116, 139, 0.35);
        border-radius: 12px;
        padding: 1rem;
        color: #475569;
    }
    .mini-note {
        color: #64748b;
        font-size: 0.84rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def build_provider(mode: str, subscription_id: str):
    if mode == "azure":
        return AzureSDKDataProvider(subscription_id)
    return MockAzureDataProvider()


def run_audit(mode: str, subscription_id: str, monthly_budget: float) -> dict:
    provider = build_provider(mode, subscription_id)
    score_report = PMESecurityScoreEngine(provider).calculate()
    compliance_report = ComplianceChecker(provider).generate_report()
    finops_predictor = FinOpsPredictor(provider)
    finops_report = finops_predictor.predict_next_month(monthly_budget)
    anomaly_detector = AnomalyDetector(provider)
    anomalies_report = anomaly_detector.detect_all_vm_anomalies()
    cost_anomalies = anomaly_detector.detect_cost_anomalies()
    cost_spikes = finops_predictor.detect_cost_spikes()

    return {
        "score_report": score_report,
        "compliance_report": compliance_report,
        "finops_report": finops_report,
        "anomalies_report": anomalies_report,
        "cost_anomalies": cost_anomalies,
        "cost_spikes": cost_spikes,
    }


def metric_card(label: str, value: str, subtext: str = "") -> str:
    sub_html = f'<div class="card-sub">{subtext}</div>' if subtext else ""
    return f"""
    <div class="card">
        <div class="card-label">{label}</div>
        <div class="card-value">{value}</div>
        {sub_html}
    </div>
    """


def status_badge(label: str, value: str, tone: str) -> str:
    return f'<span class="badge badge-{tone}">{label}: {value}</span>'


def coverage_pill(name: str, status: str) -> str:
    return f'<span class="pill pill-{status}">{name}: {status}</span>'


def score_ring(score: float, grade: str) -> str:
    if score >= 85:
        color = "#16a34a"
    elif score >= 70:
        color = "#f59e0b"
    else:
        color = "#dc2626"
    return f"""
    <div class="score-ring" style="background: conic-gradient({color} {score}%, rgba(226, 232, 240, 0.9) 0);">
        <div class="score-ring-inner">
            <div>
                <div class="score-ring-value">{score:.0f}</div>
                <div class="score-ring-label">{grade}</div>
            </div>
        </div>
    </div>
    """


def prettify_status(value: str) -> str:
    return value.replace("_", " ").title()


def flatten_findings(score_report: dict, compliance_report: dict) -> list[dict]:
    rows: list[dict] = []
    for pillar_name, pillar_data in score_report["pillars"].items():
        for finding in pillar_data["findings"]:
            rows.append(
                {
                    "domain": pillar_name,
                    "severity": finding["severity"],
                    "control_id": finding["control_id"],
                    "resource": finding["resource"],
                    "title": finding["title"],
                    "detail": finding["detail"],
                    "recommendation": finding["recommendation"],
                }
            )

    for section in ("rgpd", "nis2", "iso27001"):
        for finding in compliance_report.get(section, []):
            rows.append(
                {
                    "domain": section,
                    "severity": finding["severity"],
                    "control_id": finding["control_id"],
                    "resource": finding["resource"],
                    "title": finding["title"],
                    "detail": finding["detail"],
                    "recommendation": finding["recommendation"],
                }
            )
    return rows


def severity_summary(rows: list[dict]) -> Counter:
    return Counter(row["severity"] for row in rows)


def reliability_tone(value: str) -> str:
    if value == "high":
        return "good"
    if value == "medium":
        return "warn"
    return "risk"


def compliance_tone(value: str) -> str:
    if value == "good":
        return "good"
    if value == "partial":
        return "warn"
    return "risk"


def render_header(payload: dict, mode: str) -> None:
    score_report = payload["score_report"]
    badges = [
        status_badge("Mode", mode.upper(), "warn" if mode == "mock" else "good"),
        status_badge(
            "Reliability",
            prettify_status(score_report["assessment_reliability"]),
            reliability_tone(score_report["assessment_reliability"]),
        ),
        status_badge(
            "Compliance",
            prettify_status(score_report["compliance_status"]),
            compliance_tone(score_report["compliance_status"]),
        ),
    ]
    st.markdown(
        f"""
        <div class="hero">
            <h1>PME SecureOps</h1>
            <p>Security, compliance and FinOps cockpit for Azure SME environments.</p>
            {''.join(badges)}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_executive_view(payload: dict, monthly_budget: float) -> None:
    score_report = payload["score_report"]
    finops_report = payload["finops_report"]
    rows = flatten_findings(score_report, payload["compliance_report"])
    by_severity = severity_summary(rows)

    left, right = st.columns([1, 2], gap="large")
    with left:
        st.markdown(score_ring(score_report["global_score"], score_report["grade"]), unsafe_allow_html=True)
        st.markdown(
            f'<div class="mini-note">Generated at {score_report["generated_at"]}</div>',
            unsafe_allow_html=True,
        )

    with right:
        metrics = st.columns(4, gap="small")
        metrics[0].markdown(
            metric_card("Global score", f"{score_report['global_score']}/100", score_report["grade"]),
            unsafe_allow_html=True,
        )
        metrics[1].markdown(
            metric_card(
                "Priority findings",
                str(by_severity.get("critical", 0) + by_severity.get("high", 0)),
                "Critical + high severity",
            ),
            unsafe_allow_html=True,
        )
        metrics[2].markdown(
            metric_card(
                "Coverage gaps",
                str(len(score_report["coverage_gaps"])),
                prettify_status(score_report["assessment_reliability"]),
            ),
            unsafe_allow_html=True,
        )

        if finops_report.get("status") in {"ok", "limited_history"}:
            budget_hint = (
                f"Budget {monthly_budget:.0f}" if monthly_budget else prettify_status(finops_report["budget_status"])
            )
            metrics[3].markdown(
                metric_card(
                    "Forecast",
                    f"{finops_report['predicted_monthly']:.0f}",
                    budget_hint,
                ),
                unsafe_allow_html=True,
            )
        else:
            metrics[3].markdown(
                metric_card("Forecast", "N/A", finops_report.get("reason", "No cost history")),
                unsafe_allow_html=True,
            )


def render_pillars(score_report: dict) -> None:
    st.markdown('<div class="section-title">Pillar performance</div>', unsafe_allow_html=True)
    for pillar_name, values in score_report["pillars"].items():
        label_col, bar_col, meta_col = st.columns([1.2, 3.8, 1.2], gap="small")
        label_col.markdown(
            f"<div style='padding-top:0.3rem; font-weight:600; color:#0f172a;'>{pillar_name.title()}</div>",
            unsafe_allow_html=True,
        )
        bar_col.progress(values["score"] / 100)
        meta_col.markdown(
            f"<div style='padding-top:0.3rem; text-align:right; color:#475569;'>{values['score']}/100</div>",
            unsafe_allow_html=True,
        )


def render_recommendations(score_report: dict) -> None:
    st.markdown('<div class="section-title">Top recommendations</div>', unsafe_allow_html=True)
    for recommendation in score_report["top_recommendations"]:
        border = "#dc2626" if "[CRITICAL]" in recommendation or "[HIGH]" in recommendation else "#d97706"
        st.markdown(
            f"<div class='recommendation' style='border-left-color:{border};'>{recommendation}</div>",
            unsafe_allow_html=True,
        )


def render_coverage(score_report: dict) -> None:
    st.markdown('<div class="section-title">Measurement coverage</div>', unsafe_allow_html=True)
    pills = []
    for name, data in score_report["coverage"].items():
        pills.append(coverage_pill(name.replace("_", " "), data["status"]))
    st.markdown("".join(pills), unsafe_allow_html=True)

    gaps = score_report["coverage_gaps"]
    if gaps:
        for gap in gaps:
            st.warning(gap)
    else:
        st.success("All tracked capabilities are directly measured.")


def render_findings_table(rows: list[dict]) -> None:
    st.markdown('<div class="section-title">Finding queue</div>', unsafe_allow_html=True)
    if not rows:
        st.markdown("<div class='empty-state'>No findings detected.</div>", unsafe_allow_html=True)
        return

    severity_options = ["critical", "high", "medium", "low"]
    domains = sorted({row["domain"] for row in rows})
    filter_col1, filter_col2 = st.columns(2)
    selected_severities = filter_col1.multiselect(
        "Severity filter",
        severity_options,
        default=severity_options,
    )
    selected_domains = filter_col2.multiselect(
        "Domain filter",
        domains,
        default=domains,
    )

    filtered = [
        row
        for row in rows
        if row["severity"] in selected_severities and row["domain"] in selected_domains
    ]
    st.dataframe(filtered, use_container_width=True, hide_index=True)


def render_compliance(compliance_report: dict) -> None:
    summary = compliance_report["summary"]
    stats = st.columns(2)
    stats[0].markdown(
        metric_card("Compliance findings", str(summary["total_findings"]), "Across RGPD, NIS2, ISO 27001"),
        unsafe_allow_html=True,
    )
    by_severity = ", ".join(
        f"{severity}: {count}" for severity, count in summary["by_severity"].items()
    ) or "No findings"
    stats[1].markdown(
        metric_card("Severity mix", str(summary["total_findings"]), by_severity),
        unsafe_allow_html=True,
    )

    for section in ("rgpd", "nis2", "iso27001"):
        findings = compliance_report.get(section, [])
        with st.expander(section.upper(), expanded=bool(findings)):
            if findings:
                st.dataframe(findings, use_container_width=True, hide_index=True)
            else:
                st.markdown("<div class='empty-state'>No findings in this control family.</div>", unsafe_allow_html=True)


def render_finops(finops_report: dict, cost_spikes: list[dict]) -> None:
    if finops_report.get("status") in {"ok", "limited_history"}:
        cols = st.columns(4)
        cols[0].markdown(
            metric_card("Monthly forecast", f"{finops_report['predicted_monthly']:.0f}", finops_report["status"]),
            unsafe_allow_html=True,
        )
        cols[1].markdown(
            metric_card("Daily run rate", f"{finops_report['daily_average']:.2f}", "Average cost"),
            unsafe_allow_html=True,
        )
        cols[2].markdown(
            metric_card("Trend", prettify_status(finops_report["trend"]), f"Slope {finops_report['trend_slope']}"),
            unsafe_allow_html=True,
        )
        cols[3].markdown(
            metric_card("Budget status", prettify_status(finops_report["budget_status"]), finops_report["reason"]),
            unsafe_allow_html=True,
        )
    else:
        st.info(finops_report.get("reason", "No cost signal available yet."))

    opportunities = finops_report.get("saving_opportunities", [])
    st.markdown('<div class="section-title">Savings opportunities</div>', unsafe_allow_html=True)
    if opportunities:
        st.dataframe(opportunities, use_container_width=True, hide_index=True)
    else:
        st.markdown("<div class='empty-state'>No immediate savings opportunity flagged.</div>", unsafe_allow_html=True)

    st.markdown('<div class="section-title">Cost spikes</div>', unsafe_allow_html=True)
    if cost_spikes:
        st.dataframe(cost_spikes, use_container_width=True, hide_index=True)
    else:
        st.markdown("<div class='empty-state'>No daily spike detected from available cost samples.</div>", unsafe_allow_html=True)


def render_anomalies(anomalies_report: dict, cost_anomalies: list[dict]) -> None:
    st.markdown('<div class="section-title">VM anomalies</div>', unsafe_allow_html=True)
    if anomalies_report:
        vm_rows = []
        for vm_name, entries in anomalies_report.items():
            for entry in entries:
                vm_rows.append(
                    {
                        "vm_name": vm_name,
                        "timestamp": entry["timestamp"],
                        "expected_cpu": entry["expected_cpu"],
                        "actual_cpu": entry["actual_cpu"],
                        "z_score": entry["z_score"],
                        "severity": entry["severity"],
                    }
                )
        st.dataframe(vm_rows, use_container_width=True, hide_index=True)
    else:
        st.markdown("<div class='empty-state'>No VM anomaly detected from available metrics.</div>", unsafe_allow_html=True)

    st.markdown('<div class="section-title">Cost anomalies</div>', unsafe_allow_html=True)
    if cost_anomalies:
        st.dataframe(cost_anomalies, use_container_width=True, hide_index=True)
    else:
        st.markdown("<div class='empty-state'>No cost anomaly detected from available history.</div>", unsafe_allow_html=True)


def render_raw_payload(payload: dict) -> None:
    with st.expander("Raw payload"):
        st.json(payload)


with st.sidebar:
    st.header("Audit")
    mode = st.selectbox("Mode", ["mock", "azure"], index=0)
    subscription_id = st.text_input("Azure subscription ID", "")
    monthly_budget = st.number_input("Monthly budget", min_value=0.0, value=500.0, step=50.0)
    launch = st.button("Run full audit", type="primary", use_container_width=True)
    st.caption("Use mock mode for demos and azure mode for live subscriptions.")

if launch:
    with st.spinner("Collecting security, compliance and FinOps signals..."):
        try:
            st.session_state["audit_payload"] = run_audit(mode, subscription_id, monthly_budget)
            st.session_state["audit_mode"] = mode
            st.session_state["monthly_budget"] = monthly_budget
            st.session_state["audit_error"] = ""
        except Exception as exc:  # pragma: no cover - dashboard runtime guard
            st.session_state["audit_error"] = str(exc)

error = st.session_state.get("audit_error", "")
payload = st.session_state.get("audit_payload")
mode_used = st.session_state.get("audit_mode", mode)
budget_used = st.session_state.get("monthly_budget", monthly_budget)

if error:
    st.error(error)

if payload:
    render_header(payload, mode_used)
    render_executive_view(payload, budget_used)

    st.divider()
    left_panel, right_panel = st.columns([1.25, 1], gap="large")
    with left_panel:
        render_pillars(payload["score_report"])
        st.divider()
        render_findings_table(flatten_findings(payload["score_report"], payload["compliance_report"]))
    with right_panel:
        render_recommendations(payload["score_report"])
        st.divider()
        render_coverage(payload["score_report"])

    st.divider()
    tabs = st.tabs(["Compliance", "FinOps", "Anomalies", "Payload"])
    with tabs[0]:
        render_compliance(payload["compliance_report"])
    with tabs[1]:
        render_finops(payload["finops_report"], payload["cost_spikes"])
    with tabs[2]:
        render_anomalies(payload["anomalies_report"], payload["cost_anomalies"])
    with tabs[3]:
        render_raw_payload(payload)
else:
    st.markdown(
        """
        <div class="hero">
            <h1>PME SecureOps</h1>
            <p>Launch an audit to open the executive cockpit.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    preview_left, preview_right = st.columns([1.2, 1], gap="large")
    with preview_left:
        st.markdown(
            """
            <div class="card">
                <div class="section-title">Expected output</div>
                <div class="mini-note">Global score, control coverage, compliance findings, FinOps forecast and anomalies will appear here after the first run.</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with preview_right:
        st.markdown(
            """
            <div class="card">
                <div class="section-title">Live modes</div>
                <div class="mini-note">Mock mode is ideal for demos. Azure mode uses live subscription data where connectors are available.</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
