from __future__ import annotations

import json
import html
import logging
import sys
from datetime import date, datetime, time, timezone
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.express as px
import streamlit as st

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from backend.config import settings  # noqa: E402
from backend.database import Database  # noqa: E402
from backend.ingestion import (  # noqa: E402
    IngestionError,
    github_repo_evidence,
    metric_anomalies,
    parse_log_upload,
    parse_structured_upload,
)
from backend.health import latest_service_health  # noqa: E402
from backend.investigation import run_investigation  # noqa: E402
from backend.schemas import (  # noqa: E402
    EvidenceInput,
    EvidenceType,
    IncidentInput,
    IncidentStatus,
    ReviewInput,
    Severity,
)
from backend.timeline import build_timeline  # noqa: E402
from backend.evaluation import run_baseline_evaluation  # noqa: E402
from backend.monitoring import MonitoringService  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
    handlers=[logging.FileHandler(ROOT / "application.log", encoding="utf-8"), logging.StreamHandler()],
)
logger = logging.getLogger("incident_investigator")

st.set_page_config(
    page_title="AI Incident Investigator",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
      @import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Manrope:wght@400;500;600;700;800&display=swap');
      :root { --mint: #67E8C4; --muted: #9BAEB8; --line: rgba(170,201,212,.14); }
      html, body, [class*="css"] { font-family: 'Manrope', sans-serif; }
      .stApp { background: radial-gradient(ellipse at 85% 0%, #162b30 0, #0b1116 47%); }
      [data-testid="stSidebar"] { background: #0a1015; border-right: 1px solid var(--line); }
      .brand { font-size: 1.25rem; font-weight: 800; letter-spacing: -.04em; margin: .25rem 0 0; }
      .brand-mark { color: var(--mint); font-family: 'DM Mono', monospace; margin-right: .45rem; }
      .eyebrow { color: var(--mint); font: 500 .72rem 'DM Mono', monospace; letter-spacing: .14em; text-transform: uppercase; }
      .muted { color: var(--muted); }
      .panel { padding: 1rem 1.1rem; border: 1px solid var(--line); border-radius: 14px; background: rgba(17,27,34,.78); }
      .hypothesis { border: 1px solid var(--line); background: linear-gradient(135deg, rgba(20,35,42,.95), rgba(13,20,25,.92)); border-radius: 15px; padding: 1.15rem; margin: .75rem 0 1rem; }
      .tag { display: inline-block; padding: .25rem .55rem; border: 1px solid var(--line); border-radius: 99px; color: #c4d3d9; font: .72rem 'DM Mono', monospace; }
      .mono { font-family: 'DM Mono', monospace; }
      div[data-testid="stMetric"] { border: 1px solid var(--line); padding: .8rem 1rem; border-radius: 12px; background: rgba(17,27,34,.62); }
      div[data-testid="stMetricLabel"] { color: var(--muted); }
      div[data-testid="stMetricValue"] { font-weight: 700; }
      .stButton > button[kind="primary"] { background: var(--mint); color: #07140f; border-color: var(--mint); font-weight: 800; }
      .stButton > button { border-radius: 9px; }
      hr { border-color: var(--line); }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def get_db() -> Database:
    return Database(settings.database_path)


db: Database | None = None
NAV_ITEMS = ["Home", "Incidents", "AI Findings", "Connections", "Review"]


def heading(kicker: str, title: str, subhead: str = "") -> None:
    st.markdown(f'<div class="eyebrow">{kicker}</div>', unsafe_allow_html=True)
    st.title(title)
    if subhead:
        st.caption(subhead)


def get_selected_incident(incidents: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not incidents:
        return None
    by_id = {item["id"]: item for item in incidents}

    def label(incident_id: str) -> str:
        item = by_id[incident_id]
        return (f"{item['title']} · {item['status'].title()} · {item['service']} · "
                f"{item['started_at'][:16].replace('T', ' ')} UTC · {item['id']}")

    chosen = st.sidebar.selectbox("Active incident", list(by_id), format_func=label, key="active_incident")
    return by_id[chosen]


def fmt_ts(value: str | None, seconds: bool = False) -> str:
    if not value:
        return "—"
    return value[: 19 if seconds else 16].replace("T", " ") + " UTC"


def fmt_duration(start: str | None, end: str | None) -> str:
    try:
        total = int((datetime.fromisoformat(str(end)) - datetime.fromisoformat(str(start))).total_seconds())
    except (TypeError, ValueError):
        return ""
    if total < 0:
        return ""
    if total < 90:
        return f"{total} seconds"
    minutes = total // 60
    return f"{minutes} minutes" if minutes < 120 else f"{minutes // 60} h {minutes % 60} min"


METHOD_LABELS = {"gemini": "AI analysis (Gemini)", "gemini_cached": "AI analysis (Gemini, reused result)",
                 "deterministic": "Rule-based analysis", "deterministic_fallback": "Rule-based fallback — AI did not run"}


@st.fragment(run_every="15s")
def incident_status_panel(incident_id: str) -> None:
    """Live incident header: refreshes every 15 s so automatic recovery and new evidence show up without a reload."""
    incident = db.get_incident(incident_id)
    if not incident:
        st.warning("This incident no longer exists.")
        return
    evidence = db.list_evidence(incident_id)
    resolved = incident["status"] == "RESOLVED"
    st.subheader(incident["title"])
    st.caption(f"{incident['status'].title()} · {incident['severity'].title()} · {incident['service']} · Started {fmt_ts(incident['started_at'])}")
    st.write(incident["description"])
    if resolved:
        how = "automatically" if incident.get("resolution_method") == "auto" else "manually"
        lasted = fmt_duration(incident["started_at"], incident.get("resolved_at"))
        st.success(f"**Resolved {how}** at {fmt_ts(incident.get('resolved_at'), True)}" + (f" · lasted {lasted}" if lasted else "")
                   + (f"\n\n{incident['resolution_reason']}" if incident.get("resolution_reason") else ""))
    else:
        health = latest_service_health(db.recent_monitor_events(incident["service"], 300))
        icon = {"Healthy": "🟢", "Degraded": "🔴", "Watching": "🟡"}.get(health["status"], "⚪")
        st.info(f"**This incident is still active.** Current service health: {icon} {health['status']} — {health['detail']}")
    counts = evidence_counts(evidence)
    cols = st.columns(6)
    for col, (label, kind) in zip(cols, [("Logs", "LOG"), ("Deployments", "DEPLOYMENT"), ("Commits", "COMMIT"),
                                         ("Issues", "ISSUE"), ("Metrics", "METRIC"), ("Prior cases", "PREVIOUS_INCIDENT")]):
        col.metric(label, counts[kind])
    if any(item.get("metadata", {}).get("synthetic_demo") for item in evidence):
        st.warning("DEMO DATA — this incident was generated using synthetic service events.")
    action = st.columns([1, 3])[0]
    if resolved:
        if action.button("Reopen incident", key=f"reopen-{incident_id}"):
            db.update_incident_status(incident_id, "OPEN"); st.rerun()
    elif action.button("Mark as resolved", key=f"resolve-{incident_id}"):
        db.resolve_incident(incident_id, "Marked as resolved by an operator.", "manual"); st.rerun()
    if not resolved:
        st.caption("Incidents are resolved automatically once the service shows verified recovery. You can also resolve one yourself. "
                   "You never need to accept or reject AI suggestions first.")


def evidence_counts(evidence: list[dict[str, Any]]) -> dict[str, int]:
    return {kind.value: sum(1 for item in evidence if item["type"] == kind.value) for kind in EvidenceType}


def render_evidence_item(item: dict[str, Any]) -> None:
    stamp = item.get("timestamp") or "time unknown"
    with st.expander(f"{item['type'].replace('_', ' ').title()} · {stamp} · {item['source']}"):
        st.write(item["content"])



def render_hypotheses(
    incident: dict[str, Any],
    investigation: dict[str, Any],
    result: dict[str, Any],
    evidence: list[dict[str, Any]],
) -> None:
    method = result.get("method", "deterministic")
    is_ai = str(method).startswith("gemini")
    st.markdown('<div class="eyebrow">INVESTIGATION FINDINGS · SUPPORTING INFORMATION, NOT A VERDICT</div>', unsafe_allow_html=True)
    st.subheader(incident["title"])
    st.caption(f"Produced by: **{METHOD_LABELS.get(method, method)}**" + (f" · model {result['model']}" if is_ai and result.get("model") else ""))
    st.write(result.get("investigation_summary", ""))
    if result.get("error_notice"):
        reason = result.get("fallback_reason")
        st.warning(
            f"{result['error_notice']} This is NOT an AI result. The rule-based analysis is shown below."
            + (f"\n\nWhy the AI did not run: {reason}" if reason else "")
        )
    if result.get("evidence_status") == "INSUFFICIENT_EVIDENCE":
        st.info("INSUFFICIENT EVIDENCE — the system will not claim a root cause from this packet.")
    by_id = {item["id"]: item for item in evidence}
    for index, hypothesis in enumerate(result.get("hypotheses", []), start=1):
        heuristic = hypothesis.get("heuristic_confidence")
        confidence = heuristic if heuristic is not None else hypothesis.get("confidence", 0)
        with st.container(border=True):
            left, right = st.columns([4, 1])
            with left:
                st.markdown(f'<div class="eyebrow">POSSIBLE CAUSE {index}</div>', unsafe_allow_html=True)
                st.subheader(hypothesis["title"])
                st.write(hypothesis.get("description", ""))
            with right:
                st.metric("AI confidence estimate" if is_ai else "Rule-based score", f"{confidence:.0%}")
                st.caption("A guide for your review, not a guarantee.")
            st.markdown("**Why the AI suggests this**" if is_ai else "**Why the rules suggest this**")
            st.write(hypothesis.get("reasoning") or "No reasoning text supplied.")
            support_col, contra_col = st.columns(2)
            with support_col:
                st.markdown("**What supports this explanation**")
                ids = hypothesis.get("evidence_ids", [])
                if not ids:
                    st.caption("No linked supporting evidence.")
                for evidence_id in ids:
                    if evidence_id in by_id:
                        render_evidence_item(by_id[evidence_id])
            with contra_col:
                st.markdown("**What does not quite match**")
                ids = hypothesis.get("contradicting_evidence_ids", [])
                if not ids:
                    st.caption("No contradictory evidence was attributed. This is not proof none exists.")
                for evidence_id in ids:
                    if evidence_id in by_id:
                        render_evidence_item(by_id[evidence_id])
            st.markdown("**Incident details**")
            st.caption(f"Service: {incident.get('service', 'unknown')} · Severity if true: {hypothesis.get('severity_if_true', 'MEDIUM')}")
            st.markdown("**What to check next**")
            st.write(hypothesis.get("suggested_diagnostic", "Verify the hypothesis with service telemetry and an owner."))
    if not result.get("hypotheses"):
        st.info("No root-cause hypothesis cleared the evidence threshold.")
    if result.get("unknowns"):
        with st.expander("What remains unknown"):
            for unknown in result["unknowns"]:
                st.markdown(f"- {unknown}")
    if result.get("recommended_next_steps"):
        with st.expander("Recommended diagnostics and next steps", expanded=True):
            for step in result["recommended_next_steps"]:
                st.markdown(f"- {step}")


@st.fragment(run_every="15s")
def page_dashboard() -> None:
    heading("YOUR SERVICES", "Home", "A simple view of what is happening with the services you are monitoring.")
    incidents = db.list_incidents()
    active = [x for x in incidents if x["status"] in {"OPEN", "INVESTIGATING"}]
    stats = db.monitoring_stats()
    sources = db.list_monitor_sources(enabled_only=True)
    health = "Not connected" if not sources else ("Critical" if any(x["severity"] == "CRITICAL" for x in active) else ("Degraded" if active else "Healthy"))
    a, b, c, d = st.columns(4)
    a.metric("Overall status", health); b.metric("Open incidents", len(active))
    c.metric("Connected services", len([x for x in sources if x["status"] == "Connected"]))
    d.metric("Updates collected", stats["events"])
    st.divider(); st.subheader("Needs your attention")
    if active:
        frame = pd.DataFrame([{"Incident": x["title"], "Service": x["service"], "Severity": x["severity"].title(),
                               "Status": x["status"].title(), "Started": x["started_at"][:16].replace("T", " ") + " UTC"} for x in active[:12]])
        st.dataframe(frame, width="stretch", hide_index=True)
    else: st.success("No active incidents. Your connected services are quiet.")
    services = db.list_monitor_services()
    if services:
        st.subheader("Service health")
        rows = []
        for name in services:
            h = latest_service_health(db.recent_monitor_events(name, 300))
            rows.append({"Service": name, "Health": h["status"], "Last signal": fmt_ts(h["since"].isoformat() if h["since"] else None, True),
                         "Details": h["detail"]})
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
    recently_resolved = [x for x in incidents if x["status"] == "RESOLVED"][:5]
    if recently_resolved:
        st.subheader("Recently resolved")
        st.dataframe(pd.DataFrame([{"Incident": x["title"], "Service": x["service"], "Resolved": fmt_ts(x.get("resolved_at"), True),
                                    "Lasted": fmt_duration(x["started_at"], x.get("resolved_at")),
                                    "How": "Automatically" if x.get("resolution_method") == "auto" else "Manually"} for x in recently_resolved]),
                     width="stretch", hide_index=True)
    left, right = st.columns(2)
    with left:
        st.subheader("Your connected services")
        if sources:
            for src in sources[:6]: st.write(f"**{src['name']}** · {src['status']}")
        else:
            st.info("Connect a repository or service feed to begin monitoring.")
            if st.button("Set up monitoring", type="primary"):
                st.session_state["workspace_page"] = "Connections"; st.rerun()
    with right:
        st.subheader("Recent analyses")
        rows = db.list_investigations(5)
        if rows:
            for row in rows: st.write(f"**{row['incident_title']}** · {METHOD_LABELS.get(row.get('method'), 'Investigation completed')}")
        else: st.caption("New investigations will appear here automatically when an incident is detected.")
    st.caption("Monitoring runs while this application is open and running. Example events are clearly marked as demo data.")


def page_incidents() -> None:
    heading("INCIDENTS", "Incidents", "Create and track service disruptions. Connected sources add relevant information automatically.")
    with st.expander("Create incident", expanded=not bool(db.list_incidents())):
        with st.form("create_incident"):
            title = st.text_input("Incident title", placeholder="e.g. Checkout latency spike")
            description = st.text_area("Description", max_chars=5000)
            left, right = st.columns(2)
            with left:
                severity = st.selectbox("Severity", [v.value for v in Severity], index=2)
                service = st.text_input("Service", placeholder="checkout-api")
                endpoint = st.text_input("Endpoint", placeholder="/checkout")
            with right:
                started_date = st.date_input("Started date", value=date.today())
                started_time = st.time_input("Started time", value=time(14, 0))
                status = st.selectbox("Status", [v.value for v in IncidentStatus])
            submitted = st.form_submit_button("Create incident", type="primary")
        if submitted:
            try:
                started = datetime.combine(started_date, started_time).replace(tzinfo=timezone.utc)
                payload = IncidentInput(
                    title=title,
                    description=description,
                    severity=severity,
                    service=service or "unknown",
                    endpoint=endpoint,
                    started_at=started,
                    status=status,
                )
                incident_id = f"INC-{datetime.now(timezone.utc).strftime('%y%m%d')}-{__import__('uuid').uuid4().hex[:6].upper()}"
                db.create_incident(payload, incident_id)
                logger.info("Incident created id=%s", incident_id)
                st.success("Incident created.")
                st.rerun()
            except Exception as exc:
                st.error(f"Could not create incident: {exc}")

    incident = get_selected_incident(db.list_incidents())
    if not incident:
        st.info("No incident records found. Load the labeled demo incident with `python scripts/load_demo.py`.")
        return
    incident_status_panel(incident["id"])
    st.divider()
    with st.expander("Add supporting information manually"):
        st.caption("Connected sources are monitored automatically. Manual uploads are optional.")
        kind = st.selectbox(
            "Evidence type",
            [item.value for item in EvidenceType],
            format_func=lambda value: value.replace("_", " ").title(),
            key="evidence_type",
        )
        source = st.text_input("Evidence source", value="manual upload")
        uploaded = st.file_uploader(
            "Choose .txt, .log, .json, or .csv",
            type=["txt", "log", "json", "csv"],
            key=f"evidence-upload-{kind}",
        )
        if uploaded is not None:
            st.caption(f"{uploaded.name} · {uploaded.size:,} bytes · limit {settings.max_upload_mb} MB")
            if st.button("Ingest evidence file", type="primary"):
                try:
                    raw = uploaded.getvalue()
                    if kind == EvidenceType.LOG.value:
                        items, summary, warnings = parse_log_upload(
                            uploaded.name,
                            raw,
                            incident["id"],
                            settings.max_upload_mb * 1024 * 1024,
                        )
                        logger.info("Log file parsed rows=%d errors=%d", summary.get("row_count", 0), summary.get("error_count", 0))
                    else:
                        items, warnings = parse_structured_upload(
                            uploaded.name,
                            raw,
                            incident["id"],
                            EvidenceType(kind),
                            settings.max_upload_mb * 1024 * 1024,
                        )
                    created = 0
                    for item in items:
                        item.source = source or item.source
                        _, was_created = db.add_evidence(item)
                        created += int(was_created)
                    logger.info("Evidence ingestion incident=%s count=%d", incident["id"], created)
                    st.success(f"Added {created} unique evidence item(s). Duplicate rows were skipped.")
                    for warning in warnings:
                        st.warning(warning)
                    st.rerun()
                except IngestionError as exc:
                    st.error(str(exc))
                except Exception as exc:
                    logger.exception("Evidence ingestion failed")
                    st.error(f"Evidence could not be imported: {type(exc).__name__}. Check the file format.")



def page_evidence() -> None:
    heading("ACTIVITY", "Evidence activity", "Review the signals collected from connected services and incident sources.")
    incident = get_selected_incident(db.list_incidents())
    if not incident:
        st.info("Create an incident or load the demo data first.")
        return
    evidence = db.list_evidence(incident["id"])
    if not evidence:
        st.info("No evidence has been attached to this incident.")
        return
    a, b = st.columns(2)
    kind_options = ["All types"] + sorted({item["type"] for item in evidence})
    source_options = ["All sources"] + sorted({item["source"] for item in evidence})
    selected_kind = a.selectbox("Type", kind_options)
    selected_source = b.selectbox("Source", source_options)
    services = sorted(
        {
            str(item.get("metadata", {}).get("service"))
            for item in evidence
            if item.get("metadata", {}).get("service")
        }
    )
    service_choices = ["All services"] + services
    selected_service = st.selectbox("Service", service_choices)
    filtered = [
        item
        for item in evidence
        if (selected_kind == "All types" or item["type"] == selected_kind)
        and (selected_source == "All sources" or item["source"] == selected_source)
        and (
            selected_service == "All services"
            or str(item.get("metadata", {}).get("service", "")) == selected_service
        )
    ]
    stamps = [item["timestamp"][:10] for item in filtered if item.get("timestamp")]
    if stamps:
        date_range = st.date_input(
            "Timestamp range",
            value=(date.fromisoformat(min(stamps)), date.fromisoformat(max(stamps))),
            key="evidence_date_range",
        )
        if isinstance(date_range, tuple) and len(date_range) == 2:
            lower, upper = date_range
            filtered = [
                item for item in filtered
                if not item.get("timestamp")
                or lower.isoformat() <= item["timestamp"][:10] <= upper.isoformat()
            ]
    st.caption(f"{len(filtered)} of {len(evidence)} evidence items")
    anomalies = metric_anomalies(evidence)
    if anomalies:
        with st.expander(f"Unusual metric readings · {len(anomalies)}", expanded=True):
            st.caption("These readings differ from surrounding measurements and may deserve attention.")
            display = [{"Metric": x["metric_name"], "Observed value": x["value"], "Direction": x["direction"]} for x in anomalies]
            st.dataframe(pd.DataFrame(display), width="stretch", hide_index=True)
    else:
        st.caption("No unusual metric readings were detected in the available samples.")
    if filtered:
        frame = pd.DataFrame(
            [
                {
                    "Type": item["type"].replace("_", " ").title(),
                    "Timestamp": item.get("timestamp") or "unknown",
                    "Source": item["source"],
                    "Content": item["content"][:220],
                }
                for item in filtered
            ]
        )
        st.dataframe(frame, width="stretch", hide_index=True)
        st.markdown("#### Original content")
        for item in filtered:
            render_evidence_item(item)


def page_timeline() -> None:
    heading("INCIDENT ACTIVITY", "Timeline", "See what changed before, during and after the disruption.")
    incident = get_selected_incident(db.list_incidents())
    if not incident:
        st.info("Create an incident or load demo data first.")
        return
    events = build_timeline(incident, db.list_evidence(incident["id"]))
    if not events:
        st.info("No timestamped incident or evidence events are available.")
        return
    all_types = sorted({event["type"] for event in events})
    selected = st.multiselect("Show event types", all_types, default=all_types)
    events = [event for event in events if event["type"] in selected]
    if not events:
        st.info("No timeline events match the selected types.")
        return
    frame = pd.DataFrame(events)
    frame["timestamp"] = pd.to_datetime(frame["timestamp"], utc=True)
    fig = px.scatter(
        frame,
        x="timestamp",
        y="type",
        color="type",
        hover_name="label",
        hover_data={"source": True, "timestamp": True, "type": False},
        title=f"{incident['title']} · {len(events)} events",
    )
    fig.update_traces(marker={"size": 13, "line": {"width": 1, "color": "#0B1116"}})
    fig.update_layout(
        height=max(380, 78 * min(len(all_types), 8)),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font_color="#DDE9ED",
        legend_title_text="Evidence type",
        margin={"l": 20, "r": 20, "t": 55, "b": 20},
    )
    st.plotly_chart(fig, width="stretch")
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Time (UTC)": event["timestamp"],
                    "Type": event["type"],
                    "Event": event["label"],
                    "Source": event["source"],
                }
                for event in events
            ]
        ),
        width="stretch",
        hide_index=True,
    )


def page_investigation() -> None:
    heading("AI ANALYSIS", "AI findings", "Understand what may have happened, why the AI thinks so, and what to check next.")
    incident = get_selected_incident(db.list_incidents())
    if not incident:
        st.info("Create an incident or load demo data first.")
        return
    evidence = db.list_evidence(incident["id"])
    status_line = (f"{incident['status'].title()} · {incident['severity'].title()} · {incident['service']} · "
                   f"{incident['endpoint'] or 'service-wide'} · {len(evidence)} signals collected")
    if incident["status"] == "RESOLVED":
        status_line += f" · resolved {fmt_ts(incident.get('resolved_at'))}"
    safe_title = html.escape(str(incident["title"]))
    safe_status = html.escape(status_line)
    st.markdown(f'<div class="panel"><span class="eyebrow">INCIDENT WORKSPACE</span><br/><strong>{safe_title}</strong><br/><span class="muted">{safe_status}</span></div>', unsafe_allow_html=True)
    if any(item.get("metadata", {}).get("synthetic_demo") for item in evidence):
        st.warning("DEMO DATA — these example results are not a real production incident.")
    if not evidence:
        st.info("Waiting for service signals. Connect a repository or telemetry feed to collect evidence automatically.")
    c1, c2 = st.columns([1, 3])
    with c1:
        if st.button("Analyze this incident", type="primary", disabled=not bool(evidence)):
            with st.spinner("Correlating evidence and building a grounded investigation..."):
                investigation_id, result = run_investigation(db, incident, evidence, use_ai=True)
            st.session_state["last_investigation_id"] = investigation_id
            st.success("Investigation completed. Findings are ready for review.")
            st.rerun()
    with c2:
        st.caption("The AI checks the information collected from your services. Its suggestions are optional supporting information; "
                   "they never block or trigger incident resolution.")
    record = db.latest_investigation(incident["id"])
    if not record:
        st.info("An investigation will appear here when a monitored incident is detected, or you can start one after adding evidence.")
        return
    st.caption(f"Last updated {record['created_at'][:16].replace('T', ' ')} UTC")
    render_hypotheses(incident, record, record["result"], evidence)


def page_review() -> None:
    heading("OPTIONAL", "Review AI suggestions", "Record your own judgement if it helps your team. Reviewing is optional and never required to resolve an incident.")
    incident = get_selected_incident(db.list_incidents())
    if not incident:
        st.info("Create an incident and run an investigation first.")
        return
    record = db.latest_investigation(incident["id"])
    if not record:
        st.info("No saved investigation exists for this incident.")
        return
    hypotheses = record["result"].get("hypotheses", [])
    if not hypotheses:
        st.info("No hypotheses are available to review. Check the listed unknowns and add relevant evidence.")
        return
    st.caption("For each possible cause, choose whether you agree, disagree, or need more information.")
    for index, hypothesis in enumerate(hypotheses, start=1):
        hypothesis_id = hypothesis.get("hypothesis_id") or f"HYP-{index}"
        current = db.review_for(record["id"], hypothesis_id)
        with st.container(border=True):
            st.markdown(f"#### {index}. {hypothesis['title']}")
            st.write(hypothesis.get("description", ""))
            with st.form(f"review-{record['id']}-{hypothesis_id}"):
                default = current["decision"] if current else "UNRESOLVED"
                decision = st.radio(
                    "Human decision",
                    ["UNRESOLVED", "CONFIRM", "REJECT"],
                    index=["UNRESOLVED", "CONFIRM", "REJECT"].index(default),
                    horizontal=True,
                    key=f"review-decision-{record['id']}-{hypothesis_id}",
                )
                notes = st.text_area(
                    "Reviewer notes",
                    value=current["notes"] if current else "",
                    max_chars=4000,
                    key=f"review-notes-{record['id']}-{hypothesis_id}",
                )
                if st.form_submit_button("Save review"):
                    db.save_review(
                        ReviewInput(
                            investigation_id=record["id"],
                            hypothesis_id=hypothesis_id,
                            decision=decision,
                            notes=notes,
                        )
                    )
                    logger.info(
                        "Human review saved investigation=%s hypothesis=%s decision=%s",
                        record["id"],
                        hypothesis_id,
                        decision,
                    )
                    st.success("Review saved.")
                    st.rerun()
            if current:
                st.caption(f"Last saved {current['reviewed_at'][:19].replace('T', ' ')} UTC")


def page_evaluation() -> None:
    heading("MODEL QUALITY", "Evaluation lab", "Benchmark the deterministic baseline on labeled synthetic cases. Live Gemini evaluation is opt-in and uses API quota.")
    dataset_path = ROOT / "evaluation" / "dataset" / "synthetic_incidents.json"
    if not dataset_path.exists():
        st.warning("Evaluation data not found. Run `python evaluation/generate_dataset.py`.")
        return
    cases = json.loads(dataset_path.read_text(encoding="utf-8"))
    st.info(f"SYNTHETIC EVALUATION DATA · {len(cases)} cases · 10 root-cause categories · distractors and contradictory items included.")
    st.caption(
        "Metrics are computed from the checked-in dataset at runtime. Synthetic recall is not a real-world accuracy claim."
    )
    if st.button("Run deterministic benchmark", type="primary"):
        try:
            report = run_baseline_evaluation(dataset_path)
            output = ROOT / "evaluation" / "results.json"
            output.write_text(json.dumps(report, indent=2), encoding="utf-8")
            db.log_usage("evaluation", details=f"{len(cases)} synthetic cases")
            logger.info("Evaluation executed cases=%d", len(cases))
            st.session_state["evaluation_report"] = report
        except Exception as exc:
            logger.exception("Evaluation failed")
            st.error(f"Evaluation could not be completed: {type(exc).__name__}. Check developer logs.")
    report = st.session_state.get("evaluation_report")
    if report:
        baseline = report["baseline"]
        columns = st.columns(4)
        columns[0].metric("Root-cause recall", f"{baseline['root_cause_recall']:.0%}")
        columns[1].metric("Evidence precision", f"{baseline['evidence_precision']:.0%}")
        columns[2].metric("Unsupported-claim rate", f"{baseline['unsupported_claim_rate']:.0%}")
        columns[3].metric("Contradiction awareness", f"{baseline['contradiction_awareness']:.0%}")
        st.caption(
            f"Measured on {baseline['cases']} synthetic cases · mean processing "
            f"{baseline['mean_investigation_seconds'] * 1000:.3f} ms/case · "
            f"human review rate {baseline['human_review_rate']:.0%}."
        )
        st.markdown("#### Ablation results")
        st.dataframe(
            pd.DataFrame(
                [
                    {"Evidence slice": name.replace("_", " ").title(), **metrics}
                    for name, metrics in report["ablation"].items()
                ]
            ),
            width="stretch",
            hide_index=True,
        )
        st.download_button(
            "Download measured results.json",
            json.dumps(report, indent=2),
            file_name="incident-investigation-evaluation.json",
            mime="application/json",
        )
    with st.expander("Run Gemini on this dataset"):
        st.warning("This can make up to 40 live Gemini requests. Each call is subject to your project's current model quota and may use paid quota if your account is configured for paid use.")
        confirmed = st.checkbox("I understand this will send each synthetic case to Gemini.", key="confirm_live_eval")
        if st.button("Run live Gemini benchmark", disabled=not (confirmed and settings.gemini_api_key)):
            st.info("Use `python run_evaluation.py --with-gemini` to run the quota-consuming benchmark and save its measured report.")
        if not settings.gemini_api_key:
            st.caption("GEMINI_API_KEY is not configured, so live Gemini evaluation is unavailable.")


def page_connections() -> None:
    heading("SETUP", "Connect your services", "Choose where to collect updates so the app can spot problems automatically.")
    monitor = get_monitor(); status = monitor.status()
    if status["running"]: st.success("Background monitoring is running")
    else: st.warning("Background monitoring is not running")
    if status.get("last_cycle"): st.caption(f"Last checked {status['last_cycle'][:19].replace('T',' ')} UTC · checks repeat every 15 seconds")
    st.subheader("Add a service to monitor")
    st.caption("Local files work only when this app runs on the same computer as the service. For a cloud-hosted app use GitHub or a "
               "service health URL (the app calls out to it). Manual evidence uploads are always available on the Incidents page.")
    with st.form("add_github_source"):
        st.markdown("**GitHub – track code and deployment changes**")
        repo = st.text_input("Repository", placeholder="owner/repository")
        service = st.text_input("Service name", placeholder="checkout-api")
        add_github = st.form_submit_button("Connect GitHub")
    if add_github:
        if "/" not in repo or not service.strip(): st.error("Enter a repository and the service it belongs to.")
        else:
            db.add_monitor_source(f"GitHub · {repo}", "github", {"repo": repo.strip(), "service": service.strip()})
            st.success("GitHub connection added. Recent commits, issues and deployments will be checked automatically."); st.rerun()
    with st.form("add_file_source"):
        st.markdown("**Application logs – watch for errors**")
        log_path = st.text_input("Log file path", placeholder=r"C:\logs\checkout-api.log")
        log_service = st.text_input("Service name", placeholder="checkout-api", key="log_service")
        add_log = st.form_submit_button("Watch log file")
    if add_log:
        if not log_path.strip() or not log_service.strip(): st.error("Enter a file path and service name.")
        else:
            db.add_monitor_source(f"Logs · {Path(log_path).name}", "log_file", {"path": log_path.strip(), "service": log_service.strip()})
            st.success("Log file added. New records will be collected automatically."); st.rerun()
    with st.form("add_metrics_source"):
        st.markdown("**Service metrics – watch performance numbers**")
        metrics_path = st.text_input("Metrics file path", placeholder=r"C:\monitoring\metrics.csv")
        metrics_service = st.text_input("Service name", placeholder="checkout-api", key="metrics_service")
        add_metrics = st.form_submit_button("Watch metrics file")
    if add_metrics:
        if not metrics_path.strip() or not metrics_service.strip(): st.error("Enter a file path and service name.")
        else:
            db.add_monitor_source(f"Metrics · {Path(metrics_path).name}", "metrics_file", {"path": metrics_path.strip(), "service": metrics_service.strip()})
            st.success("Metrics file added. New records will be collected automatically."); st.rerun()
    with st.form("add_http_source"):
        st.markdown("**Service health URL – remote monitoring (works from a cloud-hosted app)**")
        http_url = st.text_input("Health or metrics URL", placeholder="https://your-service.example.com/health")
        http_service = st.text_input("Service name", placeholder="checkout-api", key="http_service")
        st.caption("The URL must return JSON such as a status (HEALTHY / DEGRADED) and/or numbers like latency_ms, error_rate, cpu_percent, memory_percent.")
        add_http = st.form_submit_button("Watch health URL")
    if add_http:
        if not http_url.strip().lower().startswith(("http://", "https://")) or not http_service.strip(): st.error("Enter a full http(s) URL and the service name.")
        else:
            db.add_monitor_source(f"Health URL · {http_url.strip()[:60]}", "http_json", {"url": http_url.strip(), "service": http_service.strip()})
            st.success("Health URL added. It is checked automatically; only changes and a periodic heartbeat are stored."); st.rerun()
    st.divider(); st.subheader("Try an example first")
    st.write("Not ready to connect a real service? Create a clearly labelled example incident to see how the app works from detection through investigation.")
    if st.button("Start example monitoring", type="primary"):
        existing = [x for x in db.list_monitor_sources() if x["kind"] == "demo"]
        if not existing: db.add_monitor_source("Demo service feed", "demo", {"service": "checkout-api"})
        monitor.poll_once()
        st.success("Example monitoring started. Example information is labelled DEMO DATA."); st.rerun()
    st.divider(); st.subheader("Services you have added")
    sources = db.list_monitor_sources()
    if not sources: st.info("No connections yet.")
    for src in sources:
        with st.container(border=True):
            a,b,c = st.columns([4,2,1]); a.markdown(f"**{src['name']}**")
            a.caption({"github":"GitHub repository", "log_file":"Application logs", "metrics_file":"Service metrics", "http_json":"Service health URL (remote)", "demo":"Synthetic demo feed"}.get(src["kind"],"Service feed"))
            b.write(src["status"])
            if src.get("last_error"): a.caption(f"Problem: {src['last_error']}")
            if c.button("Remove", key=f"remove-{src['id']}"): db.delete_monitor_source(src["id"]); st.rerun()
    st.divider()
    with st.expander("Advanced setup (for developers)"):
        st.write("An authenticated webhook receiver accepts log, metric, commit, deployment and issue events at `/events`. Enable it with MONITOR_WEBHOOK_SECRET in your local environment. Send an X-Signature-256 HMAC-SHA256 header. Streamlit Community Cloud does not expose this custom inbound port, and it cannot read files on your computer: there, use GitHub polling, a service health URL, or manual uploads.")
        st.code("""{
  "type": "LOG",
  "service": "checkout-api",
  "timestamp": "2026-10-31T14:05:00Z",
  "message": "ERROR checkout request timed out",
  "metadata": {"level": "ERROR", "status_code": 504}
}""", language="json")


def main() -> None:
    global db
    db = get_db(); monitor = get_monitor(); monitor.start()
    st.sidebar.markdown('<div class="brand"><span class="brand-mark">◈</span>Incident Investigator</div>', unsafe_allow_html=True)
    st.sidebar.caption("A clear view of service problems and possible causes"); st.sidebar.markdown("---")
    page = st.sidebar.radio("Menu", NAV_ITEMS, label_visibility="collapsed", key="workspace_page")
    st.sidebar.markdown("---")
    sources = db.list_monitor_sources(enabled_only=True)
    connected = sum(1 for source in sources if source["status"] == "Connected")
    st.sidebar.caption(f"{connected} of {len(sources)} connections healthy")
    st.sidebar.caption("You always have the final say on AI suggestions.")
    if page == "Home": page_dashboard()
    elif page == "Incidents": page_incidents()
    elif page == "AI Findings": page_investigation()
    elif page == "Review": page_review()
    else: page_connections()


@st.cache_resource
def get_monitor() -> MonitoringService:
    return MonitoringService(get_db(), interval_seconds=15)


if __name__ == "__main__":
    main()
