"""Log ingestion, structured events, multi-column metrics, thresholds."""
from __future__ import annotations

import json

import pytest

from backend.ingestion import metric_anomalies, parse_log_upload, parse_structured_upload
from backend.metrics import MetricThresholds, assess_metadata
from backend.monitoring import MonitoringService
from backend.schemas import EvidenceType

BIG = 10**7


def test_normal_log_ingestion_text_and_json():
    text = b"2026-11-06T10:00:00Z ERROR checkout failed status=503 endpoint=/checkout\n2026-11-06T10:00:01Z INFO order created\n"
    items, summary, _ = parse_log_upload("app.log", text, "MON", BIG)
    assert len(items) == 2 and items[0].metadata["level"] == "ERROR" and summary["error_count"] == 1
    line = json.dumps({"timestamp": "2026-11-06T10:00:00+00:00", "level": "ERROR", "service": "checkout-api", "message": "boom"})
    items, _, _ = parse_log_upload("app.log", line.encode(), "MON", BIG)
    assert items[0].metadata["service"] == "checkout-api"


def test_structured_recovery_event_is_preserved():
    line = {"timestamp": "2026-11-06T10:05:00+00:00", "level": "INFO", "service": "checkout-api",
            "event": "service_recovered", "message": "Service recovered and checkout is available again"}
    items, _, _ = parse_log_upload("application.log", json.dumps(line).encode(), "MON", BIG)
    assert items[0].metadata["event"] == "service_recovered"
    plain, _, _ = parse_log_upload("application.log", b'{"timestamp":"2026-11-06T10:05:00+00:00","level":"INFO","message":"hi"}', "MON", BIG)
    assert plain[0].metadata["event"] is None


def test_event_survives_monitoring_events_and_evidence(rig):
    rig.shop.fail()
    rig.shop.recover()
    rig.monitor.poll_once()
    events = rig.db.recent_monitor_events("checkout-api", 100)
    assert any(e["metadata"].get("event") == "service_recovered" for e in events)
    incident = rig.db.list_incidents()[0]
    evidence = rig.db.list_evidence(incident["id"])
    assert any(e["metadata"].get("event") in {"failure_simulated", "service_recovered"} for e in evidence)


CSV = (b"timestamp,service,latency_ms,error_rate,cpu_percent,memory_percent,requests_total\n"
       b"2026-11-06T10:00:00+00:00,checkout-api,1850,0.15,92,68,10\n"
       b"2026-11-06T10:01:00+00:00,checkout-api,120,0.0,34,46,11\n")


def test_multi_column_metrics_become_one_normalized_evidence_row_each():
    items, warnings = parse_structured_upload("metrics.csv", CSV, "MON", EvidenceType.METRIC, BIG)
    assert len(items) == 2 and not warnings
    bad, good = items
    assert bad.metadata["metrics"] == {"latency_ms": 1850.0, "error_rate": 0.15, "cpu_percent": 92.0, "memory_percent": 68.0}
    assert bad.metadata["health"] == "unhealthy" and good.metadata["health"] == "healthy"
    assert "latency_ms=1850" in bad.content and "UNHEALTHY" in bad.content
    assert {b["metric"] for b in bad.metadata["breaches"]} == {"latency_ms", "error_rate", "cpu_percent"}


def test_single_metric_rows_still_supported():
    csv_bytes = b"timestamp,metric_name,value\n2026-11-06T10:00:00+00:00,latency_p95_ms,1800\n"
    items, _ = parse_structured_upload("m.csv", csv_bytes, "MON", EvidenceType.METRIC, BIG)
    assert assess_metadata(items[0].metadata).severe


def test_metric_anomalies_understand_multi_column_rows():
    rows = [f"2026-11-06T10:0{i}:00+00:00,checkout-api,{120 if i < 5 else 5000},0.0,34,46,{i}" for i in range(6)]
    data = ("timestamp,service,latency_ms,error_rate,cpu_percent,memory_percent,requests_total\n" + "\n".join(rows)).encode()
    items, _ = parse_structured_upload("m.csv", data, "MON", EvidenceType.METRIC, BIG)
    evidence = [{"id": f"EVID-{i}", "type": "METRIC", "metadata": it.metadata} for i, it in enumerate(items)]
    found = metric_anomalies(evidence)
    assert any(a["metric_name"] == "latency_ms" and a["direction"] == "above" for a in found)


@pytest.mark.parametrize("name,value", [("latency_ms", 1850), ("error_rate", 0.15), ("cpu_percent", 92), ("memory_percent", 95)])
def test_each_metric_detects_severity_on_its_own(name, value):
    meta = {"latency_ms": 120, "error_rate": 0.0, "cpu_percent": 34, "memory_percent": 46, name: value}
    event = {"type": "METRIC", "content": "m", "metadata": meta}
    assert MonitoringService._metric_is_severe(event)
    assert {b["metric"] for b in assess_metadata(meta).breaches} == {name}


def test_healthy_and_borderline_readings_are_not_severe():
    healthy = {"latency_ms": 120, "error_rate": 0.0, "cpu_percent": 34, "memory_percent": 46}
    assert not MonitoringService._metric_is_severe({"type": "METRIC", "content": "", "metadata": healthy})
    assert assess_metadata(healthy).healthy is True
    grey = {**healthy, "latency_ms": 700}  # below the incident threshold, above the "healthy" ceiling
    a = assess_metadata(grey)
    assert not a.severe and a.healthy is False
    assert not MonitoringService._metric_is_severe({"type": "METRIC", "content": "", "metadata": {"memory_percent": 68}})


def test_thresholds_are_configurable(monkeypatch):
    meta = {"latency_ms": 600}
    assert not assess_metadata(meta).severe
    monkeypatch.setenv("METRIC_LATENCY_MS", "500")
    assert MetricThresholds.from_env().latency_ms == 500
    assert assess_metadata(meta).severe


def test_error_rate_given_as_percent_is_normalized():
    assert assess_metadata({"error_rate": 15}).breaches[0]["value"] == pytest.approx(0.15)
    assert assess_metadata({"error_rate_percent": 0.5}).healthy is None  # alias not recognized: nothing guessed


@pytest.mark.parametrize("line,level,event", [
    (b'timestamp=2026-11-06T10:00:00+00:00 level=INFO service=checkout-api event=service_recovered message="Service recovered"', "INFO", "service_recovered"),
    (b"2026-11-06T10:00:00+00:00 INFO checkout-api event=service_recovered Service recovered and checkout is available again", "INFO", "service_recovered"),
    (b"2026-11-06 10:00:00,123 - checkout-api - ERROR - Checkout failed", "ERROR", None),
])
def test_other_common_log_formats_keep_level_timestamp_and_event(line, level, event):
    items, _, warnings = parse_log_upload("application.log", line + b"\n", "MON", BIG)
    assert len(items) == 1 and items[0].timestamp is not None
    assert items[0].metadata["level"] == level and items[0].metadata["event"] == event
