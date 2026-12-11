from datetime import datetime, timezone

from backend.database import Database
from backend.monitoring import MonitoringService


def make_db(tmp_path):
    return Database(tmp_path / "monitoring-test.db")


def test_demo_feed_creates_incident_and_starts_investigation(tmp_path, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    db = make_db(tmp_path)
    db.add_monitor_source("Demo", "demo", {"service": "checkout-api"})
    service = MonitoringService(db, interval_seconds=10)
    added = service.poll_once()
    assert added == 6
    incidents = db.list_incidents()
    assert len(incidents) == 1
    assert incidents[0]["service"] == "checkout-api"
    evidence = db.list_evidence(incidents[0]["id"])
    assert len(evidence) == 6
    assert all(item["metadata"].get("synthetic_demo") for item in evidence)
    assert db.latest_investigation(incidents[0]["id"]) is not None


def test_error_burst_across_poll_cycles_creates_incident(tmp_path):
    db = make_db(tmp_path)
    service = MonitoringService(db, interval_seconds=10)
    for index in range(3):
        event = {
            "type": "LOG", "service": "payments-api",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "content": f"ERROR payment request timed out {index}",
            "source": "test feed", "metadata": {"level": "ERROR"},
        }
        if db.add_monitor_event("test", event):
            service._process_events([event])
    incidents = db.list_incidents()
    assert len(incidents) == 1
    assert incidents[0]["service"] == "payments-api"
    assert len(db.list_evidence(incidents[0]["id"])) == 3


def test_monitor_event_deduplication_and_source_state(tmp_path):
    db = make_db(tmp_path)
    source_id = db.add_monitor_source("Logs", "log_file", {"path": "x.log", "service": "api"})
    event = {"type": "LOG", "service": "api", "timestamp": "2026-10-31T14:00:00Z",
             "content": "ERROR timeout", "source": "x.log", "metadata": {}}
    assert db.add_monitor_event(source_id, event) is True
    assert db.add_monitor_event(source_id, event) is False
    db.update_monitor_source(source_id, status="Connected", last_checked="2026-10-31T14:00:01+00:00")
    source = db.list_monitor_sources()[0]
    assert source["status"] == "Connected"
    assert source["config"]["service"] == "api"
    assert len(db.recent_monitor_events("api")) == 1


def test_log_file_source_collects_appended_records_once(tmp_path):
    log_path = tmp_path / "service.log"
    from datetime import timedelta
    now = datetime.now(timezone.utc).replace(microsecond=0)
    lines = [f"{(now + timedelta(seconds=i)).isoformat()} ERROR database query timeout service=checkout-api endpoint=/checkout" for i in range(3)]
    log_path.write_text("\n".join(lines), encoding="utf-8")
    db = make_db(tmp_path)
    db.add_monitor_source("Checkout logs", "log_file", {"path": str(log_path), "service": "checkout-api"})
    service = MonitoringService(db, interval_seconds=10)
    assert service.poll_once() == 3
    assert len(db.list_incidents()) == 1
    incident = db.list_incidents()[0]
    assert len(db.list_evidence(incident["id"])) == 3
    assert service.poll_once() == 0


def test_github_source_normalizes_commit_issue_and_deployment(tmp_path, monkeypatch):
    db = make_db(tmp_path)
    db.add_monitor_source("GitHub", "github", {"repo": "acme/shop", "service": "checkout-api"})
    service = MonitoringService(db, interval_seconds=10)
    def fake_json(repo, endpoint, token=""):
        if endpoint.startswith("commits"):
            return [{"sha": "abc123", "commit": {"message": "Improve checkout query", "author": {"date": "2026-10-31T14:00:00Z", "name": "Dev"}}}]
        if endpoint.startswith("issues"):
            return [{"number": 12, "title": "Checkout errors", "body": "timeouts", "updated_at": "2026-10-31T14:01:00Z", "state": "open", "labels": []}]
        return [{"id": 7, "created_at": "2026-10-31T13:59:00Z", "environment": "production", "sha": "abc123"}]
    monkeypatch.setattr(service, "_github_json", fake_json)
    events = service._poll_source(db.list_monitor_sources()[0])
    assert {x["type"] for x in events} == {"COMMIT", "ISSUE", "DEPLOYMENT"}
    assert all(x["service"] == "checkout-api" for x in events)


def test_severe_metric_creates_incident(tmp_path):
    db = make_db(tmp_path)
    service = MonitoringService(db, interval_seconds=10)
    event = {"type": "METRIC", "service": "search-api", "timestamp": datetime.now(timezone.utc).isoformat(),
             "content": "p95 latency 1800 ms", "source": "metrics", "metadata": {"metric_name": "latency_p95_ms", "value": 1800}}
    assert db.add_monitor_event("test", event)
    service._process_events([event])
    incidents = db.list_incidents()
    assert len(incidents) == 1
    assert incidents[0]["service"] == "search-api"
    assert db.latest_investigation(incidents[0]["id"]) is not None


def test_webhook_requires_valid_hmac_and_ingests_events(tmp_path, monkeypatch):
    import hashlib
    import hmac
    import http.client
    import json
    import time

    monkeypatch.setenv("MONITOR_WEBHOOK_SECRET", "test-secret")
    monkeypatch.setenv("MONITOR_WEBHOOK_HOST", "127.0.0.1")
    monkeypatch.setenv("MONITOR_WEBHOOK_PORT", "0")
    db = make_db(tmp_path)
    service = MonitoringService(db, interval_seconds=10)
    service.start()
    try:
        deadline = time.time() + 3
        while service._webhook_server is None and time.time() < deadline:
            time.sleep(0.02)
        port = service._webhook_server.server_address[1]
        payload = {"events": [
            {"type": "LOG", "service": "edge-api", "timestamp": datetime.now(timezone.utc).isoformat(), "message": f"ERROR request timeout {i}"}
            for i in range(3)
        ]}
        raw = json.dumps(payload).encode()
        signature = "sha256=" + hmac.new(b"test-secret", raw, hashlib.sha256).hexdigest()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request("POST", "/events", body=raw, headers={"Content-Type": "application/json", "X-Signature-256": signature})
        response = conn.getresponse(); response.read(); conn.close()
        assert response.status == 202
        assert len(db.list_incidents()) == 1
        incident = db.list_incidents()[0]
        assert len(db.list_evidence(incident["id"])) == 3
    finally:
        service.stop()


def test_incoming_monitor_events_redact_secrets():
    from backend.monitoring import _event
    event = _event("LOG", "api", datetime.now(timezone.utc),
                   "ERROR token=abc123 password=supersecret Bearer abc.def.ghi", "test",
                   {"api_key": "hidden", "safe": "ok"})
    assert "abc123" not in event["content"]
    assert "supersecret" not in event["content"]
    assert "hidden" not in str(event["metadata"])
    assert event["metadata"]["safe"] == "ok"
