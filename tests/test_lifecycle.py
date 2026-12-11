"""Incident creation, evidence, recovery, resolution, re-failure, polling idempotency, DB compatibility."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from backend.database import Database
from backend.monitoring import MonitoringService
from backend.timestamps import parse_timestamp

ACTIVE = {"OPEN", "INVESTIGATING"}


def incidents(db, service="checkout-api"):
    return [i for i in db.list_incidents() if i["service"] == service]


def evidence_by_type(db, incident_id):
    out: dict[str, int] = {}
    for e in db.list_evidence(incident_id):
        out[e["type"]] = out.get(e["type"], 0) + 1
    return out


# ------------------------------------------------------------------ Scenario A / B
def test_healthy_service_creates_no_incident(rig):
    for _ in range(4):
        rig.shop.log("INFO", "Order created order_id=5 total=5")
        rig.shop.healthy_tick()
    rig.monitor.poll_once()
    assert rig.db.list_incidents() == []
    assert rig.db.monitoring_stats()["events"] > 0  # data was ingested, nothing abnormal


def test_failure_creates_one_incident_with_relevant_evidence(rig):
    rig.shop.healthy_tick()
    rig.monitor.poll_once()
    rig.shop.fail()
    rig.monitor.poll_once()
    found = incidents(rig.db)
    assert len(found) == 1 and found[0]["status"] in ACTIVE and found[0]["service"] == "checkout-api"
    counts = evidence_by_type(rig.db, found[0]["id"])
    assert counts.get("LOG", 0) >= 4 and counts.get("METRIC", 0) >= 1  # 3 errors + failure marker, unhealthy metrics
    assert "unhealthy measurements" in found[0]["description"]
    assert rig.db.latest_investigation(found[0]["id"]) is not None


def test_repeated_polling_creates_no_duplicate_incidents_or_evidence(rig):
    rig.shop.fail()
    rig.monitor.poll_once()
    first = rig.db.list_incidents()
    count = len(rig.db.list_evidence(first[0]["id"]))
    events = rig.db.monitoring_stats()["events"]
    for _ in range(4):
        assert rig.monitor.poll_once() == 0
    assert len(rig.db.list_incidents()) == 1
    assert len(rig.db.list_evidence(first[0]["id"])) == count
    assert rig.db.monitoring_stats()["events"] == events


def test_incident_matches_the_right_service_only(rig):
    rig.shop.fail()
    rig.monitor.poll_once()
    other = {"type": "METRIC", "service": "orders-api", "timestamp": datetime.now(timezone.utc).isoformat(), "content": "orders slow",
             "source": "x", "metadata": {"latency_ms": 5000}}
    rig.db.add_monitor_event("manual", other)
    rig.monitor._process_events([other])
    assert {i["service"] for i in rig.db.list_incidents()} == {"checkout-api", "orders-api"}
    checkout, orders = incidents(rig.db)[0], incidents(rig.db, "orders-api")[0]
    assert checkout["id"] != orders["id"]
    assert not any(e["metadata"].get("latency_ms") == 5000 for e in rig.db.list_evidence(checkout["id"]))
    assert [e["content"] for e in rig.db.list_evidence(orders["id"])] == ["orders slow"]


def test_old_history_replayed_from_a_file_does_not_open_incidents(rig):
    old = (datetime.now(timezone.utc) - timedelta(hours=5)).isoformat()
    with rig.shop.logs.open("a", encoding="utf-8") as fh:
        for i in range(5):
            fh.write(json.dumps({"timestamp": old, "level": "ERROR", "service": "checkout-api", "message": f"old failure {i}"}) + "\n")
    rig.monitor.poll_once()
    assert rig.db.list_incidents() == []
    assert rig.db.monitoring_stats()["events"] == 5  # kept as context, but not actionable


# ------------------------------------------------------------------ Scenario C
def test_recovery_resolves_incident_automatically(rig):
    rig.shop.fail()
    rig.monitor.poll_once()
    incident = incidents(rig.db)[0]
    before = len(rig.db.list_evidence(incident["id"]))
    investigations_before = rig.db.list_investigations(50)
    failure_end = rig.shop.clock
    rig.shop.recover()
    rig.monitor.poll_once()
    resolved = rig.db.get_incident(incident["id"])
    assert resolved["status"] == "RESOLVED"
    assert resolved["resolution_method"] == "auto" and "recovery" in resolved["resolution_reason"].lower()
    recovered_at = parse_timestamp(resolved["resolved_at"])
    assert failure_end < recovered_at <= rig.shop.clock  # the time the service recovered, not an arbitrary 'now'
    assert recovered_at >= parse_timestamp(resolved["started_at"])
    after = rig.db.list_evidence(incident["id"])
    assert len(after) >= before  # nothing removed
    assert any(e["metadata"].get("event") == "service_recovered" for e in after)  # recovery recorded as evidence
    assert len(rig.db.list_investigations(50)) == len(investigations_before)  # history preserved
    assert rig.db.latest_investigation(incident["id"]) is not None


def test_resolution_does_not_require_hypothesis_review(rig):
    rig.shop.fail()
    rig.monitor.poll_once()
    inc = incidents(rig.db)[0]
    record = rig.db.latest_investigation(inc["id"])
    hyps = record["result"].get("hypotheses", [])
    rig.shop.recover()
    rig.monitor.poll_once()
    assert rig.db.get_incident(inc["id"])["status"] == "RESOLVED"
    for i, h in enumerate(hyps, start=1):
        assert rig.db.review_for(record["id"], h.get("hypothesis_id") or f"HYP-{i}") is None  # nobody reviewed anything


def test_recovered_service_does_not_spawn_a_new_incident(rig):
    rig.shop.fail()
    rig.monitor.poll_once()
    rig.shop.recover()
    rig.monitor.poll_once()
    for _ in range(3):
        rig.shop.healthy_tick()
        rig.monitor.poll_once()
    assert len(rig.db.list_incidents()) == 1 and rig.db.list_incidents()[0]["status"] == "RESOLVED"


# ------------------------------------------------------------------ false resolution
def test_recovery_looking_text_without_structured_event_does_not_resolve(rig):
    rig.shop.fail()
    rig.monitor.poll_once()
    rig.shop.log("INFO", "Service recovered and checkout is available again")  # no `event` field
    rig.shop.healthy_tick()  # a single healthy reading is not enough on its own
    rig.monitor.poll_once()
    assert incidents(rig.db)[0]["status"] in ACTIVE


def test_recovery_event_without_healthy_metrics_does_not_resolve(rig):
    rig.shop.fail()
    rig.monitor.poll_once()
    rig.shop.log("INFO", "Service recovered", event="service_recovered")
    rig.monitor.poll_once()
    inc = incidents(rig.db)[0]
    assert inc["status"] in ACTIVE and inc["resolved_at"] is None


def test_recovery_event_followed_by_unhealthy_metrics_does_not_resolve(rig):
    rig.shop.fail()
    rig.monitor.poll_once()
    rig.shop.log("INFO", "Service recovered", event="service_recovered")
    rig.shop.metrics_row(True)  # still unhealthy after the claim
    rig.monitor.poll_once()
    assert incidents(rig.db)[0]["status"] in ACTIVE


def test_two_healthy_readings_without_event_resolve_but_one_does_not(rig):
    rig.shop.fail()
    rig.monitor.poll_once()
    rig.shop.healthy_tick()
    rig.monitor.poll_once()
    assert incidents(rig.db)[0]["status"] in ACTIVE
    rig.shop.healthy_tick()
    rig.monitor.poll_once()
    assert incidents(rig.db)[0]["status"] == "RESOLVED"


def test_new_error_after_a_healthy_reading_prevents_resolution(rig):
    rig.shop.fail()
    rig.monitor.poll_once()
    rig.shop.healthy_tick()
    rig.shop.log("ERROR", "Checkout failed again")
    rig.shop.healthy_tick()
    rig.monitor.poll_once()
    assert incidents(rig.db)[0]["status"] in ACTIVE


def test_other_services_recovery_does_not_resolve_this_incident(rig):
    rig.shop.fail()
    rig.monitor.poll_once()
    now = datetime.now(timezone.utc)
    events = [{"type": "LOG", "service": "orders-api", "timestamp": (now + timedelta(seconds=1)).isoformat(), "content": "Service recovered",
               "source": "x", "metadata": {"level": "INFO", "event": "service_recovered"}},
              {"type": "METRIC", "service": "orders-api", "timestamp": (now + timedelta(seconds=2)).isoformat(), "content": "ok",
               "source": "x", "metadata": {"latency_ms": 100, "error_rate": 0.0}}]
    for e in events:
        rig.db.add_monitor_event("manual", e)
    rig.monitor._process_events(events)
    assert incidents(rig.db)[0]["status"] in ACTIVE


# ------------------------------------------------------------------ Scenario D
def test_failure_after_resolution_opens_a_new_incident(rig):
    rig.shop.fail()
    rig.monitor.poll_once()
    rig.shop.recover()
    rig.monitor.poll_once()
    first = incidents(rig.db)[0]
    first_evidence = len(rig.db.list_evidence(first["id"]))
    assert first["status"] == "RESOLVED"
    resolved_at = parse_timestamp(first["resolved_at"])
    rig.shop.fail()
    rig.monitor.poll_once()
    found = sorted(incidents(rig.db), key=lambda i: i["started_at"])
    assert len(found) == 2
    old, new = found
    assert old["id"] == first["id"] and old["status"] == "RESOLVED" and old["resolved_at"] == first["resolved_at"]
    assert new["status"] in ACTIVE
    assert len(rig.db.list_evidence(old["id"])) == first_evidence  # old incident untouched
    for e in rig.db.list_evidence(new["id"]):
        if e["type"] in {"LOG", "METRIC"}:
            assert parse_timestamp(e["timestamp"]) > resolved_at  # no telemetry from the earlier outage
    rig.shop.recover()
    rig.monitor.poll_once()
    assert all(i["status"] == "RESOLVED" for i in incidents(rig.db))  # independent lifecycles


# ------------------------------------------------------------------ database lifecycle + compatibility
def test_status_methods_follow_lifecycle_rules(tmp_path):
    from backend.schemas import IncidentInput
    db = Database(tmp_path / "t.db")
    start = datetime(2026, 11, 6, 10, 0, tzinfo=timezone.utc)
    db.create_incident(IncidentInput(title="Checkout down", started_at=start, service="checkout-api"), "INC-1")
    assert db.update_incident_status("INC-1", "INVESTIGATING", only_from=("OPEN",)) is True
    assert db.update_incident_status("INC-1", "INVESTIGATING", only_from=("OPEN",)) is False  # stale caller cannot change it
    assert db.resolve_incident("INC-1", "verified", "auto", start - timedelta(hours=1)) is True
    got = db.get_incident("INC-1")
    assert got["status"] == "RESOLVED" and parse_timestamp(got["resolved_at"]) == start  # never before it began
    assert db.resolve_incident("INC-1", "again") is False  # already resolved
    assert db.update_incident_status("INC-1", "INVESTIGATING", only_from=("OPEN",)) is False  # cannot be silently reopened
    assert db.update_incident_status("INC-1", "OPEN") is True  # explicit reopen clears the resolution
    reopened = db.get_incident("INC-1")
    assert reopened["resolved_at"] is None and reopened["resolution_reason"] == ""
    db.update_incident_status("INC-1", "RESOLVED", reason="manual", method="manual")
    assert db.get_incident("INC-1")["resolved_at"] is not None


def test_existing_database_is_upgraded_in_place(tmp_path):
    path = tmp_path / "legacy.db"
    conn = sqlite3.connect(path)
    conn.execute("""CREATE TABLE incidents (id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL, service TEXT NOT NULL, endpoint TEXT NOT NULL DEFAULT '', started_at TEXT NOT NULL,
        resolved_at TEXT, status TEXT NOT NULL, created_at TEXT NOT NULL)""")
    conn.execute("INSERT INTO incidents VALUES ('OLD-1','Old resolved','', 'HIGH','checkout-api','','2026-01-01T10:00:00+00:00',NULL,'RESOLVED','2026-01-01T10:00:00+00:00')")
    conn.execute("INSERT INTO incidents VALUES ('OLD-2','Old open','', 'HIGH','checkout-api','','2026-01-02T10:00:00+00:00',NULL,'OPEN','2026-01-02T10:00:00+00:00')")
    conn.commit(); conn.close()
    db = Database(path)
    assert db.get_incident("OLD-1")["resolved_at"] is not None  # backfilled
    assert db.get_incident("OLD-2")["resolution_reason"] == ""
    assert db.resolve_incident("OLD-2", "ok") is True
    Database(path)  # opening twice is safe (idempotent migration)
    assert {i["id"] for i in db.list_open_incidents()} == set()


# ------------------------------------------------------------------ file tailing
def test_appended_lines_are_read_once_and_partial_lines_wait(rig):
    rig.shop.log("INFO", "boot")
    rig.monitor.poll_once()
    base = rig.db.monitoring_stats()["events"]
    ts = datetime.now(timezone.utc).isoformat()
    full = json.dumps({"timestamp": ts, "level": "WARNING", "service": "checkout-api", "message": "slow"})
    with rig.shop.logs.open("a", encoding="utf-8") as fh:
        fh.write(full[:30])  # half-written line
    rig.monitor.poll_once()
    assert rig.db.monitoring_stats()["events"] == base
    with rig.shop.logs.open("a", encoding="utf-8") as fh:
        fh.write(full[30:] + "\n")
    rig.monitor.poll_once()
    assert rig.db.monitoring_stats()["events"] == base + 1
    rig.monitor.poll_once()
    assert rig.db.monitoring_stats()["events"] == base + 1


def test_rotated_or_truncated_files_are_read_again_without_duplicates(rig):
    for _ in range(3):
        rig.shop.log("INFO", "a")
    rig.monitor.poll_once()
    before = rig.db.monitoring_stats()["events"]
    rig.shop.logs.write_text("", encoding="utf-8")  # rotation
    rig.shop.log("ERROR", "after rotation")
    rig.monitor.poll_once()
    assert rig.db.monitoring_stats()["events"] == before + 1


def test_large_existing_file_is_only_tailed_on_first_connection(rig):
    from backend import monitoring
    stamp = datetime.now(timezone.utc).isoformat()
    line = json.dumps({"timestamp": stamp, "level": "INFO", "service": "checkout-api", "message": "x" * 200}) + "\n"
    rig.shop.logs.write_text(line * ((monitoring.BACKFILL_BYTES // len(line)) * 3), encoding="utf-8")
    rig.monitor.poll_once()
    seen = rig.db.monitoring_stats()["events"]
    assert 0 < seen <= (monitoring.BACKFILL_BYTES // len(line)) + 2


# ------------------------------------------------------------------ remote (HTTP) monitoring
def test_http_health_endpoint_opens_and_resolves_incident(tmp_path, monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr("backend.investigation.settings", SimpleNamespace(gemini_api_key="", gemini_model="m", max_packet_chars=18000))
    state = {"body": {"service": "checkout-api", "status": "DEGRADED", "latency_ms": 1850, "error_rate": 0.15, "cpu_percent": 92}}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            raw = json.dumps(state["body"]).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(raw)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        db = Database(tmp_path / "http.db")
        db.add_monitor_source("Health URL", "http_json", {"url": f"http://127.0.0.1:{server.server_port}/health", "service": "checkout-api"})
        monitor = MonitoringService(db, interval_seconds=10)
        monitor.poll_once()
        assert len(db.list_incidents()) == 1 and db.list_incidents()[0]["status"] in ACTIVE
        monitor.poll_once()
        assert len(db.list_incidents()) == 1  # unchanged reading is not stored again
        state["body"] = {"service": "checkout-api", "status": "HEALTHY", "latency_ms": 120, "error_rate": 0.0, "cpu_percent": 34}
        monitor.poll_once()
        assert db.list_incidents()[0]["status"] in ACTIVE  # one healthy reading is not enough
        monitor.poll_once()
        assert db.list_incidents()[0]["status"] == "RESOLVED"
        assert db.list_monitor_sources()[0]["status"] == "Connected"
    finally:
        server.shutdown()


def test_http_source_reports_problems_instead_of_crashing(tmp_path):
    db = Database(tmp_path / "h.db")
    db.add_monitor_source("Bad", "http_json", {"url": "http://127.0.0.1:9/health", "service": "x"})
    db.add_monitor_source("Worse", "http_json", {"url": "file:///etc/passwd", "service": "x"})
    MonitoringService(db).poll_once()
    sources = db.list_monitor_sources()
    assert all(s["status"] == "Needs attention" and s["last_error"] for s in sources)


# ------------------------------------------------------------------ GitHub
def test_github_events_attach_to_service_and_dedupe(tmp_path, monkeypatch):
    db = Database(tmp_path / "gh.db")
    sid = db.add_monitor_source("GitHub", "github", {"repo": "acme/shop", "service": "checkout-api"})
    monitor = MonitoringService(db)
    stamp = datetime.now(timezone.utc).isoformat()

    def fake(self, repo, endpoint, token=""):
        if endpoint.startswith("commits"):
            return [{"sha": "a" * 40, "commit": {"message": "Change checkout query", "author": {"date": stamp, "name": "dev"}}}]
        if endpoint.startswith("issues"):
            return [{"number": 7, "title": "Checkout slow", "body": "help", "state": "open", "updated_at": stamp, "labels": []}]
        return []

    monkeypatch.setattr(MonitoringService, "_github_json", fake)
    source = db.list_monitor_sources()[0]
    events = monitor._poll_source(source)
    assert {e["type"] for e in events} == {"COMMIT", "ISSUE"} and all(e["service"] == "checkout-api" for e in events)
    assert [db.add_monitor_event(sid, e) for e in events] == [True, True]
    assert [db.add_monitor_event(sid, e) for e in monitor._poll_source(source)] == [False, False]  # no duplicates
    assert monitor._service_for_repo("ACME/shop") == "checkout-api" and monitor._service_for_repo("other/repo") == "other/repo"


def test_github_errors_are_reported_gracefully(tmp_path, monkeypatch):
    db = Database(tmp_path / "gh2.db")
    db.add_monitor_source("GitHub", "github", {"repo": "acme/shop", "service": "checkout-api"})

    def boom(self, repo, endpoint, token=""):
        raise ValueError("GitHub rate limit reached; connect a token or wait before retrying")

    monkeypatch.setattr(MonitoringService, "_github_json", boom)
    MonitoringService(db).poll_once()
    src = db.list_monitor_sources()[0]
    assert src["status"] == "Needs attention" and "rate limit" in src["last_error"]


def test_recovery_in_the_same_second_as_the_failure_still_resolves(tmp_path, monkeypatch):
    """Service timestamps have 1-second resolution (2026-11-06T06:14:49+00:00); failure and recovery can share a second."""
    from types import SimpleNamespace
    monkeypatch.setattr("backend.investigation.settings", SimpleNamespace(gemini_api_key="", gemini_model="m", max_packet_chars=18000))
    logs, metrics = tmp_path / "application.log", tmp_path / "metrics.csv"
    metrics.write_text("timestamp,service,latency_ms,error_rate,cpu_percent,memory_percent,requests_total\n")
    logs.write_text("")
    db = Database(tmp_path / "s.db")
    db.add_monitor_source("L", "log_file", {"path": str(logs), "service": "checkout-api"})
    db.add_monitor_source("M", "metrics_file", {"path": str(metrics), "service": "checkout-api"})
    monitor = MonitoringService(db, interval_seconds=10)
    t = (datetime.now(timezone.utc) - timedelta(seconds=20)).replace(microsecond=0).isoformat(timespec="seconds")

    def log(level, msg, event=None):
        row = {"timestamp": t, "level": level, "service": "checkout-api", "message": msg, **({"event": event} if event else {})}
        with logs.open("a") as fh:
            fh.write(json.dumps(row) + "\n")

    for i in range(3):
        log("ERROR", f"Checkout failed {i}")
    with metrics.open("a") as fh:
        fh.write(f"{t},checkout-api,1850,0.15,92,68,1\n")
    monitor.poll_once()
    assert db.list_incidents()[0]["status"] in ACTIVE
    log("INFO", "Service recovered and checkout is available again", "service_recovered")
    with metrics.open("a") as fh:
        fh.write(f"{t},checkout-api,120,0.0,34,46,2\n")
    monitor.poll_once()
    assert db.list_incidents()[0]["status"] == "RESOLVED"


def test_webhook_answers_quickly_even_when_the_investigation_is_slow(tmp_path, monkeypatch):
    """A slow Gemini call must not make the webhook sender wait: incident + evidence are stored first, the AI runs afterwards."""
    import hashlib, hmac, http.client, time
    from backend import investigation as inv_module
    monkeypatch.setenv("MONITOR_WEBHOOK_SECRET", "s3cret")
    monkeypatch.setenv("MONITOR_WEBHOOK_HOST", "127.0.0.1")
    monkeypatch.setenv("MONITOR_WEBHOOK_PORT", "0")
    real = inv_module.run_investigation
    finished = threading.Event()

    def slow(*args, **kwargs):
        time.sleep(1.5)
        try:
            return real(*args, **kwargs)
        finally:
            finished.set()

    monkeypatch.setattr(inv_module, "run_investigation", slow)
    db = Database(tmp_path / "w.db")
    monitor = MonitoringService(db, interval_seconds=60)
    monitor.start()
    try:
        deadline = time.time() + 3
        while monitor._webhook_server is None and time.time() < deadline:
            time.sleep(0.02)
        port = monitor._webhook_server.server_address[1]
        body = json.dumps({"events": [{"type": "LOG", "service": "edge-api", "timestamp": datetime.now(timezone.utc).isoformat(),
                                       "message": f"ERROR request timeout {i}", "level": "ERROR"} for i in range(3)]}).encode()
        sig = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
        started = time.monotonic()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("POST", "/events", body=body, headers={"Content-Type": "application/json", "X-Signature-256": sig})
        response = conn.getresponse(); response.read(); conn.close()
        assert response.status == 202 and time.monotonic() - started < 1.2  # answered before the slow investigation finished
        assert len(db.list_incidents()) == 1 and not finished.is_set()
        monitor.wait_for_background(10)
        assert finished.is_set() and db.latest_investigation(db.list_incidents()[0]["id"]) is not None
    finally:
        monitor.stop()
