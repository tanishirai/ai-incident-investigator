from __future__ import annotations

import csv
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.database import Database  # noqa: E402
from backend.monitoring import MonitoringService  # noqa: E402

SERVICE = "checkout-api"
METRIC_COLUMNS = ["timestamp", "service", "latency_ms", "error_rate", "cpu_percent", "memory_percent", "requests_total"]


class SampleShop:
    """Writes log and metrics files exactly as the Sample Shop service is described to behave.

    logs:    JSON lines {timestamp, level, service, event?, message}
    metrics: CSV timestamp,service,latency_ms,error_rate,cpu_percent,memory_percent,requests_total
    Failed values: 1850 ms / 0.15 / 92 % / 68 %.  Healthy values: 120 ms / 0.0 / 34 % / 46 %.
    """

    def __init__(self, folder: Path, service: str = SERVICE):
        self.service = service
        self.logs = folder / "application.log"
        self.metrics = folder / "metrics.csv"
        self.clock = datetime.now(timezone.utc) - timedelta(seconds=90)
        self.failed = False
        self.requests = 0
        self.logs.write_text("", encoding="utf-8")
        self.metrics.write_text(",".join(METRIC_COLUMNS) + "\n", encoding="utf-8")

    def tick(self, seconds: float = 1.0) -> str:
        self.clock += timedelta(seconds=seconds)
        return self.clock.isoformat()

    def log(self, level: str, message: str, event: str | None = None, service: str | None = None) -> None:
        row = {"timestamp": self.tick(), "level": level, "service": service or self.service, "message": message}
        if event:
            row["event"] = event
        with self.logs.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")

    def metrics_row(self, failed: bool, service: str | None = None) -> None:
        self.requests += 1
        values = [self.tick(), service or self.service, 1850 if failed else 120, 0.15 if failed else 0.0,
                  92 if failed else 34, 68 if failed else 46, self.requests]
        with self.metrics.open("a", newline="", encoding="utf-8") as fh:
            csv.writer(fh, lineterminator="\n").writerow(values)

    def healthy_tick(self) -> None:
        self.metrics_row(False)

    def fail(self) -> None:
        self.failed = True
        for i in range(3):
            self.log("ERROR", f"Checkout failed: payment backend unavailable (attempt {i})")
        self.metrics_row(True)
        self.log("WARNING", "Failure simulated", event="failure_simulated")

    def recover(self) -> None:
        self.failed = False
        self.log("INFO", "Service recovered and checkout is available again", event="service_recovered")
        self.metrics_row(False)


@pytest.fixture(autouse=True)
def _never_call_real_gemini(monkeypatch):
    """The settings object is built once at import from your real .env, so setting the env var in a test is too late.
    Without this, any test that opens an incident would call the real Gemini API (slow, uses quota)."""
    import dataclasses

    import backend.config as config
    import backend.investigation as investigation
    monkeypatch.setenv("GEMINI_API_KEY", "")
    keyless = dataclasses.replace(config.settings, gemini_api_key="")
    monkeypatch.setattr(config, "settings", keyless)
    monkeypatch.setattr(investigation, "settings", keyless)


@pytest.fixture
def rig(tmp_path, monkeypatch):
    """Database + monitoring service watching the Sample Shop files. Gemini is disabled unless a test enables it."""
    monkeypatch.setattr("backend.investigation.settings",
                        SimpleNamespace(gemini_api_key="", gemini_model="gemini-3.8-flash", max_packet_chars=18000))
    db = Database(tmp_path / "rig.db")
    shop = SampleShop(tmp_path)
    db.add_monitor_source("Logs · application.log", "log_file", {"path": str(shop.logs), "service": SERVICE})
    db.add_monitor_source("Metrics · metrics.csv", "metrics_file", {"path": str(shop.metrics), "service": SERVICE})
    return SimpleNamespace(db=db, shop=shop, monitor=MonitoringService(db, interval_seconds=10), tmp=tmp_path)
