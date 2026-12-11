from __future__ import annotations
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.config import settings  # noqa: E402
from backend.database import Database  # noqa: E402
from backend.monitoring import MonitoringService  # noqa: E402

def load_demo() -> str:
    db = Database(settings.database_path)
    sources = [x for x in db.list_monitor_sources() if x["kind"] == "demo"]
    if not sources:
        db.add_monitor_source("Demo service feed", "demo", {"service": "checkout-api"})
    monitor = MonitoringService(db, interval_seconds=15)
    monitor.poll_once()
    incidents = [x for x in db.list_incidents() if "DEMO DATA" in x["description"]]
    if not incidents:
        raise RuntimeError("The demo feed did not produce an incident. Check application logs.")
    incident = incidents[0]
    print("Loaded automatic DEMO DATA monitoring incident:")
    print(f"  Title: {incident['title']}")
    print(f"  Service: {incident['service']}")
    print(f"  Signals attached: {len(db.list_evidence(incident['id']))}")
    print("  Initial investigation: generated automatically (Gemini if configured; deterministic fallback otherwise).")
    return incident["id"]

if __name__ == "__main__":
    load_demo()
