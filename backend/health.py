"""Service health classification and recovery detection (pure functions, no I/O).

Recovery is declared only when the evidence is consistent and corroborated:
  * the incident's service has produced NO bad signal (error log, severe metric, degraded health check)
    after the recovery point, AND
  * either (a) the service itself reported a structured recovery event (e.g. event="service_recovered")
    after its last bad signal AND the latest metric reading is healthy, or
    (b) at least `min_healthy_samples` consecutive healthy metric/health readings were received.
A recovery-looking sentence in a log message is never enough on its own.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from backend.config import cached_config_value, config_value
from backend.metrics import MetricThresholds, assess_metadata, format_samples
from backend.timestamps import parse_timestamp

ERROR_LEVELS = {"ERROR", "CRITICAL", "FATAL", "SEVERE"}
QUIET_LEVELS = {"INFO", "DEBUG", "TRACE", "WARN", "WARNING"}
_ERROR_WORDS = re.compile(r"\b(error|exception|traceback|timeout|timed out|failed|failure|crash(?:ed)?)\b", re.I)
_HTTP_5XX = re.compile(r"\b5\d\d\b")


def _names(env: str, default: str) -> frozenset[str]:
    raw = cached_config_value(env, default)
    return frozenset(x.strip().lower() for x in raw.split(",") if x.strip())


def recovery_event_names() -> frozenset[str]:
    return _names("RECOVERY_EVENT_NAMES", "service_recovered,recovered,recovery,service_restored")


def failure_event_names() -> frozenset[str]:
    return _names("FAILURE_EVENT_NAMES", "failure_simulated,service_failed,service_degraded,degraded,outage")


def event_ts(event: dict[str, Any]) -> datetime | None:
    return parse_timestamp(event.get("timestamp"))


def event_name(event: dict[str, Any]) -> str:
    return str((event.get("metadata") or {}).get("event") or "").strip().lower()


def is_recovery_event(event: dict[str, Any]) -> bool:
    return event.get("type") == "LOG" and event_name(event) in recovery_event_names()


def is_failure_marker(event: dict[str, Any]) -> bool:
    return event.get("type") == "LOG" and event_name(event) in failure_event_names()


def is_error_log(event: dict[str, Any]) -> bool:
    """Error classification that prefers structured fields over keyword guesses."""
    if event.get("type") != "LOG" or is_recovery_event(event):
        return False
    meta = event.get("metadata") or {}
    level = str(meta.get("level") or "").strip().upper()
    if level in ERROR_LEVELS:
        return True
    try:
        if int(float(meta.get("status_code"))) >= 500:
            return True
    except (TypeError, ValueError):
        pass
    if level in QUIET_LEVELS:
        return False
    content = str(event.get("content") or "")
    return bool(_ERROR_WORDS.search(content) or _HTTP_5XX.search(content))


@dataclass
class Signal:
    ts: datetime
    kind: str  # bad | healthy | grey | recovery
    event: dict[str, Any]
    detail: str = ""


def classify(event: dict[str, Any], thresholds: MetricThresholds | None = None) -> Signal | None:
    ts = event_ts(event)
    if ts is None:
        return None
    kind = event.get("type")
    if kind == "LOG":
        if is_recovery_event(event):
            return Signal(ts, "recovery", event)
        if is_error_log(event) or is_failure_marker(event):
            return Signal(ts, "bad", event)
        return None
    if kind == "METRIC":
        a = assess_metadata(event.get("metadata") or {}, thresholds)
        if a.breaches:
            return Signal(ts, "bad", event)
        if a.healthy:
            return Signal(ts, "healthy", event, format_samples(a.samples) or (a.health_label or "healthy"))
        if a.known:
            return Signal(ts, "grey", event)
    return None


@dataclass
class RecoveryPolicy:
    min_healthy_samples: int = 2  # consecutive healthy readings needed when the service sent no recovery event

    @classmethod
    def from_env(cls) -> "RecoveryPolicy":
        try:
            n = int(config_value("RECOVERY_MIN_HEALTHY_SAMPLES", "2"))
        except ValueError:
            n = 2
        return cls(min_healthy_samples=max(1, n))


@dataclass
class RecoveryDecision:
    recovered: bool
    reason: str
    recovered_at: datetime | None = None
    last_bad_at: datetime | None = None
    healthy_streak: int = 0


def assess_recovery(events: list[dict[str, Any]], incident: dict[str, Any], policy: RecoveryPolicy | None = None,
                    thresholds: MetricThresholds | None = None) -> RecoveryDecision:
    """Decide whether the incident's service has genuinely recovered. `events` must be that service's events."""
    policy = policy or RecoveryPolicy.from_env()
    started = parse_timestamp(incident.get("started_at")) or datetime.min.replace(tzinfo=timezone.utc)
    signals = sorted((s for e in events if (s := classify(e, thresholds)) and s.ts >= started), key=lambda s: s.ts)
    bad = [s for s in signals if s.kind == "bad"]
    last_bad = max((s.ts for s in bad), default=None)
    floor = last_bad or started
    # Timestamps can have 1-second resolution, so a healthy/recovery signal in the SAME second as the last problem
    # is treated as following it (problem signals never are).
    after = [s for s in signals if s.ts > floor or (last_bad is not None and s.ts == floor and s.kind != "bad")]
    metric_after = [s for s in after if s.kind in {"healthy", "grey"}]
    streak = 0
    for s in reversed(metric_after):
        if s.kind != "healthy":
            break
        streak += 1
    recovery_evt = next((s for s in after if s.kind == "recovery"), None)
    last_healthy = next((s for s in reversed(metric_after) if s.kind == "healthy"), None)
    if recovery_evt and streak >= 1:
        first_healthy = metric_after[len(metric_after) - streak]
        return RecoveryDecision(
            True,
            f"The service reported recovery at {recovery_evt.ts:%Y-%m-%d %H:%M:%S} UTC and its latest "
            f"measurements are healthy ({last_healthy.detail if last_healthy else 'healthy'}); no further errors followed.",
            recovered_at=min(recovery_evt.ts, first_healthy.ts) if first_healthy.ts > floor else recovery_evt.ts,
            last_bad_at=last_bad, healthy_streak=streak)
    if streak >= policy.min_healthy_samples:
        first_healthy = metric_after[len(metric_after) - streak]
        return RecoveryDecision(
            True,
            f"{streak} consecutive healthy readings were received after the last problem "
            f"({last_healthy.detail if last_healthy else 'healthy'}); no further errors followed.",
            recovered_at=first_healthy.ts, last_bad_at=last_bad, healthy_streak=streak)
    if recovery_evt:
        reason = "The service reported recovery, but no healthy measurements have confirmed it yet."
    elif streak:
        reason = f"{streak} healthy reading(s) so far; waiting for {policy.min_healthy_samples - streak} more to confirm."
    else:
        reason = "The service has not shown healthy measurements since its last problem."
    return RecoveryDecision(False, reason, last_bad_at=last_bad, healthy_streak=streak)


def latest_service_health(events: list[dict[str, Any]], now: datetime | None = None, stale_minutes: int = 30,
                          thresholds: MetricThresholds | None = None) -> dict[str, Any]:
    """Current health from the newest classifiable signal: Healthy / Degraded / Unknown."""
    now = now or datetime.now(timezone.utc)
    signals = sorted((s for e in events if (s := classify(e, thresholds))), key=lambda s: s.ts)
    state = [s for s in signals if s.kind in {"bad", "healthy", "recovery", "grey"}]
    if not state:
        return {"status": "Unknown", "since": None, "detail": "No health signals received yet."}
    last = state[-1]
    metric_like = [s for s in state if s.kind in {"bad", "healthy", "grey"}]
    latest_metric = metric_like[-1] if metric_like else last
    if now - last.ts > timedelta(minutes=stale_minutes) and last.ts < now:
        return {"status": "Unknown", "since": last.ts, "detail": "No recent data from this service."}
    if last.kind == "bad":
        return {"status": "Degraded", "since": last.ts, "detail": "Latest signal shows a problem."}
    if latest_metric.kind == "healthy" or last.kind == "recovery":
        return {"status": "Healthy", "since": last.ts, "detail": latest_metric.detail or "Reported recovery."}
    return {"status": "Watching", "since": last.ts, "detail": "Measurements are between healthy and unhealthy."}
