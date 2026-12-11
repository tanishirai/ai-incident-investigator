"""Metric normalization and health thresholds.

Supports two record shapes:
  1. single metric:   {"metric_name": "latency_p95_ms", "value": 1800}
  2. multi-column:    {"latency_ms": 1850, "error_rate": 0.15, "cpu_percent": 92, "memory_percent": 68, ...}
plus an optional textual health state ({"status": "DEGRADED"} / "HEALTHY") from an HTTP health endpoint.

Thresholds are configurable through environment variables (see MetricThresholds.from_env).
A reading is SEVERE at or above the incident threshold and HEALTHY only below the (lower) "ok" ceiling,
so a service hovering between the two is neither flagged nor treated as recovered (hysteresis).
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any

from backend.config import config_value

# canonical name -> accepted column names (lower-case)
ALIASES: dict[str, tuple[str, ...]] = {
    "latency_ms": ("latency_ms", "latency", "response_time_ms", "response_time", "p95_latency_ms",
                   "latency_p95_ms", "latency_p99_ms", "duration_ms"),
    "error_rate": ("error_rate", "error_ratio", "failure_rate", "errors_rate"),
    "cpu_percent": ("cpu_percent", "cpu", "cpu_usage", "cpu_utilization", "cpu_pct"),
    "memory_percent": ("memory_percent", "memory", "mem_percent", "memory_pct", "memory_usage_percent"),
    "connection_percent": ("connection_percent", "connections_percent", "db_connections_percent",
                           "connection_usage"),
}
_COLUMN_TO_CANON = {alias: canon for canon, names in ALIASES.items() for alias in names}
_HEALTHY_WORDS = {"healthy", "ok", "up", "available", "operational", "pass", "passing"}
_UNHEALTHY_WORDS = {"degraded", "unhealthy", "down", "failed", "failing", "critical", "outage", "error"}
_STATUS_KEYS = ("health_status", "health", "service_status", "state", "status")


def _env_float(name: str, default: float) -> float:
    try:
        return float(config_value(name, str(default)))
    except ValueError:
        return default


_ENV_NAMES = tuple(f"METRIC_{n}{suffix}" for suffix in ("", "_OK")
                   for n in ("LATENCY_MS", "ERROR_RATE", "CPU_PERCENT", "MEMORY_PERCENT", "CONNECTION_PERCENT"))
_CACHE: dict[str, Any] = {}


@dataclass(frozen=True)
class MetricThresholds:
    latency_ms: float = 1000.0
    error_rate: float = 0.05
    cpu_percent: float = 90.0
    memory_percent: float = 90.0
    connection_percent: float = 90.0
    latency_ms_ok: float = 500.0
    error_rate_ok: float = 0.02
    cpu_percent_ok: float = 80.0
    memory_percent_ok: float = 85.0
    connection_percent_ok: float = 80.0

    @classmethod
    def from_env(cls) -> "MetricThresholds":
        """Thresholds from the environment / Streamlit secrets, cached for 10 s (lookups are slow when done per event)."""
        snapshot = tuple(os.getenv(name) for name in _ENV_NAMES)
        cached = _CACHE.get("value")
        if cached and cached[0] == snapshot and time.monotonic() - cached[1] < 10:
            return cached[2]
        value = cls._read()
        _CACHE["value"] = (snapshot, time.monotonic(), value)
        return value

    @classmethod
    def _read(cls) -> "MetricThresholds":
        d = cls()
        return cls(
            latency_ms=_env_float("METRIC_LATENCY_MS", d.latency_ms),
            error_rate=_env_float("METRIC_ERROR_RATE", d.error_rate),
            cpu_percent=_env_float("METRIC_CPU_PERCENT", d.cpu_percent),
            memory_percent=_env_float("METRIC_MEMORY_PERCENT", d.memory_percent),
            connection_percent=_env_float("METRIC_CONNECTION_PERCENT", d.connection_percent),
            latency_ms_ok=_env_float("METRIC_LATENCY_MS_OK", d.latency_ms_ok),
            error_rate_ok=_env_float("METRIC_ERROR_RATE_OK", d.error_rate_ok),
            cpu_percent_ok=_env_float("METRIC_CPU_PERCENT_OK", d.cpu_percent_ok),
            memory_percent_ok=_env_float("METRIC_MEMORY_PERCENT_OK", d.memory_percent_ok),
            connection_percent_ok=_env_float("METRIC_CONNECTION_PERCENT_OK", d.connection_percent_ok),
        )


@dataclass
class MetricAssessment:
    samples: dict[str, float] = field(default_factory=dict)
    breaches: list[dict[str, Any]] = field(default_factory=list)
    healthy: bool | None = None  # None: nothing classifiable in this record
    health_label: str | None = None

    @property
    def severe(self) -> bool:
        return bool(self.breaches)

    @property
    def known(self) -> bool:
        return bool(self.samples) or self.health_label is not None


def _to_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        text = str(value).strip().rstrip("%")
        return float(text) if text else None
    except ValueError:
        return None


def canonical_metric_name(name: str) -> str | None:
    """Map a metric name to a canonical one. Exact alias first, then the legacy substring rules."""
    n = str(name or "").strip().lower()
    if n in _COLUMN_TO_CANON:
        return _COLUMN_TO_CANON[n]
    if "latency" in n:
        return "latency_ms"
    if "error_rate" in n or "error rate" in n:
        return "error_rate"
    if "cpu" in n:
        return "cpu_percent"
    if "memory" in n:
        return "memory_percent"
    if "connection" in n:
        return "connection_percent"
    return None


def _scale(canon: str, value: float, raw_name: str) -> float:
    # An error rate above 1 (or named *_percent) is a percentage, not a fraction.
    if canon == "error_rate" and (value > 1.0 or "percent" in raw_name.lower()):
        return value / 100.0
    return value


def extract_samples(meta: dict[str, Any]) -> dict[str, float]:
    """Canonical metric samples contained in one record's metadata."""
    out: dict[str, float] = {}
    nested = meta.get("metrics")
    if isinstance(nested, dict):
        for key, raw in nested.items():
            value = _to_float(raw)
            canon = canonical_metric_name(key)
            if value is not None and canon:
                out[canon] = _scale(canon, value, str(key))
    lowered = {str(k).strip().lower(): v for k, v in meta.items()}
    for key, raw in lowered.items():
        canon = _COLUMN_TO_CANON.get(key)
        value = _to_float(raw)
        if canon and value is not None:
            out[canon] = _scale(canon, value, key)
    name = lowered.get("metric_name")
    value = _to_float(lowered.get("value"))
    if name and value is not None:
        canon = canonical_metric_name(str(name))
        if canon:
            out[canon] = _scale(canon, value, str(name))
    return out


def health_label(meta: dict[str, Any]) -> str | None:
    """'HEALTHY' / 'UNHEALTHY' when the record carries a textual health state, else None."""
    lowered = {str(k).strip().lower(): v for k, v in meta.items()}
    for key in _STATUS_KEYS:
        raw = lowered.get(key)
        if isinstance(raw, str):
            word = raw.strip().lower()
            if word in _HEALTHY_WORDS:
                return "HEALTHY"
            if word in _UNHEALTHY_WORDS:
                return "UNHEALTHY"
    return None


def assess_metadata(meta: dict[str, Any], thresholds: MetricThresholds | None = None) -> MetricAssessment:
    t = thresholds or MetricThresholds.from_env()
    samples = extract_samples(meta)
    breaches: list[dict[str, Any]] = []
    ok_flags: list[bool] = []
    for name, value in samples.items():
        limit = getattr(t, name, None)
        ok_limit = getattr(t, f"{name}_ok", None)
        if limit is None:
            continue
        if value >= limit:
            breaches.append({"metric": name, "value": value, "threshold": limit})
        ok_flags.append(value < ok_limit if ok_limit is not None else value < limit)
    label = health_label(meta)
    if label == "UNHEALTHY":
        breaches.append({"metric": "health_status", "value": "UNHEALTHY", "threshold": "HEALTHY"})
        ok_flags.append(False)
    elif label == "HEALTHY":
        ok_flags.append(True)
    return MetricAssessment(samples=samples, breaches=breaches,
                            healthy=(all(ok_flags) if ok_flags else None), health_label=label)


_UNITS = {"latency_ms": " ms", "cpu_percent": "%", "memory_percent": "%", "connection_percent": "%"}


def format_samples(samples: dict[str, float]) -> str:
    parts = []
    for name, value in samples.items():
        if name == "error_rate":
            parts.append(f"error_rate={value:.1%}")
        else:
            shown = f"{value:g}"
            parts.append(f"{name}={shown}")
    return ", ".join(parts)


def describe_breaches(breaches: list[dict[str, Any]]) -> str:
    out = []
    for b in breaches:
        if b["metric"] == "health_status":
            out.append("health check reports a degraded state")
        elif b["metric"] == "error_rate":
            out.append(f"error rate {b['value']:.1%} (threshold {b['threshold']:.1%})")
        else:
            out.append(f"{b['metric']} {b['value']:g} (threshold {b['threshold']:g})")
    return "; ".join(out)
