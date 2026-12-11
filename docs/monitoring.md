# Monitoring, incident lifecycle and remote monitoring

## Incident lifecycle

```
            abnormal signals                       verified recovery
  (none) ───────────────────▶  OPEN / INVESTIGATING  ───────────────▶  RESOLVED
                                      ▲                                    │
                                      └──── operator "Reopen incident" ────┘
  a later failure of the same service after RESOLVED always opens a NEW incident
```

* **Opens** when a service shows 3+ error logs in 5 minutes, a metric at/above a threshold, or a failed deployment.
  Telemetry older than `MONITOR_MAX_EVENT_AGE_MINUTES` (default 30) is stored but never opens an incident, so connecting an
  existing log file does not create incidents from history.
* **Evidence** is attached automatically: errors, warnings, structured events (`event=` field), unhealthy metric rows, the
  first healthy readings before/after the problem, plus commits, deployments and issues from the surrounding 2 hours.
  Routine healthy INFO lines are not attached. Attachment is idempotent (same fingerprint is never stored twice).
* **Resolves** only on verified recovery, for the incident's own service (see below). `resolved_at` is the time the service
  recovered (the recovery event / first healthy reading), `resolution_reason` explains why, `resolution_method` is `auto` or `manual`.
  Evidence and investigation history are never deleted.
* **Re-failure**: telemetry at or before an incident's `resolved_at` can never open or join a later incident. A new failure creates a new incident.
* **AI review is optional.** Hypotheses are supporting information; no confirm/reject step gates any status change.
* Operators can always use **Mark as resolved** / **Reopen incident** on the Incidents page.

## What counts as recovery

All of these must hold for the same service, after its last problem signal (error log, metric at/above threshold, degraded health check):

| Situation | Resolved? |
|---|---|
| Service sent a structured recovery event (`event` = `service_recovered`, ...) **and** its latest metric reading is healthy | Yes |
| No recovery event, but `RECOVERY_MIN_HEALTHY_SAMPLES` (default 2) consecutive healthy readings | Yes |
| Recovery event only, no healthy metrics | No ("not confirmed yet") |
| Log text that merely *looks* like recovery (no `event` field) | No |
| One healthy reading, then another error | No |
| Another service recovered | No |

"Healthy" means below the *recovery ceilings* (`METRIC_*_OK`), which are lower than the incident thresholds. A service that hovers between
the two is neither flagged nor treated as recovered.

Defaults: latency ≥ 1000 ms, error rate ≥ 5 %, CPU ≥ 90 %, memory ≥ 90 % are unhealthy; latency < 500 ms, error rate < 2 %, CPU < 80 %,
memory < 85 % are healthy. Change them in `.env` (see `.env.example`).

## Supported metric shapes

* Single metric: `metric_name,value` (for example `latency_p95_ms,1800`).
* Multi-column rows (one evidence item per row): `latency_ms`, `error_rate` (fraction; values above 1 are read as percent),
  `cpu_percent`, `memory_percent`, `connection_percent`, with common aliases.
* Textual health: `status` / `health` = `HEALTHY` or `DEGRADED` (from a health URL).

## Supported log shapes

JSON lines (`{"timestamp": ..., "level": ..., "service": ..., "event": ..., "message": ...}`), `ts LEVEL message key=value`,
logfmt (`timestamp=... level=... event=...`), Python logging (`ts - name - LEVEL - message`) and CSV. Timestamps without a timezone are treated as UTC.

## Four separate ways to get data in

| Mode | Works on your PC | Works on Streamlit Cloud | Notes |
|---|---|---|---|
| **Local files** (log file, metrics CSV) | Yes | **No** | The app must run on the same machine as the files. Files are read incrementally (only new lines; rotation handled). |
| **Service health URL** (remote) | Yes | **Yes** | The app calls your service's JSON health/metrics URL. The service must be reachable from the internet (for example a tunnel or a hosted API). |
| **GitHub** | Yes | **Yes** | Polls commits, issues and deployments every 5 minutes; handles rate limits and token errors; deduplicated. |
| **Webhook receiver** | Yes | **No** | Needs `MONITOR_WEBHOOK_SECRET` and an open inbound port, which Streamlit Cloud does not expose. |
| **Manual upload** | Yes | Yes | Incidents page, any time. |

Streamlit Community Cloud also hibernates apps and has non-durable storage; use it for demonstrations, not for continuous monitoring.

## Gemini investigation

* One Gemini call per investigation, cached by (evidence packet, prompt version, model).
* The request uses JSON mode and validates the answer locally. (Earlier versions sent the Pydantic model as `response_schema`;
  the SDK rejects that schema locally, so no request was ever made and every investigation silently fell back.)
* If Gemini cannot be used, the stored result is labelled `deterministic_fallback` with the reason, and the UI says "NOT an AI result".
* The prompt contains Python-computed service-health facts and tells the model not to assume a database or other dependency the evidence does not show.
