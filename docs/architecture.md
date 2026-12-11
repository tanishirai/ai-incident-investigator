# Architecture

The MVP remains a single Python application with SQLite. Streamlit is the user workspace; a daemon worker in the same process performs scheduled polling.

```text
GitHub REST polling ─┐
Local log/metric files ├─> source adapters ─> normalization + dedupe ─> monitor event store
Authenticated webhooks ┘                                                   |
                                                                           v
                                                          service/time-window detection
                                                                           |
                                                                           v
                                                            incident + linked evidence
                                                                           |
                                                                           v
                                                        deterministic timeline + baseline
                                                                           |
                                                                           v
                                                        compact evidence packet -> Gemini
                                                                           |
                                                                           v
                                                      grounded hypotheses + counter-signals
                                                                           |
                                                                           v
                                                               human review
```

## Runtime pieces

- `backend/monitoring.py`: source polling, demo event generation, event correlation, automatic incident creation, automatic investigation triggering and optional authenticated HTTP webhook listener.
- `backend/database.py`: short-lived SQLite connections; stores source configuration, incoming monitor events, incidents, evidence, investigations, cache and human reviews.
- `backend/ingestion.py`: parses log and structured file formats, redacts common secret patterns and produces normalized evidence.
- `backend/timeline.py`: chronological evidence timeline.
- `backend/baseline.py`: deterministic candidate cause scoring and evidence linking.
- `backend/prompts.py`, `backend/gemini.py`, `backend/investigation.py`: compact evidence packet, Gemini structured generation, Pydantic validation, cache, retries and deterministic fallback.
- `app.py`: user-facing overview, incident workspace, investigation, activity, timeline, connections and review.

## Detection policy

The current default detection rules are intentionally explicit and conservative:

1. Three or more error-like log events for the same service in a rolling five-minute window.
2. A metric event exceeding a simple threshold (latency >= 1000, error rate >= 0.05, CPU/memory >= 90, or connections >= 90; metric names are matched by substring).
3. A deployment event whose status text contains `failure`, `failed` or `error`.

An existing open/investigating incident for the same service receives subsequent evidence. New evidence can trigger a refreshed investigation after at least three new items and a five-minute cooldown. These defaults are demonstrator heuristics, not universal SRE alert thresholds.

## Webhook security

The receiver listens on `MONITOR_WEBHOOK_HOST:MONITOR_WEBHOOK_PORT` only when `MONITOR_WEBHOOK_SECRET` is configured. It limits request bodies to 1 MB and verifies HMAC-SHA256 using constant-time comparison. It accepts normalized event payloads and GitHub's `X-Hub-Signature-256` events. Deploy behind TLS and network controls; do not expose the bare development listener to untrusted traffic.

## Process model and limitations

The monitoring thread runs inside the Streamlit process. This avoids introducing a second framework or queue for the student MVP, but means polling stops when the app process stops or hibernates. Multiple replicas may duplicate polling. SQLite is single-instance local storage. A production system should move ingestion into a supervised always-on worker and use durable shared storage, authentication and tenant isolation.
