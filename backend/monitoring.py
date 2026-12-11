from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import random
import ssl
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from uuid import uuid4

import csv
import io
from urllib.parse import urlparse

from backend.config import cached_config_value, config_value
from backend.database import Database
from backend.health import (RecoveryPolicy, assess_recovery, classify, event_name, event_ts, is_error_log,
                            is_failure_marker, is_recovery_event)
from backend.ingestion import parse_log_upload, parse_structured_upload
from backend.metrics import assess_metadata, describe_breaches
from backend.schemas import EvidenceInput, EvidenceType, IncidentInput, Severity
from backend.timestamps import parse_timestamp
from backend.normalization import redact_secrets

logger = logging.getLogger("incident_investigator.monitoring")

def _open_url(request: urllib.request.Request, timeout: float):
    """urlopen that survives a missing intermediate certificate in the operating system's store.

    Certificate verification is NEVER turned off. If the first attempt fails because the system store cannot
    verify the chain (seen on some Windows machines and networks that inspect HTTPS), it is retried once with the
    certifi CA bundle that ships with Python packages such as requests.
    """
    try:
        return urllib.request.urlopen(request, timeout=timeout)
    except urllib.error.URLError as exc:
        if not isinstance(exc.reason, ssl.SSLCertVerificationError):
            raise
        try:
            import certifi
        except ImportError:
            raise exc
        context = ssl.create_default_context(cafile=certifi.where())
        return urllib.request.urlopen(request, timeout=timeout, context=context)


def _network_message(service: str, exc: urllib.error.URLError) -> str:
    reason = exc.reason
    if isinstance(reason, ssl.SSLCertVerificationError):
        return (f"Could not reach {service}: a security certificate problem blocked the connection. A firewall, antivirus "
                "or network proxy may be inspecting HTTPS traffic.")
    return f"Could not reach {service} ({reason}); check the network connection"


TAIL_SUFFIXES = {".log", ".txt", ".csv", ".jsonl", ".ndjson"}
MAX_CHUNK_BYTES = 1_048_576      # read at most 1 MB of new data per source per cycle
BACKFILL_BYTES = 262_144         # on first connection, only look at the last 256 KB of an existing file
STATEFUL_KINDS = {"log_file", "metrics_file", "http_json"}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _safe_metadata(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _safe_metadata(v) for k, v in value.items()
                if not any(secret in str(k).casefold() for secret in ("token", "password", "secret", "api_key", "authorization"))}
    if isinstance(value, list):
        return [_safe_metadata(item) for item in value[:100]]
    if isinstance(value, str):
        return redact_secrets(value)[:4000]
    return value


def _event(kind: str, service: str, timestamp: datetime, content: str, source: str,
           metadata: dict[str, Any] | None = None, synthetic: bool = False) -> dict[str, Any]:
    return {"type": kind, "service": service or "unknown", "timestamp": timestamp.isoformat(),
            "content": redact_secrets(str(content))[:12000], "source": source[:400],
            "metadata": {**(_safe_metadata(metadata or {})), **({"synthetic_demo": True} if synthetic else {})}}


class MonitoringService:
    """In-process worker: GitHub, appended local files, remote HTTP health/metrics endpoints, webhooks, demo events.

    Lifecycle: abnormal signals open an incident; verified recovery resolves it; a later failure opens a new one.
    """

    def __init__(self, db: Database, interval_seconds: int = 15):
        self.db = db
        self.interval = max(10, interval_seconds)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._webhook_server: ThreadingHTTPServer | None = None
        self._background: list[threading.Thread] = []
        self._investigating: set[str] = set()
        self._webhook_thread: threading.Thread | None = None
        self.last_cycle: str | None = None
        self.last_error: str | None = None
        self._lock = threading.RLock()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="incident-monitor", daemon=True)
        self._thread.start()
        self._start_webhook_if_configured()
        logger.info("Monitoring worker started interval=%ss", self.interval)

    def stop(self) -> None:
        self._stop.set()
        if self._webhook_server:
            self._webhook_server.shutdown()
            self._webhook_server.server_close()
            self._webhook_server = None

    def status(self) -> dict[str, Any]:
        return {"running": bool(self._thread and self._thread.is_alive()),
                "last_cycle": self.last_cycle, "last_error": self.last_error,
                "sources": self.db.list_monitor_sources()}

    def poll_once(self) -> int:
        added: list[dict[str, Any]] = []
        with self._lock:
            for source in self.db.list_monitor_sources(enabled_only=True):
                try:
                    if source["kind"] == "github" and source.get("last_checked"):
                        last = parse_timestamp(source["last_checked"])
                        if last and (utcnow() - last).total_seconds() < 300:
                            continue
                    events = self._poll_source(source)
                    count = 0
                    for event in events:
                        if self.db.add_monitor_event(source["id"], event):
                            added.append(event)
                            count += 1
                    update: dict[str, Any] = {"status": "Connected", "last_error": "", "last_checked": utcnow().isoformat()}
                    if source["kind"] in STATEFUL_KINDS:
                        update["config"] = source["config"]  # read offsets are saved only after events were stored
                    self.db.update_monitor_source(source["id"], **update)
                    logger.info("Monitoring source polled source=%s new_events=%d", source["name"], count)
                except Exception as exc:
                    self.db.update_monitor_source(source["id"], status="Needs attention", last_error=str(exc)[:500], last_checked=utcnow().isoformat())
                    logger.exception("Monitoring source failed name=%s", source["name"])
            if added:
                self._process_events(added)
            else:
                # Nothing new, but recovery may now be provable from events stored earlier.
                self._check_recoveries()
            self.last_cycle = utcnow().isoformat()
            self.last_error = None
        return len(added)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception as exc:
                self.last_error = str(exc)[:500]
                logger.exception("Monitoring cycle failed")
            self._stop.wait(self.interval)

    def _poll_source(self, source: dict[str, Any]) -> list[dict[str, Any]]:
        cfg = source["config"]
        kind = source["kind"]
        if kind == "github":
            return self._poll_github(source, cfg)
        if kind == "log_file":
            return self._poll_file(source, cfg, EvidenceType.LOG)
        if kind == "metrics_file":
            return self._poll_file(source, cfg, EvidenceType.METRIC)
        if kind == "http_json":
            return self._poll_http_json(source, cfg)
        if kind == "demo":
            return self._demo_events(source, cfg)
        raise ValueError("Unknown monitoring source type")

    def _github_json(self, repo: str, endpoint: str, token: str = "") -> Any:
        if "/" not in repo or len(repo.split("/")) != 2:
            raise ValueError("Repository must use owner/name format")
        owner, name = repo.split("/", 1)
        url = f"https://api.github.com/repos/{owner}/{name}/{endpoint}"
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "AI-Incident-Investigator/2.0"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(url, headers=headers)
        try:
            with _open_url(request, 12) as response:
                return json.loads(response.read(2_000_000))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise ValueError("Repository or requested resource was not found") from exc
            if exc.code == 401:
                raise ValueError("GitHub rejected the access token; check or replace it") from exc
            if exc.code in (403, 429):
                raise ValueError("GitHub rate limit reached; connect a token or wait before retrying") from exc
            raise ValueError(f"GitHub returned HTTP {exc.code}") from exc
        except urllib.error.URLError as exc:
            raise ValueError(_network_message("GitHub", exc)) from exc

    def _poll_github(self, source: dict[str, Any], cfg: dict[str, Any]) -> list[dict[str, Any]]:
        repo, service = cfg["repo"], cfg.get("service", "unknown")
        token = cfg.get("token", "") or os.getenv("GITHUB_TOKEN", "").strip()
        now = utcnow()
        events: list[dict[str, Any]] = []
        for commit in self._github_json(repo, "commits?per_page=10", token):
            commit_data = commit.get("commit", {})
            stamp = parse_timestamp(commit_data.get("author", {}).get("date") or commit_data.get("committer", {}).get("date")) or now
            sha = commit.get("sha", "")
            msg = commit_data.get("message", "").splitlines()[0][:300]
            events.append(_event("COMMIT", service, stamp, f"Commit {sha[:12]}: {msg}", f"GitHub · {repo}",
                                 {"sha": sha, "author": commit_data.get("author", {}).get("name", ""), "repository": repo}))
        for issue in self._github_json(repo, "issues?state=all&per_page=10", token):
            if "pull_request" in issue:
                continue
            stamp = parse_timestamp(issue.get("updated_at") or issue.get("created_at")) or now
            events.append(_event("ISSUE", service, stamp, f"Issue #{issue.get('number')}: {issue.get('title','')}\n{issue.get('body') or ''}"[:4000],
                                 f"GitHub · {repo}", {"issue_id": issue.get("number"), "status": issue.get("state"), "labels": [x.get("name") for x in issue.get("labels", [])], "repository": repo}))
        deployments = self._github_json(repo, "deployments?per_page=5", token)
        for index, deployment in enumerate(deployments):
            stamp = parse_timestamp(deployment.get("created_at")) or now
            sha = str(deployment.get("sha", "")); state = "created"
            if index == 0:
                statuses = self._github_json(repo, f"deployments/{deployment.get('id')}/statuses?per_page=1", token)
                if statuses: state = str(statuses[0].get("state", "created"))
            events.append(_event("DEPLOYMENT", service, stamp,
                                 f"GitHub deployment {deployment.get('id')} {state} for {deployment.get('environment','unknown')} at {sha[:12]}",
                                 f"GitHub · {repo}", {"deployment_id": deployment.get("id"), "environment": deployment.get("environment"), "sha": sha, "status": state, "repository": repo}))
        return events

    def _poll_file(self, source: dict[str, Any], cfg: dict[str, Any], kind: EvidenceType) -> list[dict[str, Any]]:
        path = Path(cfg["path"]).expanduser()
        if not path.is_file():
            raise FileNotFoundError(f"Configured file does not exist: {path}")
        service = cfg.get("service", "unknown")
        if path.suffix.lower() in TAIL_SUFFIXES:
            data = self._read_new_bytes(path, cfg)  # only bytes added since the last poll
            if not data.strip():
                return []
        else:  # formats that cannot be tailed (for example a single JSON document) are re-read whole, as before
            if path.stat().st_size > 20 * 1024 * 1024:
                raise ValueError("Watched file exceeds the 20 MB safety limit")
            data = path.read_bytes()
        if kind == EvidenceType.LOG:
            items, _, _ = parse_log_upload(path.name, data, "MONITOR", 20 * 1024 * 1024)
        else:
            items, _ = parse_structured_upload(path.name, data, "MONITOR", kind, 20 * 1024 * 1024)
        return [_event(item.type.value, service if service != "unknown" else str(item.metadata.get("service") or "unknown"),
                       item.timestamp or utcnow(), item.content, f"File · {path.name}", item.metadata) for item in items]

    @staticmethod
    def _tail_is_complete(tail: bytes, suffix: str, header: bytes) -> bool:
        """Is an unterminated final line safe to ingest now (not half-written)?"""
        text = tail.decode("utf-8", errors="replace").strip()
        if not text:
            return False
        if suffix == ".csv":
            try:
                cols = len(next(csv.reader([header.decode("utf-8", errors="replace").strip()])))
                return len(next(csv.reader([text]))) == cols
            except (StopIteration, csv.Error):
                return False
        if text.startswith("{"):
            try:
                json.loads(text)
                return True
            except ValueError:
                return False
        import re
        return bool(re.match(r"^\[?\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", text)) and len(text) > 20

    def _read_new_bytes(self, path: Path, cfg: dict[str, Any]) -> bytes:
        """Return complete new lines since the stored offset and advance the offset in `cfg`.

        First connection reads only the last BACKFILL_BYTES. A shrunken or replaced file (rotation) restarts at 0.
        For CSV the header row is prepended when the read does not start at the top of the file.
        """
        import hashlib

        suffix = path.suffix.lower()
        size = path.stat().st_size
        with path.open("rb") as fh:
            header = fh.readline() if suffix == ".csv" else b""
            offset = cfg.get("offset")
            if offset is not None:
                head_len = int(cfg.get("head_len", 0))
                fh.seek(0)
                head_now = hashlib.sha1(fh.read(head_len)).hexdigest() if head_len else ""
                if size < int(offset) or head_now != cfg.get("head", ""):
                    offset = None  # rotated, truncated or replaced: start over (duplicates are filtered by fingerprint)
            if offset is None:
                start = max(0, size - BACKFILL_BYTES)
                if start > 0:
                    fh.seek(start)
                    fh.readline()  # drop the partial first line
                    start = fh.tell()
            else:
                start = int(offset)
            fh.seek(start)
            data = fh.read(min(max(size - start, 0), MAX_CHUNK_BYTES))
            at_eof = start + len(data) >= size
            if data and not data.endswith(b"\n"):
                cut = data.rfind(b"\n")
                tail = data[cut + 1:]
                if at_eof and self._tail_is_complete(tail, suffix, header):
                    pass  # final line has no newline yet but is whole
                elif cut == -1:
                    data = b"" if at_eof else data  # a single line longer than one chunk is consumed to avoid stalling
                else:
                    data = data[: cut + 1]
            new_offset = start + len(data)
            head_len = min(new_offset, 128)
            fh.seek(0)
            cfg["offset"] = new_offset
            cfg["head_len"] = head_len
            cfg["head"] = hashlib.sha1(fh.read(head_len)).hexdigest() if head_len else ""
        if suffix == ".csv" and start > 0 and data:
            data = header + data
        return data

    def _poll_http_json(self, source: dict[str, Any], cfg: dict[str, Any]) -> list[dict[str, Any]]:
        """Remote monitoring: poll a service's JSON health/metrics endpoint (works from a cloud deployment).

        Emits an event only when the reading changed (or every 5 minutes as a heartbeat) so a healthy service does not
        fill the database. Expected JSON: a status such as {"status": "HEALTHY"} and/or metric fields such as latency_ms.
        """
        url = str(cfg.get("url", "")).strip()
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("Endpoint must be a full http:// or https:// URL")
        headers = {"Accept": "application/json", "User-Agent": "AI-Incident-Investigator/2.0"}
        if cfg.get("token"):
            headers["Authorization"] = f"Bearer {cfg['token']}"
        try:
            with _open_url(urllib.request.Request(url, headers=headers), 10) as response:
                payload = json.loads(response.read(1_000_000))
        except urllib.error.HTTPError as exc:
            raise ValueError(f"The endpoint answered HTTP {exc.code}") from exc
        except urllib.error.URLError as exc:
            raise ValueError(_network_message("the endpoint", exc)) from exc
        except (TimeoutError, OSError) as exc:
            raise ValueError("Could not reach the endpoint; check the URL and that the service is running") from exc
        except json.JSONDecodeError as exc:
            raise ValueError("The endpoint did not return JSON") from exc
        if not isinstance(payload, dict):
            raise ValueError("The endpoint must return a JSON object")
        meta = {str(k): v for k, v in payload.items() if isinstance(v, (int, float, str, bool))}
        assessment = assess_metadata(meta)
        if not assessment.known:
            raise ValueError("The endpoint returned no recognizable health status or metrics")
        service = cfg.get("service") or str(payload.get("service") or "unknown")
        signature = json.dumps({"h": assessment.health_label, "s": {k: round(v, 3) for k, v in assessment.samples.items()}}, sort_keys=True)
        now = utcnow()
        last_emit = parse_timestamp(cfg.get("last_emit"))
        state = assessment.health_label or ("UNHEALTHY" if assessment.severe else "HEALTHY" if assessment.healthy else "WATCH")
        if state == "HEALTHY" and cfg.get("last_state") in {"UNHEALTHY", "WATCH"}:
            cfg["confirm_left"] = 2  # after a problem, record the next healthy readings too so recovery can be corroborated
        confirming = int(cfg.get("confirm_left", 0)) > 0 and state == "HEALTHY"
        unchanged = signature == cfg.get("last_signature") and last_emit and (now - last_emit).total_seconds() < 300
        cfg["last_state"] = state
        if unchanged and not confirming:
            return []
        if confirming and unchanged:
            cfg["confirm_left"] = int(cfg["confirm_left"]) - 1
        cfg["last_signature"], cfg["last_emit"] = signature, now.isoformat()
        detail = describe_breaches(assessment.breaches) if assessment.breaches else "within limits"
        content = f"Health check {parsed.netloc}{parsed.path}: {state} ({detail})"
        stamp = parse_timestamp(payload.get("timestamp")) or now
        return [_event("METRIC", service, stamp, content, f"HTTP · {parsed.netloc}{parsed.path}",
                       {**meta, "source_kind": "http_json", "health": state.lower()})]

    def _demo_events(self, source: dict[str, Any], cfg: dict[str, Any]) -> list[dict[str, Any]]:
        service = cfg.get("service", "checkout-api")
        now = utcnow().replace(microsecond=0)
        cycle = int(now.timestamp() // max(self.interval * 4, 60))
        if cfg.get("last_cycle") == cycle:
            return []
        cfg["last_cycle"] = cycle
        self.db.update_monitor_source(source["id"], config=cfg)
        # A deterministic synthetic burst makes automatic detection repeatable.
        events = [
            _event("DEPLOYMENT", service, now - timedelta(minutes=3), "DEMO DATA: release v4.2.1 completed shortly before latency increase", "Demo deployment feed", {"version": "v4.2.1", "status": "success"}, True),
            _event("COMMIT", service, now - timedelta(minutes=4), "DEMO DATA: query optimization changed checkout query plan", "Demo Git feed", {"sha": "demo-a81c04f2"}, True),
            _event("LOG", service, now - timedelta(seconds=25), "DEMO DATA: ERROR POST /checkout returned 504; database query timeout", "Demo application logs", {"level": "ERROR", "status_code": 504, "endpoint": "/checkout", "error_type": "QueryTimeout"}, True),
            _event("LOG", service, now - timedelta(seconds=18), "DEMO DATA: ERROR connection pool exhausted for checkout database", "Demo application logs", {"level": "ERROR", "status_code": 503, "endpoint": "/checkout", "error_type": "PoolExhausted"}, True),
            _event("LOG", service, now - timedelta(seconds=10), "DEMO DATA: ERROR checkout request exceeded 30 second timeout", "Demo application logs", {"level": "ERROR", "status_code": 504, "endpoint": "/checkout", "error_type": "RequestTimeout"}, True),
            _event("METRIC", service, now, "DEMO DATA: p95 latency reached 2450 ms; normal baseline approximately 210 ms", "Demo metrics", {"metric_name": "latency_p95_ms", "value": 2450}, True),
        ]
        return events

    # ------------------------------------------------------------------ incident lifecycle
    @staticmethod
    def _max_event_age() -> timedelta:
        try:
            return timedelta(minutes=max(1, int(cached_config_value("MONITOR_MAX_EVENT_AGE_MINUTES", "30"))))
        except ValueError:
            return timedelta(minutes=30)

    def _service_boundary(self, service: str) -> datetime | None:
        """Telemetry at or before this time belongs to an already-resolved incident and cannot open a new one."""
        last = self.db.latest_resolved_incident(service)
        return parse_timestamp(last["resolved_at"]) if last else None

    def _actionable(self, event: dict[str, Any], now: datetime, boundary: datetime | None) -> bool:
        ts = parse_timestamp(event.get("timestamp")) or now
        if boundary and ts <= boundary:
            return False
        return (now - ts) <= self._max_event_age()  # old history replayed from a file must not open incidents

    def wait_for_background(self, timeout: float = 30.0) -> None:
        """Wait for investigations started in the background (used by tests and shutdown)."""
        deadline = time.monotonic() + timeout
        for thread in list(self._background):
            thread.join(max(0.0, deadline - time.monotonic()))
        self._background = [t for t in self._background if t.is_alive()]

    def _investigate_incident(self, incident: dict[str, Any]) -> None:
        incident_id = incident["id"]
        try:
            from backend.investigation import run_investigation
            run_investigation(self.db, incident, self.db.list_evidence(incident_id), use_ai=True, gemini_retries=1)
        except Exception:
            logger.exception("Automatic investigation failed incident=%s", incident_id)
        finally:
            self._investigating.discard(incident_id)

    def _process_events(self, events: list[dict[str, Any]], background_investigations: bool = False) -> None:
        with self._lock:
            by_service: dict[str, list[dict[str, Any]]] = {}
            for event in events:
                by_service.setdefault(event.get("service", "unknown"), []).append(event)
            for service, batch in by_service.items():
                try:
                    self._process_service(service, batch, background_investigations)
                except Exception:
                    logger.exception("Event processing failed service=%s", service)
            self._check_recoveries(set(by_service))

    def _process_service(self, service: str, batch: list[dict[str, Any]], background: bool = False) -> None:
        now = utcnow()
        boundary = self._service_boundary(service)
        open_incident = self.db.find_open_incident_for_service(service)
        window_start = (now - timedelta(minutes=5)).isoformat()
        signal_window = self.db.monitor_events_since(service, window_start, limit=2000)
        error_logs = [e for e in signal_window if is_error_log(e) and self._actionable(e, now, boundary)]
        severe_metric = [e for e in batch if e["type"] == "METRIC" and self._metric_is_severe(e) and self._actionable(e, now, boundary)]
        failed_deploy = [e for e in batch if e["type"] == "DEPLOYMENT" and self._actionable(e, now, boundary)
                         and any(x in e["content"].casefold() for x in ("failure", "failed", "error"))]
        should_create = len(error_logs) >= 3 or bool(severe_metric) or bool(failed_deploy)
        if not open_incident and should_create:
            abnormal = error_logs + severe_metric + failed_deploy
            start = min((parse_timestamp(e.get("timestamp")) or now for e in abnormal), default=now)
            synthetic = any(e.get("metadata", {}).get("synthetic_demo") for e in batch)
            findings = []
            if error_logs:
                findings.append(f"{len(error_logs)} error log entr{'y' if len(error_logs) == 1 else 'ies'}")
            for e in severe_metric[:1]:
                a = assess_metadata(e.get("metadata", {}))
                findings.append("unhealthy measurements: " + describe_breaches(a.breaches) if a.breaches else "a severe metric reading")
            if failed_deploy:
                findings.append("a failed deployment")
            title = f"{service} service degradation detected"
            description = ("Automatically detected from incoming service signals (" + "; ".join(findings) + "). "
                           + ("DEMO DATA — synthetic events." if synthetic else "Review the attached evidence before taking action."))
            payload = IncidentInput(title=title, description=description,
                severity=Severity.CRITICAL if len(error_logs) >= 5 else Severity.HIGH,
                service=service, started_at=start, status="OPEN")
            incident_id = f"INC-{utcnow().strftime('%y%m%d')}-{uuid4().hex[:6].upper()}"
            open_incident = self.db.create_incident(payload, incident_id)
            logger.warning("Incident automatically detected id=%s service=%s", incident_id, service)
        if open_incident:
            new_evidence = self._attach_events(open_incident, boundary)
            # Investigate on detection and refresh after a meaningful evidence batch, with a cooldown.
            latest = self.db.latest_investigation(open_incident["id"])
            due = latest is None or (self.db.new_evidence_since_investigation(open_incident["id"]) >= 3
                and (utcnow() - (parse_timestamp(latest["created_at"]) or utcnow())).total_seconds() >= 300)
            if new_evidence and due and (should_create or latest is not None) and open_incident["id"] not in self._investigating:
                self._investigating.add(open_incident["id"])
                if background:
                    # Webhook senders wait for our HTTP answer (typically ~10 s); a Gemini call can take much longer.
                    thread = threading.Thread(target=self._investigate_incident, args=(open_incident,), daemon=True)
                    self._background.append(thread)
                    thread.start()
                else:
                    self._investigate_incident(open_incident)

    def _attach_events(self, incident: dict[str, Any], boundary: datetime | None = None) -> int:
        """Attach the service's relevant events to the incident (idempotent). Returns the number of NEW evidence rows."""
        service = incident["service"]
        incident_start = parse_timestamp(incident.get("started_at")) or utcnow()
        since = (incident_start - timedelta(hours=2)).isoformat()
        events = self.db.monitor_events_since(service, since, limit=3000)
        if boundary is None:
            boundary = self._service_boundary(service)
        new_evidence = 0
        for event in self._select_incident_events(events, boundary):
            try:
                payload = EvidenceInput(incident_id=incident["id"], type=EvidenceType(event["type"]),
                    source=event.get("source") or f"Monitoring · {event.get('source_id', 'service feed')}", timestamp=parse_timestamp(event.get("timestamp")),
                    content=event["content"], metadata=event.get("metadata", {}))
                new_evidence += int(self.db.add_evidence(payload)[1])
            except Exception:
                logger.exception("Could not attach incoming event to incident=%s", incident["id"])
        return new_evidence

    def _select_incident_events(self, events: list[dict[str, Any]], boundary: datetime | None) -> list[dict[str, Any]]:
        """Keep the evidence that explains the incident; drop routine noise (healthy INFO logs, repeated healthy samples)."""
        kept: list[dict[str, Any]] = []
        breaching: list[dict[str, Any]] = []
        healthy: list[tuple[datetime, dict[str, Any]]] = []
        signals = [s for e in events if (s := classify(e))]
        bad_times = [s.ts for s in signals if s.kind == "bad"]
        first_bad, last_bad = (min(bad_times), max(bad_times)) if bad_times else (None, None)
        for event in events:
            kind = event["type"]
            ts = event_ts(event)
            if kind in ("DEPLOYMENT", "COMMIT", "ISSUE", "PREVIOUS_INCIDENT"):
                kept.append(event)
                continue
            if boundary and ts and ts <= boundary:
                continue  # belongs to an earlier, resolved incident
            meta = event.get("metadata", {})
            if kind == "LOG":
                level = str(meta.get("level") or "").upper()
                try:
                    status = int(float(meta.get("status_code")))
                except (TypeError, ValueError):
                    status = 0
                if (is_error_log(event) or is_failure_marker(event) or is_recovery_event(event) or event_name(event)
                        or level in {"WARN", "WARNING"} or status >= 400):
                    kept.append(event)
            elif kind == "METRIC":
                signal = classify(event)
                if signal is None:
                    kept.append(event)
                elif signal.kind == "bad":
                    breaching.append(event)
                elif signal.kind == "healthy":
                    healthy.append((signal.ts, event))
        healthy.sort(key=lambda p: p[0])
        chosen_healthy: list[dict[str, Any]] = []
        if last_bad is not None:
            before = [e for t, e in healthy if first_bad and t < first_bad]
            after = [e for t, e in healthy if t > last_bad]
            chosen_healthy = before[-1:] + after[:2] + after[-1:]
        else:
            chosen_healthy = [e for _, e in healthy][-3:]
        breaching.sort(key=lambda e: event_ts(e) or utcnow())
        breaching = breaching[:5] + breaching[5:][-20:] if len(breaching) > 25 else breaching
        merged = {id(e): e for e in kept + breaching + chosen_healthy}
        return sorted(merged.values(), key=lambda e: event_ts(e) or utcnow())

    def _check_recoveries(self, services: set[str] | None = None) -> None:
        """Resolve open incidents whose service has verifiably recovered. Independent of any AI review."""
        policy = RecoveryPolicy.from_env()
        for incident in self.db.list_open_incidents():
            service = incident["service"]
            if services is not None and service not in services:
                continue
            try:
                events = self.db.monitor_events_since(service, incident["started_at"], limit=5000)
                decision = assess_recovery(events, incident, policy)
                if not decision.recovered:
                    continue
                self._attach_events(incident)  # store the recovery proof before closing
                if self.db.resolve_incident(incident["id"], decision.reason, "auto", decision.recovered_at):
                    logger.warning("Incident automatically resolved id=%s service=%s recovered_at=%s",
                                   incident["id"], service, decision.recovered_at)
            except Exception:
                logger.exception("Recovery check failed incident=%s", incident["id"])

    @staticmethod
    def _metric_is_severe(event: dict[str, Any]) -> bool:
        """True when a metric reading breaches a threshold (single-metric rows and multi-column rows)."""
        meta = event.get("metadata", {})
        assessment = assess_metadata(meta)
        if assessment.known:
            return assessment.severe
        try:
            float(meta.get("value"))
            return False  # a numeric metric we have no threshold for
        except (TypeError, ValueError):
            return any(x in event.get("content", "").casefold() for x in ("critical", "above threshold", "anomaly"))

    def _service_for_repo(self, repo: str) -> str:
        """Map a GitHub repository to the service configured for it, so webhook events attach to the right incident."""
        for source in self.db.list_monitor_sources():
            if source["kind"] == "github" and str(source["config"].get("repo", "")).lower() == repo.lower():
                return str(source["config"].get("service") or repo)
        return repo

    def _start_webhook_if_configured(self) -> None:
        secret = os.getenv("MONITOR_WEBHOOK_SECRET", "").strip()
        if not secret or self._webhook_server:
            return
        host = os.getenv("MONITOR_WEBHOOK_HOST", "0.0.0.0")
        port = int(os.getenv("MONITOR_WEBHOOK_PORT", "8765"))
        service = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                if self.path != "/events":
                    self.send_error(404); return
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 1_000_000:
                    self.send_error(413); return
                raw = self.rfile.read(length)
                signature = self.headers.get("X-Signature-256", "") or self.headers.get("X-Hub-Signature-256", "")
                expected = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
                if not hmac.compare_digest(signature, expected):
                    self.send_error(401); return
                try:
                    payload = json.loads(raw)
                    github_event = self.headers.get("X-GitHub-Event", "")
                    records = payload if isinstance(payload, list) else payload.get("events", [payload])
                    events = []
                    if github_event and isinstance(payload, dict):
                        now = utcnow(); repo_full = payload.get("repository", {}).get("full_name", "GitHub"); repo_name = service._service_for_repo(repo_full)
                        if github_event == "push":
                            for commit in payload.get("commits", [])[:100]:
                                events.append(_event("COMMIT", repo_name, parse_timestamp(commit.get("timestamp")) or now,
                                    f"Commit {commit.get('id','')[:12]}: {commit.get('message','')}", f"GitHub webhook · {repo_full}",
                                    {"sha": commit.get("id"), "author": commit.get("author", {}).get("name"), "changed_files": commit.get("modified", []) + commit.get("added", []) + commit.get("removed", [])}))
                        elif github_event == "issues":
                            issue = payload.get("issue", {})
                            events.append(_event("ISSUE", repo_name, parse_timestamp(issue.get("updated_at")) or now,
                                f"Issue #{issue.get('number')}: {issue.get('title','')}\n{issue.get('body') or ''}", f"GitHub webhook · {repo_full}",
                                {"issue_id": issue.get("number"), "status": issue.get("state"), "action": payload.get("action")}))
                        elif github_event in {"deployment", "deployment_status"}:
                            deployment = payload.get("deployment", {}); state = payload.get("deployment_status", {}).get("state", payload.get("action", "created"))
                            events.append(_event("DEPLOYMENT", repo_name, parse_timestamp(deployment.get("created_at")) or now,
                                f"GitHub deployment {deployment.get('id')} {state} in {deployment.get('environment','unknown')}", f"GitHub webhook · {repo_full}",
                                {"deployment_id": deployment.get("id"), "environment": deployment.get("environment"), "status": state, "sha": deployment.get("sha")}))
                    else:
                        for row in records[:500]:
                            if not isinstance(row, dict): continue
                            kind = str(row.get("type", "LOG")).upper()
                            if kind not in {x.value for x in EvidenceType}: continue
                            events.append(_event(kind, str(row.get("service", "unknown")),
                                parse_timestamp(row.get("timestamp")) or utcnow(),
                                str(row.get("content") or row.get("message") or json.dumps(row))[:12000],
                                str(row.get("source", "webhook")), row.get("metadata") if isinstance(row.get("metadata"), dict) else {}))
                    created = []
                    for event in events:
                        if service.db.add_monitor_event("webhook", event): created.append(event)
                    if created: service._process_events(created, background_investigations=True)
                    self.send_response(202); self.send_header("Content-Type", "application/json"); self.end_headers()
                    self.wfile.write(json.dumps({"accepted": len(created)}).encode())
                except Exception:
                    self.send_error(400)
            def log_message(self, fmt, *args):
                logger.info("Webhook %s", fmt % args)

        try:
            self._webhook_server = ThreadingHTTPServer((host, port), Handler)
            self._webhook_thread = threading.Thread(target=self._webhook_server.serve_forever, daemon=True)
            self._webhook_thread.start()
            logger.info("Authenticated monitoring webhook listening on %s:%s", host, port)
        except OSError as exc:
            self.last_error = f"Webhook listener unavailable: {exc}"
            logger.warning(self.last_error)