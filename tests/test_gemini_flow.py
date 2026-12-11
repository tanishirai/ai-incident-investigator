"""Gemini investigation: real evidence in the prompt, honest fallback labelling, and the SDK-schema regression."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from backend.gemini import GeminiUnavailable, _parse_json_response, analyze_with_gemini, classify_error
from backend.investigation import run_investigation
from backend.schemas import Hypothesis, InvestigationResult


def _failed_incident(rig):
    rig.shop.fail()
    rig.monitor.poll_once()
    incident = rig.db.list_incidents()[0]
    return incident, rig.db.list_evidence(incident["id"])


def _enable_gemini(monkeypatch):
    monkeypatch.setattr("backend.investigation.settings",
                        SimpleNamespace(gemini_api_key="test-key", gemini_model="gemini-3.8-flash", max_packet_chars=18000))


def test_gemini_prompt_contains_the_actual_incident_evidence(rig, monkeypatch):
    incident, evidence = _failed_incident(rig)
    _enable_gemini(monkeypatch)
    seen = {}

    def fake(api_key, model, system, prompt, retries=2):
        seen.update(prompt=prompt, system=system, model=model)
        first = evidence[0]["id"]
        return InvestigationResult(
            investigation_summary="Checkout errors and unhealthy metrics were observed; the cause is not shown by the evidence.",
            hypotheses=[Hypothesis(title="Checkout dependency failing", description="Errors say the payment backend is unavailable.",
                                   confidence=0.4, evidence_ids=[first])],
        ), {"input_tokens": 120, "output_tokens": 40}

    monkeypatch.setattr("backend.investigation.analyze_with_gemini", fake)
    _, result = run_investigation(rig.db, incident, evidence, use_ai=True)
    prompt = seen["prompt"]
    assert "payment backend unavailable" in prompt and "latency_ms=1850" in prompt
    assert all(e["id"] in prompt for e in evidence[:3])
    assert "SERVICE HEALTH FACTS" in prompt and "UNVERIFIED KEYWORD HINTS" in prompt
    assert "never assume that a service has a database" in seen["system"].replace("\n", " ") or "never assume a service has a database" in seen["system"].replace("\n", " ")
    assert result.method == "gemini" and result.model == "gemini-3.8-flash" and not result.error_notice
    assert rig.db.latest_investigation(incident["id"])["method"] == "gemini"


def test_second_identical_investigation_uses_the_cache_not_gemini(rig, monkeypatch):
    incident, evidence = _failed_incident(rig)
    _enable_gemini(monkeypatch)
    calls = []

    def fake(api_key, model, system, prompt, retries=2):
        calls.append(1)
        return InvestigationResult(investigation_summary="Symptoms only.", hypotheses=[]), {"input_tokens": 1, "output_tokens": 1}

    monkeypatch.setattr("backend.investigation.analyze_with_gemini", fake)
    run_investigation(rig.db, incident, evidence, use_ai=True)
    _, second = run_investigation(rig.db, incident, evidence, use_ai=True)
    assert len(calls) == 1 and second.method == "gemini_cached"


@pytest.mark.parametrize("kind,message", [("rate_limit", "Gemini rate or quota limit was reached."),
                                          ("timeout", "Gemini did not respond before the request timed out."),
                                          ("auth", "Gemini rejected the API key or permissions."),
                                          ("bad_response", "Gemini returned text that was not valid JSON.")])
def test_gemini_failure_falls_back_and_is_labelled_honestly(rig, monkeypatch, kind, message):
    incident, evidence = _failed_incident(rig)
    _enable_gemini(monkeypatch)

    def failing(*args, **kwargs):
        raise GeminiUnavailable(message, kind)

    monkeypatch.setattr("backend.investigation.analyze_with_gemini", failing)
    _, result = run_investigation(rig.db, incident, evidence, use_ai=True)
    assert result.method == "deterministic_fallback" and not result.method.startswith("gemini")
    assert result.fallback_reason == message and result.error_notice == "AI investigation unavailable. Showing deterministic analysis."
    assert result.hypotheses is not None and result.investigation_summary  # still useful
    saved = rig.db.latest_investigation(incident["id"])
    assert saved["method"] == "deterministic_fallback" and saved["result"]["fallback_reason"] == message
    assert rig.db.get_incident(incident["id"])["status"] in {"OPEN", "INVESTIGATING"}  # app keeps working


def test_missing_key_is_reported_as_fallback_not_as_ai(rig):
    incident, evidence = _failed_incident(rig)
    _, result = run_investigation(rig.db, incident, evidence, use_ai=True)
    assert result.method == "deterministic_fallback" and "GEMINI_API_KEY" in result.fallback_reason


def test_investigation_finishing_after_recovery_does_not_reopen_the_incident(rig):
    incident, evidence = _failed_incident(rig)
    rig.shop.recover()
    rig.monitor.poll_once()
    assert rig.db.get_incident(incident["id"])["status"] == "RESOLVED"
    stale = dict(incident, status="OPEN")  # the copy an in-flight investigation was started with
    run_investigation(rig.db, stale, evidence, use_ai=True)
    assert rig.db.get_incident(incident["id"])["status"] == "RESOLVED"


# ------------------------------------------------------------------ SDK regression
def test_sdk_request_has_no_response_schema_and_parses_real_json(monkeypatch):
    """The original bug: passing response_schema=InvestigationResult made the SDK raise ValueError locally
    ("additionalProperties is only supported in ... Enterprise Agent Platform mode"), so Gemini was never called."""
    import google.genai as genai
    captured = {}

    class Models:
        def generate_content(self, model, contents, config):
            captured.update(model=model, config=config, contents=contents)
            payload = {"investigation_summary": "Errors and slow responses observed; cause unknown.",
                       "evidence_status": "INSUFFICIENT_EVIDENCE", "hypotheses": [
                           {"title": "Checkout dependency unavailable", "description": "Logs say the payment backend is unavailable.",
                            "confidence": 82, "evidence_ids": ["EVID-0001", "EVID-0001"], "severity_if_true": "high"}],
                       "unknowns": ["root cause"], "recommended_next_steps": ["check the payment backend"], "bogus_field": 1}
            return SimpleNamespace(text=json.dumps(payload), usage_metadata=SimpleNamespace(prompt_token_count=11, candidates_token_count=7))

    class FakeClient:
        def __init__(self, **kwargs):
            self.models = Models()

    monkeypatch.setattr(genai, "Client", FakeClient)
    result, usage = analyze_with_gemini("k", "gemini-3.8-flash", "sys", "prompt")
    assert captured["config"].response_schema is None and captured["config"].response_mime_type == "application/json"
    assert usage == {"input_tokens": 11, "output_tokens": 7}
    h = result.hypotheses[0]
    assert h.confidence == pytest.approx(0.82) and h.severity_if_true.value == "HIGH" and h.evidence_ids == ["EVID-0001"]
    assert result.evidence_status == "INSUFFICIENT_EVIDENCE"


@pytest.mark.parametrize("raw", ["", "not json", "[1,2]", '{"hypotheses": []}'])
def test_invalid_model_output_raises_a_clear_error(raw):
    with pytest.raises(GeminiUnavailable):
        _parse_json_response(raw)


def test_error_classification_is_specific_and_never_leaks_the_key():
    class E(Exception):
        def __init__(self, code, text):
            super().__init__(text); self.code = code

    assert classify_error(E(404, "models/x is not found"))[0] == "model_unavailable"
    assert classify_error(E(429, "RESOURCE_EXHAUSTED"))[:3:2] == ("rate_limit", True)
    assert classify_error(E(403, "denied"))[0] == "auth"
    assert classify_error(ValueError("additionalProperties is only supported"))[0] == "internal"
    kind, message, _ = classify_error(E(400, "bad request for key SECRET-123 here"), api_key="SECRET-123")
    assert "SECRET-123" not in message
