from __future__ import annotations

import json
import logging
import time
from typing import Any

from backend.schemas import InvestigationResult

logger = logging.getLogger("incident_investigator")

_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


class GeminiUnavailable(RuntimeError):
    """Raised when Gemini cannot produce a usable analysis. `kind` classifies why (safe to show to users)."""

    def __init__(self, message: str, kind: str = "other"):
        super().__init__(message)
        self.kind = kind


def _text(value: Any, limit: int) -> str:
    return " ".join(str(value or "").split())[:limit]


def _id_list(value: Any, limit: int = 20) -> list[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    seen: list[str] = []
    for item in value:
        text = str(item).strip()
        if text and text not in seen:
            seen.append(text[:80])
    return seen[:limit]


def _coerce_report(payload: dict[str, Any]) -> dict[str, Any]:
    """Make a model reply fit InvestigationResult without rejecting it for cosmetic problems.

    Unknown keys are dropped, over-long text is trimmed and confidence is clamped. The stored result still goes through
    full pydantic validation afterwards. Nothing is invented here: fields the model did not provide stay empty.
    """
    hypotheses = []
    for raw in (payload.get("hypotheses") or [])[:8]:
        if not isinstance(raw, dict):
            continue
        title, description = _text(raw.get("title"), 180), _text(raw.get("description"), 1900)
        if len(title) < 3 or len(description) < 5:
            continue
        try:
            confidence = float(raw.get("confidence", 0.0))
        except (TypeError, ValueError):
            confidence = 0.0
        if confidence > 1.0:
            confidence /= 100.0
        severity = str(raw.get("severity_if_true", "MEDIUM")).upper().strip()
        hypotheses.append({
            "title": title,
            "description": description,
            "confidence": max(0.0, min(1.0, confidence)),
            "evidence_ids": _id_list(raw.get("evidence_ids")),
            "contradicting_evidence_ids": _id_list(raw.get("contradicting_evidence_ids")),
            "reasoning": _text(raw.get("reasoning"), 1900),
            "suggested_diagnostic": _text(raw.get("suggested_diagnostic"), 900),
            "severity_if_true": severity if severity in _SEVERITIES else "MEDIUM",
        })
    return {
        "investigation_summary": _text(payload.get("investigation_summary") or payload.get("summary"), 2900),
        "hypotheses": hypotheses,
        "unknowns": [_text(x, 500) for x in (payload.get("unknowns") or []) if str(x).strip()][:15],
        "recommended_next_steps": [_text(x, 500) for x in (payload.get("recommended_next_steps") or []) if str(x).strip()][:15],
        "requires_human_review": True,
        "evidence_status": ("INSUFFICIENT_EVIDENCE" if "INSUFFICIENT" in str(payload.get("evidence_status", "")).upper()
                            or not hypotheses else "SUFFICIENT_EVIDENCE"),
    }


def _parse_json_response(text: str) -> InvestigationResult:
    clean = text.strip()
    if clean.startswith("```"):
        clean = clean.removeprefix("```json").removeprefix("```").strip()
        if clean.endswith("```"):
            clean = clean[:-3].strip()
    payload: Any = None
    try:
        payload = json.loads(clean)
    except json.JSONDecodeError:
        start, end = clean.find("{"), clean.rfind("}")  # recover an object wrapped in short prose
        if start >= 0 and end > start:
            try:
                payload = json.loads(clean[start : end + 1])
            except json.JSONDecodeError:
                payload = None
    if not isinstance(payload, dict):
        raise GeminiUnavailable("Gemini returned text that was not valid JSON.", "bad_response")
    try:
        coerced = _coerce_report(payload)
        if not coerced["investigation_summary"]:
            raise ValueError("missing summary")
        return InvestigationResult.model_validate(coerced)
    except Exception as exc:
        raise GeminiUnavailable("Gemini returned JSON that did not match the expected report format.", "bad_response") from exc


def _status_code(error: Exception) -> int | None:
    for attr in ("code", "status_code"):
        value = getattr(error, attr, None)
        if isinstance(value, int):
            return value
    response = getattr(error, "response", None)
    value = getattr(response, "status_code", None)
    return value if isinstance(value, int) else None


def classify_error(error: Exception | None, api_key: str = "") -> tuple[str, str, bool]:
    """Return (kind, user-safe message, retryable)."""
    if error is None:
        return "other", "Gemini request failed.", False
    raw = " ".join(str(error).split())
    if api_key:
        raw = raw.replace(api_key, "[redacted]")
    for marker in ("AIza", "Bearer "):
        if marker in raw:
            raw = raw.split(marker, 1)[0] + "[redacted]"
    low, code, name = raw.casefold(), _status_code(error), type(error).__name__
    if code == 404 or "not_found" in low or "is not found" in low or "not supported for generatecontent" in low:
        return "model_unavailable", "The configured Gemini model is unavailable. Check GEMINI_MODEL against Google's current model list.", False
    if code == 429 or "resource_exhausted" in low or "quota" in low or "rate limit" in low:
        return "rate_limit", "Gemini rate or quota limit was reached. Wait and retry; limits vary by project and model.", True
    if code in (401, 403) or "api key" in low or "api_key" in low or "permission_denied" in low:
        return "auth", "Gemini rejected the API key or permissions. Check GEMINI_API_KEY.", False
    if code in (500, 502, 503, 504) or "unavailable" in low or "overloaded" in low or "temporarily" in low:
        return "server", "The Gemini service is temporarily unavailable.", True
    if "timeout" in low or "timed out" in low or "deadline" in low or "timeout" in name.casefold():
        return "timeout", "Gemini did not respond before the request timed out.", True
    if "connect" in name.casefold() or "name or service not known" in low or "getaddrinfo" in low:
        return "network", "Could not reach Gemini; check the internet connection.", True
    if code == 400:
        return "bad_request", f"Gemini rejected the request ({raw[:160]}).", False
    return "internal", f"The AI request could not be completed ({name}: {raw[:160]}). Details are in the application log.", False


def analyze_with_gemini(
    api_key: str,
    model: str,
    system_instruction: str,
    user_prompt: str,
    retries: int = 2,
) -> tuple[InvestigationResult, dict[str, int]]:
    if not api_key:
        raise GeminiUnavailable("No Gemini API key is configured.", "no_key")
    try:
        from google import genai
        from google.genai import types
    except ImportError as exc:
        raise GeminiUnavailable("The google-genai package is not installed.", "internal") from exc

    client = genai.Client(api_key=api_key, http_options=types.HttpOptions(timeout=45_000))
    # NOTE: no response_schema. The report model uses constructs the Gemini Developer API schema format rejects
    # (additionalProperties / dict fields); the SDK raised ValueError locally and no request was ever sent, which is
    # why every investigation silently fell back. JSON mode plus local validation is robust and testable.
    config = types.GenerateContentConfig(
        system_instruction=system_instruction,
        response_mime_type="application/json",
        temperature=0.15,
        max_output_tokens=8192,
    )
    last_error: Exception | None = None
    for attempt in range(retries + 1):
        try:
            response = client.models.generate_content(model=model, contents=user_prompt, config=config)
            text = getattr(response, "text", None)
            if not text or not text.strip():
                raise GeminiUnavailable("Gemini returned an empty response.", "bad_response")
            result = _parse_json_response(text)
            usage = getattr(response, "usage_metadata", None)
            input_tokens = int(getattr(usage, "prompt_token_count", 0) or 0)
            output_tokens = int(getattr(usage, "candidates_token_count", 0) or 0) + int(getattr(usage, "thoughts_token_count", 0) or 0)
            return result, {"input_tokens": input_tokens, "output_tokens": output_tokens}
        except GeminiUnavailable as exc:
            if exc.kind == "bad_response" and attempt < retries:  # transient: one more try
                last_error = exc
                time.sleep(min(0.5 * (2**attempt), 2.0))
                continue
            raise
        except Exception as exc:
            last_error = exc
            kind, _message, retryable = classify_error(exc, api_key)
            logger.warning("Gemini call failed kind=%s attempt=%d/%d type=%s", kind, attempt + 1, retries + 1, type(exc).__name__)
            if attempt >= retries or not retryable:
                break
            time.sleep(min(0.5 * (2**attempt), 4.0))
    if isinstance(last_error, GeminiUnavailable):
        raise last_error
    kind, message, _ = classify_error(last_error, api_key)
    raise GeminiUnavailable(message, kind) from last_error


def _safe_provider_error(error: Exception | None) -> str:  # kept for backward compatibility
    return classify_error(error)[1]
