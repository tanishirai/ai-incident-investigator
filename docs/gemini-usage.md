# Gemini usage

The project uses Google's maintained `google-genai` Python SDK (`from google import genai`) and the `models.generate_content` API with JSON output validation. The model is configurable through `GEMINI_MODEL`; the default is `gemini-3.8-flash`, listed as a stable endpoint in Google's current model catalogue (checked 1 November 2026).

The pipeline runs deterministic preprocessing first, selects relevant candidates and sends one compact evidence packet rather than a separate request for every log line. Prompts require evidence IDs, contradictory evidence, unknowns and explicit uncertainty. Pydantic validates the result; invalid evidence references are filtered by the grounding layer. A response cache is keyed by normalized evidence, prompt version and model.

If no key is configured or Gemini fails, the deterministic result is saved with a user-readable fallback notice. No live API request is made during normal unit tests. A real request requires the user's `GEMINI_API_KEY` and a currently enabled quota for the selected model.

Google's free tier is available only for selected model/API configurations; current pricing and quotas can change. The pricing documentation indicates free-tier submitted data may be used to improve Google products. Review the active account/project quota and data terms before sending production incident evidence.

References:

- https://ai.google.dev/gemini-api/docs/libraries
- https://ai.google.dev/gemini-api/docs/models
- https://ai.google.dev/gemini-api/docs/pricing
- https://ai.google.dev/gemini-api/docs/rate-limits
