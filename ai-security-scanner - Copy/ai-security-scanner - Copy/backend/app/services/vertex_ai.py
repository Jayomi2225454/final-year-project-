"""
Gemini client.

Key design decisions:
- genai.Client() is called once at construction time (not per-request)
- generate_content() is synchronous in the SDK; we wrap it with
  asyncio.to_thread() so it doesn't block the FastAPI event loop
- A single shared instance is created at module level and reused
"""

import asyncio
import json
import os
import traceback

from tenacity import retry, stop_after_attempt, wait_exponential

from app.core.config import settings
from app.core.logging import logger

try:
    from google import genai
    from google.genai import types
    _GENAI_IMPORT_ERROR = None
except Exception as exc:
    genai = None
    types = None
    _GENAI_IMPORT_ERROR = exc


# ---------------------------------------------------------------------------
# Fallback response returned when the LLM call fails
# ---------------------------------------------------------------------------
_FALLBACK = {
    "found": False,
    "severity": "Low",
    "confidence": 0.0,
    "evidence": [],
    "description": "LLM analysis unavailable — rule-based results only.",
    "attack_scenario": "",
    "remediation": "Manual review recommended.",
}


class GeminiClient:
    """Thin async wrapper around the standard Gemini SDK."""

    def __init__(self) -> None:
        logger.info("=== GEMINI INIT ===")
        logger.info("  Model    : %s", settings.GEMINI_MODEL)
        self._model_name = settings.GEMINI_MODEL
        self._client = None
        self._generation_config = None

        if genai is None or types is None:
            logger.warning(
                "Gemini SDK not available. Install `google-genai` to enable LLM scans. Import error: %s",
                _GENAI_IMPORT_ERROR,
            )
            return

        # The client will automatically pick up GEMINI_API_KEY from settings or
        # fall back to other Google auth if configured on the machine.
        if settings.GEMINI_API_KEY:
            self._client = genai.Client(api_key=settings.GEMINI_API_KEY)
        else:
            self._client = genai.Client()

        self._generation_config = types.GenerateContentConfig(
            temperature=0.1,        # Low for deterministic security analysis
            max_output_tokens=8192,
            top_p=0.95,
            response_mime_type="application/json",
        )
        logger.info("GeminiClient initialised successfully | model=%s",
            settings.GEMINI_MODEL,
        )

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    async def _generate_with_retry(self, prompt: str):
        if self._client is None or self._generation_config is None:
            raise RuntimeError("Gemini SDK is unavailable or not configured.")
        return await asyncio.to_thread(
            self._client.models.generate_content,
            model=self._model_name,
            contents=prompt,
            config=self._generation_config,
        )

    async def analyze_with_llm(self, prompt: str) -> dict:
        """
        Send a prompt to Gemini and return a parsed JSON dict.

        Uses asyncio.to_thread() because the SDK's
        generate_content() is synchronous and would otherwise block
        the FastAPI event loop during the 2-4 second API call.
        """
        try:
            response = await self._generate_with_retry(prompt)

            # Guard against empty or blocked responses
            if not response.candidates:
                logger.warning("Gemini returned no candidates (likely safety filter).")
                return {**_FALLBACK, "description": "Response blocked by safety filter."}

            raw_text = response.text.strip()

            # Strip markdown code fences if Gemini wraps JSON in them
            if raw_text.startswith("```"):
                raw_text = raw_text.split("```")[1]
                if raw_text.startswith("json"):
                    raw_text = raw_text[4:]
                raw_text = raw_text.strip()

            result = json.loads(raw_text)
            return result

        except json.JSONDecodeError as exc:
             logger.error("Gemini returned non-JSON: %s | error: %s", getattr(response, 'text', 'unknown')[:200], exc)
             return {**_FALLBACK, "description": f"LLM returned malformed JSON: {exc}"}

        except Exception as exc:
            logger.error("Gemini API call FAILED: %s: %s", type(exc).__name__, exc)
            logger.error("Full traceback:\n%s", traceback.format_exc())
            return {**_FALLBACK, "description": f"LLM analysis error: {type(exc).__name__}: {exc}"}


# ---------------------------------------------------------------------------
# Module-level singleton — created lazily on first use to avoid crashing
# the import if Gemini credentials are not yet configured.
# ---------------------------------------------------------------------------
_client: GeminiClient | None = None


def get_vertex_client() -> GeminiClient:
    """Return the shared GeminiClient, creating it on first call. 
    Note: function name kept as `get_vertex_client` to minimize refactoring in other files."""
    global _client
    if _client is None:
        _client = GeminiClient()
    return _client
