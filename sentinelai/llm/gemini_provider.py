"""Gemini live LLM provider built strictly on verified google-genai 2.33.0 SDK APIs.

Verified SDK methods (google-genai 2.33.0 on Python 3.10.8):
- Interactions API: client.interactions.create(model=..., input=...,
  system_instruction=..., store=False, generation_config=..., response_format=...)
  -> returns Interaction with `output_text` and `usage` (`total_input_tokens`,
  `total_output_tokens`, `total_tokens`).
- Models API: client.models.generate_content(model=..., contents=...,
  config=types.GenerateContentConfig(system_instruction=..., temperature=...,
  seed=..., response_mime_type='application/json', response_json_schema=...))
  -> returns GenerateContentResponse with `text` and `usage_metadata`
  (`prompt_token_count`, `candidates_token_count`, `total_token_count`).

Private model `thought` steps are NEVER read or stored.
"""

from __future__ import annotations

import json
import time
from typing import Any, Literal, Optional, Type

import httpx
from google import genai
from google.genai import errors as genai_errors
from google.genai import types as genai_types
from pydantic import SecretStr, ValidationError

from sentinelai.llm.base import (
    BaseLLMProvider,
    LLMCallRecord,
    LLMCallRequest,
    LLMMalformedResponseError,
    LLMProviderError,
    LLMRateLimitError,
    LLMStructuredResponse,
    LLMTimeoutError,
    LLMUnavailableError,
    T,
)
from sentinelai.schemas import utc_now
from sentinelai.security import SecretMasker


class GeminiLLMProvider(BaseLLMProvider):
    """Live Google Gemini provider using google-genai 2.33.0."""

    provider_name = "gemini"
    runtime_mode: Literal["live_llm", "deterministic_test_mode"] = "live_llm"

    def __init__(
        self,
        *,
        model_id: str,
        api_key: Optional[SecretStr] = None,
        api_surface: Literal["interactions", "generate_content"] = "interactions",
        client: Optional[Any] = None,
    ) -> None:
        if not model_id or not model_id.strip():
            raise ValueError("Gemini model_id must be a non-empty configurable model identifier.")
        self.model_id = model_id.strip()
        self.model_version = f"google-genai-{getattr(genai, '__version__', 'unknown')}"
        self.api_surface = api_surface
        self._masker = SecretMasker()

        if client is not None:
            self._client = client
        else:
            if api_key is None or not api_key.get_secret_value().strip():
                raise ValueError(
                    "GeminiLLMProvider requires a valid GEMINI_API_KEY when no test client is injected."
                )
            self._client = genai.Client(api_key=api_key.get_secret_value().strip())

    def _safe_error_text(self, exc: Exception) -> str:
        return self._masker.mask_text(f"{type(exc).__name__}: {exc}").masked_text

    def _map_api_error(self, exc: Exception) -> LLMProviderError:
        safe_msg = self._safe_error_text(exc)
        status_code = getattr(exc, "code", None) or getattr(exc, "status_code", None)
        code_str = str(status_code) if status_code is not None else None

        if isinstance(exc, (TimeoutError, httpx.TimeoutException)) or code_str in {"408", "504"}:
            return LLMTimeoutError(f"Gemini request timed out: {safe_msg}", error_code=code_str or "timeout")
        if code_str == "429" or "RESOURCE_EXHAUSTED" in safe_msg.upper() or "RATE" in safe_msg.upper():
            return LLMRateLimitError(f"Gemini rate limit exceeded: {safe_msg}", error_code=code_str or "429")
        if code_str in {"500", "502", "503"} or isinstance(exc, httpx.ConnectError):
            return LLMUnavailableError(f"Gemini service unavailable: {safe_msg}", error_code=code_str or "unavailable")
        if isinstance(exc, genai_errors.ServerError):
            return LLMUnavailableError(f"Gemini server error: {safe_msg}", error_code=code_str or "server_error")
        if isinstance(exc, genai_errors.ClientError):
            return LLMProviderError(f"Gemini client error: {safe_msg}", retryable=False, error_code=code_str)
        if isinstance(exc, genai_errors.APIError):
            return LLMProviderError(f"Gemini API error: {safe_msg}", retryable=False, error_code=code_str)
        return LLMProviderError(f"Gemini provider error: {safe_msg}", retryable=False, error_code=code_str)

    @staticmethod
    def _clean_json_text(raw_text: str) -> str:
        text = raw_text.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            if len(lines) >= 2 and lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip().startswith("```"):
                lines = lines[:-1]
            text = "\n".join(lines).strip()
        return text

    @staticmethod
    def _extract_optional_int(obj: Any, attr_name: str) -> Optional[int]:
        if obj is None:
            return None
        val = getattr(obj, attr_name, None)
        if isinstance(val, bool) or val is None:
            return None
        if isinstance(val, int) and val >= 0:
            return val
        return None

    def _call_interactions(
        self,
        request: LLMCallRequest,
        schema: dict[str, Any],
    ) -> tuple[Optional[str], Optional[int], Optional[int], Optional[int]]:
        masked_system = self._masker.mask_text(request.system_instruction).masked_text
        masked_input = self._masker.mask_text(request.user_content).masked_text

        interaction = self._client.interactions.create(
            model=self.model_id,
            input=masked_input,
            system_instruction=masked_system,
            store=False,
            generation_config={"temperature": request.temperature},
            response_format={
                "type": "text",
                "mime_type": "application/json",
                "schema": schema,
            },
            timeout=request.timeout_seconds,
        )
        raw_text = getattr(interaction, "output_text", None)
        usage = getattr(interaction, "usage", None)
        in_tok = self._extract_optional_int(usage, "total_input_tokens")
        out_tok = self._extract_optional_int(usage, "total_output_tokens")
        tot_tok = self._extract_optional_int(usage, "total_tokens")
        return raw_text, in_tok, out_tok, tot_tok

    def _call_generate_content(
        self,
        request: LLMCallRequest,
        schema: dict[str, Any],
    ) -> tuple[Optional[str], Optional[int], Optional[int], Optional[int]]:
        masked_system = self._masker.mask_text(request.system_instruction).masked_text
        masked_input = self._masker.mask_text(request.user_content).masked_text

        config_kwargs: dict[str, Any] = {
            "system_instruction": masked_system,
            "temperature": request.temperature,
            "response_mime_type": "application/json",
            "response_json_schema": schema,
        }
        if request.seed is not None:
            config_kwargs["seed"] = request.seed

        config = genai_types.GenerateContentConfig(**config_kwargs)
        response = self._client.models.generate_content(
            model=self.model_id,
            contents=masked_input,
            config=config,
        )
        raw_text = getattr(response, "text", None)
        usage = getattr(response, "usage_metadata", None)
        in_tok = self._extract_optional_int(usage, "prompt_token_count")
        out_tok = self._extract_optional_int(usage, "candidates_token_count")
        tot_tok = self._extract_optional_int(usage, "total_token_count")
        return raw_text, in_tok, out_tok, tot_tok

    def generate_structured(
        self,
        request: LLMCallRequest,
        response_model: Type[T],
    ) -> LLMStructuredResponse[T]:
        started_at = utc_now()
        t0 = time.perf_counter()
        schema = response_model.model_json_schema()

        try:
            if self.api_surface == "interactions":
                raw_text, in_tok, out_tok, tot_tok = self._call_interactions(request, schema)
            elif self.api_surface == "generate_content":
                raw_text, in_tok, out_tok, tot_tok = self._call_generate_content(request, schema)
            else:
                raise ValueError(f"Unsupported Gemini API surface: {self.api_surface}")
        except LLMProviderError:
            raise
        except Exception as exc:
            mapped = self._map_api_error(exc)
            raise mapped from exc

        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        completed_at = utc_now()

        if not raw_text or not str(raw_text).strip():
            raise LLMMalformedResponseError("Gemini returned an empty response body.")

        cleaned = self._clean_json_text(str(raw_text))
        try:
            payload = json.loads(cleaned)
            parsed = response_model.model_validate(payload)
        except (json.JSONDecodeError, ValidationError) as exc:
            raise LLMMalformedResponseError(
                f"Gemini returned schema-invalid JSON for {response_model.__name__}: "
                f"{self._safe_error_text(exc)}"
            ) from exc

        metrics_note = (
            f"Recorded from google-genai {self.api_surface} usage response."
            if tot_tok is not None or in_tok is not None or out_tok is not None
            else "Provider did not expose token usage counts for this call; left as unavailable (None)."
        )

        record = LLMCallRecord(
            task_name=request.task_name,
            runtime_mode="live_llm",
            provider=self.provider_name,
            model_id=self.model_id,
            prompt_version=request.prompt_version,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            input_tokens=in_tok,
            output_tokens=out_tok,
            total_tokens=tot_tok,
            success=True,
            metrics_note=metrics_note,
        )
        return LLMStructuredResponse(parsed=parsed, record=record)
