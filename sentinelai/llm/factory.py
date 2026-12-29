"""Factory selecting live Gemini provider or explicitly labelled deterministic test mode."""

from __future__ import annotations

from sentinelai.config import Settings
from sentinelai.llm.base import BaseLLMProvider
from sentinelai.llm.gemini_provider import GeminiLLMProvider
from sentinelai.llm.test_provider import DeterministicTestLLMProvider


def create_llm_provider(settings: Settings) -> BaseLLMProvider:
    """Resolve and construct the configured provider without silently faking live LLM mode."""
    mode = settings.resolved_runtime_mode()
    if mode == "live_llm":
        return GeminiLLMProvider(
            model_id=settings.gemini_model,
            api_key=settings.gemini_api_key,
            api_surface=settings.gemini_api_surface,
        )
    return DeterministicTestLLMProvider()
