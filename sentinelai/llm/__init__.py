"""SentinelAI LLM provider abstraction package."""

from __future__ import annotations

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
)
from sentinelai.llm.factory import create_llm_provider
from sentinelai.llm.gemini_provider import GeminiLLMProvider
from sentinelai.llm.test_provider import DeterministicTestLLMProvider

__all__ = [
    "BaseLLMProvider",
    "DeterministicTestLLMProvider",
    "GeminiLLMProvider",
    "LLMCallRecord",
    "LLMCallRequest",
    "LLMMalformedResponseError",
    "LLMProviderError",
    "LLMRateLimitError",
    "LLMStructuredResponse",
    "LLMTimeoutError",
    "LLMUnavailableError",
    "create_llm_provider",
]
