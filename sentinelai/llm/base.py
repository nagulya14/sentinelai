"""Typed LLM provider abstraction contracts and error hierarchy."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Generic, Literal, Optional, Type, TypeVar

from pydantic import BaseModel, Field

from sentinelai.schemas import generate_id, utc_now

T = TypeVar("T", bound=BaseModel)


class LLMProviderError(RuntimeError):
    """Base error raised by LLM providers."""

    def __init__(
        self,
        message: str,
        *,
        retryable: bool = False,
        error_code: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.error_code = error_code


class LLMRateLimitError(LLMProviderError):
    """Raised when the provider throttles or rate-limits requests (HTTP 429)."""

    def __init__(self, message: str, *, error_code: Optional[str] = "429") -> None:
        super().__init__(message, retryable=True, error_code=error_code)


class LLMTimeoutError(LLMProviderError):
    """Raised when a provider call exceeds the configured timeout."""

    def __init__(self, message: str, *, error_code: Optional[str] = "timeout") -> None:
        super().__init__(message, retryable=True, error_code=error_code)


class LLMUnavailableError(LLMProviderError):
    """Raised when the provider is unreachable or returns a transient 5xx failure."""

    def __init__(self, message: str, *, error_code: Optional[str] = "unavailable") -> None:
        super().__init__(message, retryable=True, error_code=error_code)


class LLMMalformedResponseError(LLMProviderError):
    """Raised when a provider returns non-JSON or schema-invalid output."""

    def __init__(self, message: str, *, error_code: Optional[str] = "malformed") -> None:
        super().__init__(message, retryable=True, error_code=error_code)


class LLMCallRequest(BaseModel):
    """Structured call request passed to an LLM provider."""

    task_name: str = Field(..., min_length=1)
    prompt_version: str = Field(..., min_length=1)
    system_instruction: str = Field(..., min_length=1)
    user_content: str = Field(..., min_length=1)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    seed: Optional[int] = None
    timeout_seconds: float = Field(default=30.0, gt=0.0)
    context_payload: dict[str, Any] = Field(default_factory=dict)


class LLMCallRecord(BaseModel):
    """Honest accounting record for a single provider invocation."""

    call_id: str = Field(default_factory=lambda: generate_id("LLM"))
    task_name: str
    runtime_mode: Literal["live_llm", "deterministic_test_mode"]
    provider: str
    model_id: str
    prompt_version: str
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime = Field(default_factory=utc_now)
    duration_ms: float = Field(default=0.0, ge=0.0)
    input_tokens: Optional[int] = Field(default=None, ge=0)
    output_tokens: Optional[int] = Field(default=None, ge=0)
    total_tokens: Optional[int] = Field(default=None, ge=0)
    success: bool
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    metrics_note: str = ""


@dataclass
class LLMStructuredResponse(Generic[T]):
    """Validated structured response paired with its invocation accounting record."""

    parsed: T
    record: LLMCallRecord


class BaseLLMProvider(ABC):
    """Common typed interface for live LLM and deterministic test providers."""

    provider_name: str
    model_id: str
    model_version: str
    runtime_mode: Literal["live_llm", "deterministic_test_mode"]

    @abstractmethod
    def generate_structured(
        self,
        request: LLMCallRequest,
        response_model: Type[T],
    ) -> LLMStructuredResponse[T]:
        """Generate and validate a Pydantic-typed response from the provider."""
