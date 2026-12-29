"""Security primitives for masking, read-only enforcement, and prompt-injection defense."""

from __future__ import annotations

from sentinelai.security.masking import MaskResult, SecretMasker
from sentinelai.security.prompt_defense import FramedEvidence, PromptInjectionGuard
from sentinelai.security.readonly_guard import (
    FilesystemReadOnlyValidator,
    HTTPReadOnlyValidator,
    ReadOnlyToolPolicy,
    ReadOnlyToolSpec,
    ReadOnlyViolationError,
    SQLReadOnlyValidator,
    ToolAccessMode,
    open_sqlite_readonly,
)

__all__ = [
    "FilesystemReadOnlyValidator",
    "FramedEvidence",
    "HTTPReadOnlyValidator",
    "MaskResult",
    "PromptInjectionGuard",
    "ReadOnlyToolPolicy",
    "ReadOnlyToolSpec",
    "ReadOnlyViolationError",
    "SQLReadOnlyValidator",
    "SecretMasker",
    "ToolAccessMode",
    "open_sqlite_readonly",
]
