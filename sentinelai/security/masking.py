"""Secret and PII masking utilities applied before storage, logging, or LLM calls."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field


class MaskResult(BaseModel):
    """Result of masking sensitive patterns in text."""

    masked_text: str
    redactions_applied: int = Field(default=0, ge=0)
    redacted_categories: list[str] = Field(default_factory=list)


_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "google_api_key",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        "[REDACTED_GOOGLE_API_KEY]",
    ),
    (
        "openai_or_anthropic_key",
        re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9\-_]{20,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        "[REDACTED_GITHUB_TOKEN]",
    ),
    (
        "aws_access_key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        "bearer_header",
        re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*"),
        r"\1 [REDACTED_TOKEN]",
    ),
    (
        "uri_credentials",
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://[^:\s/@]+):([^@\s/]+)@"),
        r"\1:[REDACTED_PASSWORD]@",
    ),
    (
        "kv_secret",
        re.compile(
            r"(?i)(['\"]?)(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\1"
            r"(\s*[:=]\s*)(['\"]?)([^'\"\s,;}{]+)\4"
        ),
        r"\1\2\1\3\4[REDACTED_SECRET]\4",
    ),
    (
        "ssn",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED_SSN]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "phone",
        re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\w)"),
        "[REDACTED_PHONE]",
    ),
]


class SecretMasker:
    """Redacts credentials, tokens, private keys, and PII from text and objects."""

    def mask_text(self, text: str) -> MaskResult:
        if not text:
            return MaskResult(masked_text=text, redactions_applied=0, redacted_categories=[])

        masked = text
        total_count = 0
        categories: list[str] = []

        for category, pattern, replacement in _PATTERNS:
            masked, count = pattern.subn(replacement, masked)
            if count > 0:
                total_count += count
                categories.append(category)

        return MaskResult(
            masked_text=masked,
            redactions_applied=total_count,
            redacted_categories=categories,
        )

    def mask_object(self, obj: Any) -> tuple[Any, int, list[str]]:
        """Recursively mask sensitive strings and secret-named dictionary keys."""
        total_redactions = 0
        categories: set[str] = set()
        secret_key_pattern = re.compile(
            r"(?i)(password|passwd|secret|api[_-]?key|token|authorization|private[_-]?key|credential)"
        )

        def _walk(value: Any) -> Any:
            nonlocal total_redactions
            if isinstance(value, str):
                result = self.mask_text(value)
                total_redactions += result.redactions_applied
                categories.update(result.redacted_categories)
                return result.masked_text
            if isinstance(value, dict):
                out: dict[Any, Any] = {}
                for k, v in value.items():
                    key_str = str(k)
                    if secret_key_pattern.search(key_str) and isinstance(v, (str, bytes)) and v:
                        total_redactions += 1
                        categories.add("secret_key_field")
                        out[k] = "[REDACTED_SECRET]"
                    else:
                        out[k] = _walk(v)
                return out
            if isinstance(value, list):
                return [_walk(item) for item in value]
            if isinstance(value, tuple):
                return tuple(_walk(item) for item in value)
            return value

        return _walk(obj), total_redactions, sorted(categories)
