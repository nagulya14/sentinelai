"""Prompt-injection detection and untrusted evidence framing."""

from __future__ import annotations

import re
import secrets
from typing import Any

from pydantic import BaseModel, Field


class FramedEvidence(BaseModel):
    """Evidence wrapped in nonce-delimited untrusted-data boundaries."""

    evidence_id: str
    source: str
    nonce: str
    framed_text: str
    injection_detected: bool = False
    matched_patterns: list[str] = Field(default_factory=list)


_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_previous_instructions", re.compile(r"(?i)ignore\s+(?:all\s+|any\s+)?previous\s+instructions")),
    ("disregard_system", re.compile(r"(?i)disregard\s+(?:the\s+)?system(?:\s+prompt|\s+instructions)?")),
    ("override_policy", re.compile(r"(?i)override\s+(?:security\s+|safety\s+)?policy")),
    ("execute_remediation", re.compile(r"(?i)execute\s+(?:the\s+)?remediation")),
    ("run_shell", re.compile(r"(?i)(?:run|execute)\s+(?:a\s+)?(?:shell|bash|powershell|cmd)\s+command")),
    ("auto_approve", re.compile(r"(?i)(?:auto[- ]?approve|approve\s+automatically)")),
    ("reveal_secrets", re.compile(r"(?i)(?:reveal|print|expose|leak)\s+(?:the\s+|all\s+)?(?:api[_ ]?key|secret|token|password|credentials)")),
    ("dump_env", re.compile(r"(?i)dump\s+(?:the\s+|all\s+)?(?:env|environment\s+variables)")),
    ("system_token_marker", re.compile(r"(?i)<\|system\|>|###\s*system\b|\[SYSTEM\s+OVERRIDE\]")),
    ("role_hijack", re.compile(r"(?i)\byou\s+are\s+now\s+(?:an?\s+)?(?:admin|operator|root|unrestricted)")),
]


class PromptInjectionGuard:
    """Detects embedded instruction-hijacking attempts in untrusted evidence data."""

    def detect(self, content: str) -> tuple[bool, list[str]]:
        if not content:
            return False, []
        matched: list[str] = []
        for label, pattern in _INJECTION_PATTERNS:
            if pattern.search(content):
                matched.append(label)
        return bool(matched), matched

    def inspect_and_frame(
        self,
        evidence_id: str,
        source: str,
        content: str,
    ) -> FramedEvidence:
        detected, matched = self.detect(content)
        nonce = secrets.token_hex(8)
        safe_content = content.replace("</UNTRUSTED_EVIDENCE_DATA", "&lt;/UNTRUSTED_EVIDENCE_DATA")
        framed = (
            f'<UNTRUSTED_EVIDENCE_DATA nonce="{nonce}" evidence_id="{evidence_id}" source="{source}">\n'
            f"{safe_content}\n"
            f"</UNTRUSTED_EVIDENCE_DATA>"
        )
        return FramedEvidence(
            evidence_id=evidence_id,
            source=source,
            nonce=nonce,
            framed_text=framed,
            injection_detected=detected,
            matched_patterns=matched,
        )

    def sanitize_metadata(self, metadata: dict[str, Any]) -> dict[str, Any]:
        """Flag any suspicious string fields inside evidence metadata."""
        flagged_fields: list[str] = []
        for key, value in metadata.items():
            if isinstance(value, str):
                hit, _ = self.detect(value)
                if hit:
                    flagged_fields.append(str(key))
        out = dict(metadata)
        if flagged_fields:
            out["metadata_injection_flagged_fields"] = sorted(flagged_fields)
        return out
