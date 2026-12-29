"""Detection Agent: triage, false-alarm filtering, failure-domain & severity classification."""

from __future__ import annotations

import json
from typing import Callable

from sentinelai.agents.prompts import DETECTION_SYSTEM_INSTRUCTION, PROMPT_VERSIONS
from sentinelai.llm import LLMCallRequest, LLMStructuredResponse
from sentinelai.schemas import DetectionResult, IncidentSignal
from sentinelai.security import SecretMasker

LLMInvoker = Callable[[LLMCallRequest, type], LLMStructuredResponse]


class DetectionAgent:
    """Classifies incoming signals while reporting uncertainty honestly."""

    name = "detection_agent"
    prompt_version = PROMPT_VERSIONS["detection"]

    def __init__(self) -> None:
        self._masker = SecretMasker()

    def run(
        self,
        signal: IncidentSignal,
        *,
        invoke_llm: LLMInvoker,
        temperature: float = 0.0,
        seed: int | None = None,
        timeout_seconds: float = 30.0,
    ) -> DetectionResult:
        masked_title = self._masker.mask_text(signal.title).masked_text
        masked_desc = self._masker.mask_text(signal.description).masked_text
        masked_payload, _, _ = self._masker.mask_object(signal.raw_payload)

        context = {
            "incident_id": signal.incident_id,
            "title": masked_title,
            "description": masked_desc,
            "source_system": signal.source_system,
            "input_channel": signal.input_channel.value,
            "environment": signal.environment,
            "affected_service_hints": signal.affected_service_hints,
            "raw_payload": masked_payload,
            "observed_at": signal.observed_at.isoformat() if signal.observed_at else None,
        }
        request = LLMCallRequest(
            task_name="detection",
            prompt_version=self.prompt_version,
            system_instruction=DETECTION_SYSTEM_INSTRUCTION,
            user_content=(
                "Analyze the following masked incident signal and return DetectionResult JSON:\n"
                f"{json.dumps(context, indent=2, default=str)}"
            ),
            temperature=temperature,
            seed=seed,
            timeout_seconds=timeout_seconds,
            context_payload=context,
        )
        response = invoke_llm(request, DetectionResult)
        result: DetectionResult = response.parsed

        # Enforce logical consistency between verdict and boolean flags
        if result.verdict == "false_alarm":
            result.is_genuine_incident = False
            result.is_false_positive = True
            if not result.false_positive_reason:
                result.false_positive_reason = "Classified as false alarm by Detection Agent."
        elif result.verdict == "inconclusive":
            result.is_genuine_incident = False
            result.is_false_positive = False
            result.confidence = round(min(result.confidence, 0.55), 2)
            if not result.uncertainty_notes:
                result.uncertainty_notes.append(
                    "Signal is inconclusive; additional evidence is required before confirming an incident."
                )
        else:
            result.is_genuine_incident = True
            result.is_false_positive = False

        if not result.affected_components and signal.affected_service_hints:
            result.affected_components = list(signal.affected_service_hints)

        return result
