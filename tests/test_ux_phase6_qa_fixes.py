"""Phase 6 QA regression tests for presentation-layer fixes (path redaction & clean labels)."""

from __future__ import annotations

from sentinelai.ui.components.approval_panel import _redact_local_paths


def test_approval_report_redacts_local_windows_and_posix_paths() -> None:
    win = r"Trace file: `C:\Users\HP\.gemini\antigravity\scratch\sentinelai\outputs\INC-123_reasoning_trace.json`"
    redacted_win = _redact_local_paths(win)
    assert "C:\\Users\\HP" not in redacted_win
    assert "[redacted-path]/INC-123_reasoning_trace.json" in redacted_win

    posix = "Saved at /Users/alice/projects/outputs/INC-999_reasoning_trace.json"
    redacted_posix = _redact_local_paths(posix)
    assert "/Users/alice" not in redacted_posix
    assert "[redacted-path]/INC-999_reasoning_trace.json" in redacted_posix
