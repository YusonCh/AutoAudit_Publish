"""
Layer 2: Signal Derivation (zero LLM cost)

Derive anomaly signals from the AgentRunStep timeline.
Pure computation returning a signal dictionary, empty when there are no signals.

Signal types:
  - slow_step: a phase exceeds duration threshold
  - progress_stall: progress stalls without advancing
  - excessive_retries: too many retries
  - fast_failure: a step is too short, possibly skipped or failed
  - confidence_low: confidence below threshold
  - state_regression: state regression, abnormal
"""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

from django.utils import timezone

# ---------------------------------------------------------------------------
# Per-phase expected duration ceilings (seconds)
# ---------------------------------------------------------------------------
PHASE_TIMEOUT_SECONDS: dict[str, int] = {
    "routing": 30,
    "validation": 15,
    "dispatch": 10,
    "audit": 300,       # 5 min for deep audit
    "generation": 240,  # 4 min
    "fix": 240,         # 4 min
    "sandbox": 120,     # 2 min
    "reporting": 60,
    "completed": 600,
}

PHASE_MIN_SECONDS: dict[str, int] = {
    "audit": 5,     # audit should take at least a few seconds
    "generation": 5,
    "fix": 5,
}

# --- Signal thresholds ---
STALL_THRESHOLD = timedelta(seconds=600)   # 10 min no progress
LOW_CONFIDENCE_THRESHOLD = 0.45
RETRY_COUNT_THRESHOLD = 3


def derive_signals(steps, current_status: str, current_phase: str) -> dict[str, Any]:
    """
    Derive the anomaly signal matrix from AgentRunStep records.
    Input steps must be sorted by seq.

    Returns:
       dict of signal_name -> signal_payload, empty dict when there are no signals
    """
    if not steps:
        return {}

    signals: dict[str, Any] = {}

    # --- Signal 1: Phase duration ---
    _check_phase_duration(steps, current_phase, signals)

    # --- Signal 2: Progress stall ---
    _check_progress_stall(steps, signals)

    # --- Signal 3: Retry/rollback detection ---
    _check_retry_pattern(steps, current_phase, signals)

    # --- Signal 4: State regression detection ---
    _check_state_regression(steps, signals)

    # --- Signal 5: Confidence drop ---
    _check_confidence_drop(steps, signals)

    return signals


# ---------------------------------------------------------------------------
# Individual signal detectors
# ---------------------------------------------------------------------------

def _check_phase_duration(steps, phase: str, signals: dict[str, Any]) -> None:
    """Check whether current phase duration is anomalous."""
    if not steps:
        return
    # Find steps belonging to current phase
    phase_steps = [s for s in steps if s.phase == phase]
    if len(phase_steps) < 2:
        return

    first = phase_steps[0]
    last = phase_steps[-1]
    duration = (last.created_at - first.created_at).total_seconds()

    expected_max = PHASE_TIMEOUT_SECONDS.get(phase, 180)
    expected_min = PHASE_MIN_SECONDS.get(phase, 0)

    if duration > expected_max:
        signals["slow_step"] = {
            "phase": phase,
            "duration_seconds": duration,
            "expected_max": expected_max,
        }
    elif duration < expected_min and duration > 0:
        signals["fast_execution"] = {
            "phase": phase,
            "duration_seconds": duration,
            "expected_min": expected_min,
        }


def _check_progress_stall(steps, signals: dict[str, Any]) -> None:
    """Check whether progress has not changed for too long."""
    if len(steps) < 2:
        return
    now = timezone.now()
    last = steps[-1]
    since_last = (now - last.created_at).total_seconds()
    if since_last > STALL_THRESHOLD.total_seconds():
        signals["progress_stall"] = {
            "since_seconds": since_last,
            "last_step_phase": last.phase,
            "last_step_node": last.node,
        }


def _check_retry_pattern(steps, phase: str, signals: dict[str, Any]) -> None:
    """Detect retry/regression patterns."""
    retry_keywords = ["retry", "re_audit", "re-audit", "fix_attempt"]
    retry_steps = [
        s for s in steps
        if any(kw in (s.message or "").lower() for kw in retry_keywords)
    ]
    if len(retry_steps) >= RETRY_COUNT_THRESHOLD:
        signals["excessive_retries"] = {
            "count": len(retry_steps),
            "threshold": RETRY_COUNT_THRESHOLD,
            "phase": phase,
        }


_STATE_REGRESSION_PAIRS = [
    # (lower, higher) - lower should never follow higher
    ("routing", "validating"),
    ("validating", "dispatching"),
    ("dispatching", "dispatched"),
    ("dispatched", "running"),
]


def _check_state_regression(steps, signals: dict[str, Any]) -> None:
    """Detect state regression, for example routing after dispatched."""
    seen: dict[str, str] = {}
    for s in sorted(steps, key=lambda x: x.seq):
        status_val = (s.status or "").lower()
        if status_val in seen:
            continue
        seen[status_val] = status_val
        # Check if any higher-status step appeared before this one
        for lower, higher in _STATE_REGRESSION_PAIRS:
            if status_val == lower and higher in seen:
                signals["state_regression"] = {
                    "from": higher,
                    "to": lower,
                    "seq": s.seq,
                }
                return


def _check_confidence_drop(steps, signals: dict[str, Any]) -> None:
    """Check whether confidence is too low."""
    for s in steps:
        payload = (s.payload_json or {}) if isinstance(s.payload_json, dict) else {}
        confidence = payload.get("confidence") or payload.get("llm_confidence")
        if confidence is not None and isinstance(confidence, (int, float)):
            if confidence < LOW_CONFIDENCE_THRESHOLD:
                signals["confidence_low"] = {
                    "value": confidence,
                    "threshold": LOW_CONFIDENCE_THRESHOLD,
                    "phase": s.phase,
                }
                return


# ---------------------------------------------------------------------------
# Severity aggregation
# ---------------------------------------------------------------------------

def signal_severity(signals: dict[str, Any]) -> str:
    """Calculate overall severity from the signal set."""
    if not signals:
        return "low"

    severe_signals = {"state_regression", "progress_stall", "excessive_retries"}
    medium_signals = {"slow_step", "confidence_low"}
    low_signals = {"fast_execution"}

    has_severe = any(k in severe_signals for k in signals)
    has_medium = any(k in medium_signals for k in signals)

    if has_severe:
        return "high"
    if has_medium:
        return "medium"
    return "low"
