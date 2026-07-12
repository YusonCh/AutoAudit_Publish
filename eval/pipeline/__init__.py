"""
eval/pipeline — Step-by-step vulnerability detection evaluation.

Stages:
    Stage 0: Load test case (code + ground truth)
    Stage 1: Knowledge Graph (KG) evidence retrieval
    Stage 2: RAG hybrid search — retrieve similar POC records
    Stage 3: LLM classification — direct vulnerability type judgment
    Stage 4: LLM Judge — semantic matching of detected vs ground truth
    Stage 5: Sandbox — PoC generation + Foundry execution + feedback loop

Public API:
    StepRunner — main orchestrator for single-model and cross-model evaluation
    LLMJudge — semantic vulnerability type matching via LLM
    StepEvaluator — per-stage execution logic
    SandboxFeedbackLoop — iterative PoC refinement via sandbox error feedback
"""

from .schemas import (
    StageOutput,
    PerCaseResult,
    AggregateMetrics,
    LLMJudgeResult,
    GroundTruthInfo,
    PIPELINE_STAGES,
)
from .llm_judge import LLMJudge

# Lazy imports to avoid circular dependencies
def __getattr__(name: str):
    if name == "StepEvaluator":
        from .step_evaluator import StepEvaluator
        return StepEvaluator
    if name == "SandboxFeedbackLoop":
        from .sandbox_feedback import SandboxFeedbackLoop
        return SandboxFeedbackLoop
    if name == "StepRunner":
        from .step_runner import StepRunner
        return StepRunner
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

__all__ = [
    "StageOutput",
    "PerCaseResult",
    "AggregateMetrics",
    "LLMJudgeResult",
    "GroundTruthInfo",
    "PIPELINE_STAGES",
    "LLMJudge",
    "StepEvaluator",
    "SandboxFeedbackLoop",
    "StepRunner",
]
