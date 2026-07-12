from __future__ import annotations

from django.conf import settings
from django.db import models


class WorkflowRun(models.Model):
    """Top-level adaptive multi-agent security workflow."""

    class Intent(models.TextChoices):
        AUDIT = "audit", "Audit"
        GENERATION = "generation", "Generation"
        FIX = "fix", "Fix"
        FULL_REVIEW = "full_review", "Full Review"

    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        RUNNING = "running", "Running"
        SUCCEEDED = "succeeded", "Succeeded"
        NEEDS_REVIEW = "needs_review", "Needs Review"
        FAILED = "failed", "Failed"
        BLOCKED = "blocked", "Blocked"

    class Decision(models.TextChoices):
        PENDING = "pending", "Pending"
        PASSED = "passed", "Passed"
        PASSED_WITH_WARNINGS = "passed_with_warnings", "Passed with Warnings"
        AUTO_FIXED = "auto_fixed", "Auto Fixed"
        NEEDS_REVIEW = "needs_review", "Needs Review"
        BLOCKED_BY_GUARDRAILS = "blocked_by_guardrails", "Blocked by Guardrails"
        FAILED_SECURITY_GATE = "failed_security_gate", "Failed Security Gate"
        FAILED_EXECUTION = "failed_execution", "Failed Execution"

    creator = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="workflow_runs",
    )
    intent = models.CharField(max_length=32, choices=Intent.choices)
    status = models.CharField(max_length=32, choices=Status.choices, default=Status.QUEUED)
    final_decision = models.CharField(
        max_length=64,
        choices=Decision.choices,
        default=Decision.PENDING,
    )

    prompt = models.TextField(blank=True, default="")
    contract_source = models.TextField(blank=True, default="")
    vuln_report = models.JSONField(default=dict, blank=True)
    options = models.JSONField(default=dict, blank=True)

    risk_score = models.IntegerField(default=0)
    risk_level = models.CharField(max_length=32, blank=True, default="")
    planner_reason = models.TextField(blank=True, default="")
    final_summary = models.TextField(blank=True, default="")

    generation_job = models.ForeignKey(
        "generation.GenerationJob",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="workflow_runs",
    )
    fix_job = models.ForeignKey(
        "fix.FixJob",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="workflow_runs",
    )
    audit_job = models.ForeignKey(
        "audits.AuditJob",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="workflow_runs",
    )
    debate_room = models.ForeignKey(
        "debate.DebateRoom",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="workflow_runs",
    )

    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["creator", "-created_at"], name="workflow_creator_created_idx"),
            models.Index(fields=["intent", "status"], name="workflow_intent_status_idx"),
            models.Index(fields=["final_decision"], name="workflow_decision_idx"),
        ]


class WorkflowStep(models.Model):
    """One planned or executed step inside a workflow run."""

    class StepType(models.TextChoices):
        GUARDRAIL = "guardrail", "Guardrail"
        RISK_PROFILE = "risk_profile", "Risk Profile"
        PLANNER = "planner", "Planner"
        AUDIT_QUICK = "audit_quick", "Quick Audit"
        AUDIT_DEEP = "audit_deep", "Deep Audit"
        GENERATION = "generation", "Generation"
        FIX = "fix", "Fix"
        DEBATE = "debate", "Debate"
        SANDBOX = "sandbox", "Sandbox"
        GATE = "gate", "Gate"
        FINALIZE = "finalize", "Finalize"

    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        RUNNING = "running", "Running"
        SUCCEEDED = "succeeded", "Succeeded"
        SKIPPED = "skipped", "Skipped"
        NEEDS_REVIEW = "needs_review", "Needs Review"
        FAILED = "failed", "Failed"
        BLOCKED = "blocked", "Blocked"

    workflow = models.ForeignKey(WorkflowRun, on_delete=models.CASCADE, related_name="steps")
    seq = models.PositiveIntegerField()
    step_type = models.CharField(max_length=32, choices=StepType.choices)
    status = models.CharField(max_length=32, choices=Status.choices, default=Status.QUEUED)
    input_ref = models.JSONField(default=dict, blank=True)
    output_ref = models.JSONField(default=dict, blank=True)
    summary = models.TextField(blank=True, default="")
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["seq", "id"]
        unique_together = [["workflow", "seq"]]
        indexes = [
            models.Index(fields=["workflow", "seq"], name="workflow_step_seq_idx"),
            models.Index(fields=["step_type", "status"], name="workflow_step_type_status_idx"),
        ]


class EvidenceItem(models.Model):
    """Evidence used by the workflow to justify routing and final decisions."""

    class Source(models.TextChoices):
        GUARDRAIL = "guardrail", "Guardrail"
        RISK = "risk", "Risk"
        PLANNER = "planner", "Planner"
        AUDIT = "audit", "Audit"
        GENERATION = "generation", "Generation"
        FIX = "fix", "Fix"
        SANDBOX = "sandbox", "Sandbox"
        DEBATE = "debate", "Debate"
        GATE = "gate", "Gate"
        SYSTEM = "system", "System"

    workflow = models.ForeignKey(WorkflowRun, on_delete=models.CASCADE, related_name="evidence_items")
    source = models.CharField(max_length=32, choices=Source.choices)
    claim = models.TextField()
    evidence = models.TextField(blank=True, default="")
    severity = models.CharField(max_length=32, blank=True, default="")
    confidence = models.FloatField(default=0.0)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["id"]
        indexes = [
            models.Index(fields=["workflow", "source"], name="evidence_workflow_source_idx"),
            models.Index(fields=["severity"], name="evidence_severity_idx"),
        ]
