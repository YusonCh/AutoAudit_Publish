from __future__ import annotations

from django.conf import settings
from django.db import models


class AgentDispatch(models.Model):
    class Status(models.TextChoices):
        ACCEPTED = "accepted", "Accepted"
        DISPATCHED = "dispatched", "Dispatched"
        REJECTED = "rejected", "Rejected"
        FAILED = "failed", "Failed"

    class Workflow(models.TextChoices):
        AUDIT = "audit_workflow", "Audit Workflow"
        GENERATION = "generation_workflow", "Generation Workflow"
        FIX = "fix_workflow", "Fix Workflow"
        CHAT = "chat_workflow", "Chat Workflow"
        SANDBOX = "sandbox_workflow", "Sandbox Workflow"

    creator = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL
    )
    instruction = models.TextField()
    input_summary = models.CharField(max_length=255, default="", blank=True)

    llm_selected_workflow = models.CharField(max_length=64, default="", blank=True)
    llm_intent = models.CharField(max_length=64, default="", blank=True)
    llm_confidence = models.FloatField(null=True, blank=True)
    llm_reason = models.TextField(default="", blank=True)
    llm_missing_inputs = models.JSONField(default=list, blank=True)
    router_used_fallback = models.BooleanField(default=False)

    validated_workflow = models.CharField(max_length=64, default="", blank=True)
    correction_applied = models.BooleanField(default=False)
    correction_reason = models.TextField(default="", blank=True)

    status = models.CharField(
        max_length=32, choices=Status.choices, default=Status.ACCEPTED
    )
    next_action = models.CharField(max_length=64, default="", blank=True)
    suggested_workflow = models.CharField(max_length=64, default="", blank=True)

    target_job_type = models.CharField(max_length=32, default="", blank=True)
    target_job_id = models.PositiveIntegerField(null=True, blank=True)

    error_type = models.CharField(max_length=64, default="", blank=True)
    error_message = models.TextField(default="", blank=True)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [
            models.Index(fields=["creator", "-created_at"], name="agent_route_creator_5fb13e_idx"),
            models.Index(fields=["status", "-created_at"], name="agent_route_status_030661_idx"),
            models.Index(fields=["target_job_type", "target_job_id"], name="agent_route_target_27a1e6_idx"),
        ]


class AgentRun(models.Model):
    """Unified Agent state machine: one run instance carries routing, validation, dispatch, and workflow execution state."""

    class Status(models.TextChoices):
        CREATED = "created", "Created"
        ROUTING = "routing", "Routing"
        VALIDATING = "validating", "Validating"
        DISPATCHING = "dispatching", "Dispatching"
        DISPATCHED = "dispatched", "Dispatched"
        RUNNING = "running", "Running"
        WAITING_INPUT = "waiting_input", "Waiting Input"
        SUCCEEDED = "succeeded", "Succeeded"
        REJECTED = "rejected", "Rejected"
        FAILED = "failed", "Failed"
        CANCELLED = "cancelled", "Cancelled"

    class Phase(models.TextChoices):
        INTAKE = "intake", "Intake"
        ROUTING = "routing", "Routing"
        VALIDATION = "validation", "Validation"
        DISPATCH = "dispatch", "Dispatch"
        AUDIT = "audit", "Audit"
        GENERATION = "generation", "Generation"
        FIX = "fix", "Fix"
        SANDBOX = "sandbox", "Sandbox"
        REPORTING = "reporting", "Reporting"
        COMPLETED = "completed", "Completed"

    creator = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="agent_runs",
    )
    dispatch = models.OneToOneField(
        AgentDispatch,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="agent_run",
    )

    instruction = models.TextField(default="", blank=True)
    input_summary = models.CharField(max_length=255, default="", blank=True)

    status = models.CharField(max_length=32, choices=Status.choices, default=Status.CREATED)
    current_phase = models.CharField(max_length=32, choices=Phase.choices, default=Phase.INTAKE)
    current_node = models.CharField(max_length=64, default="", blank=True)
    progress = models.PositiveSmallIntegerField(default=0)

    selected_workflow = models.CharField(max_length=64, default="", blank=True)
    validated_workflow = models.CharField(max_length=64, default="", blank=True)

    audit_job = models.ForeignKey(
        "audits.AuditJob",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="agent_runs",
    )
    generation_job = models.ForeignKey(
        "generation.GenerationJob",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="agent_runs",
    )
    fix_job = models.ForeignKey(
        "fix.FixJob",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="agent_runs",
    )

    error_type = models.CharField(max_length=64, default="", blank=True)
    error_message = models.TextField(default="", blank=True)
    state_snapshot = models.JSONField(default=dict, blank=True)

    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [
            models.Index(fields=["creator", "-created_at"], name="agent_run_creator_4d7d84_idx"),
            models.Index(fields=["status", "-updated_at"], name="agent_run_status_0799bd_idx"),
            models.Index(fields=["validated_workflow", "-created_at"], name="agent_run_wf_4c8d8a_idx"),
            models.Index(fields=["current_phase", "current_node"], name="agent_run_phase_node_idx"),
        ]


class AgentRunStep(models.Model):
    """Unified state-machine phase transition record for frontend timeline and backend diagnostics."""

    run = models.ForeignKey(AgentRun, on_delete=models.CASCADE, related_name="steps")
    seq = models.PositiveIntegerField()
    status = models.CharField(max_length=32, default="", blank=True)
    phase = models.CharField(max_length=32, default="", blank=True)
    node = models.CharField(max_length=64, default="", blank=True)
    message = models.TextField(default="", blank=True)
    payload_json = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = [["run", "seq"]]
        indexes = [
            models.Index(fields=["run", "seq"], name="agent_step_run_seq_idx"),
        ]


class ReviewRequest(models.Model):
    """Human-in-the-loop review request"""

    class Status(models.TextChoices):
        PENDING = "pending", "Pending Review"
        APPROVED = "approved", "Approved"
        REJECTED = "rejected", "Rejected"
        EXPIRED = "expired", "Expired"

    class ReviewType(models.TextChoices):
        SUPERVISOR_BLOCK = "supervisor_block", "Supervisor Blocked"
        GATE_NEEDS_REVIEW = "gate_needs_review", "Gate Needs Review"
        GUARDRAIL_BLOCK = "guardrail_block", "Guardrail Blocked"
        MANUAL_PAUSE = "manual_pause", "Manual Pause"

    agent_run = models.ForeignKey(
        AgentRun, on_delete=models.CASCADE, related_name="review_requests",
    )
    review_type = models.CharField(max_length=32, choices=ReviewType.choices)
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.PENDING,
    )

    title = models.CharField(max_length=256)
    summary = models.TextField(default="", blank=True)
    context = models.JSONField(default=dict, blank=True)

    # Reviewer
    reviewer = models.ForeignKey(
        "auth.User", null=True, blank=True,
        on_delete=models.SET_NULL, related_name="reviewed_requests",
    )
    reviewer_note = models.TextField(default="", blank=True)

    # Timeout
    expires_at = models.DateTimeField(null=True, blank=True)
    resolved_at = models.DateTimeField(null=True, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["agent_run", "-created_at"], name="rev_req_run_idx"),
            models.Index(fields=["status", "expires_at"], name="rev_req_status_exp_idx"),
        ]
        ordering = ["-created_at"]
