from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from django.utils import timezone
from langchain_core.messages import HumanMessage
from apps.audits.services import AuditGateResult, run_embedded_audit
from apps.audits.views import _gen_contract_id, _make_summary
from apps.fix.models import FixJob
from apps.generation.models import GenerationJob
from apps.generation.flow.nodes import summarize_generation_outcome
from apps.guardrails.service import GuardrailBlocked, GuardrailResult, GuardrailService

from .models import EvidenceItem, WorkflowRun, WorkflowStep
from .patterns import PatternMatcher, RepairabilityPolicy, list_supported_patterns
from .planner import PlanDecision, WorkflowPlanner
from .risk import RiskProfile, RiskProfiler

logger = logging.getLogger(__name__)


@dataclass
class WorkflowResult:
    workflow: WorkflowRun

    def to_dict(self) -> dict[str, Any]:
        return {
            "workflow_id": self.workflow.id,
            "status": self.workflow.status,
            "final_decision": self.workflow.final_decision,
            "risk_score": self.workflow.risk_score,
            "risk_level": self.workflow.risk_level,
            "final_summary": self.workflow.final_summary,
        }


class AdaptiveWorkflowService:
    """Run risk-adaptive workflows on top of existing agent capabilities."""

    def __init__(
        self,
        *,
        guardrails: GuardrailService | None = None,
        profiler: RiskProfiler | None = None,
        planner: WorkflowPlanner | None = None,
    ) -> None:
        self.guardrails = guardrails or GuardrailService()
        self.profiler = profiler or RiskProfiler()
        self.planner = planner or WorkflowPlanner()

    def create_and_run(
        self,
        *,
        intent: str,
        prompt: str = "",
        contract_source: str = "",
        vuln_report: dict[str, Any] | None = None,
        options: dict[str, Any] | None = None,
        user=None,
        guest_id: str = "",
    ) -> WorkflowResult:
        workflow = WorkflowRun.objects.create(
            creator=user if getattr(user, "is_authenticated", False) else None,
            intent=intent,
            prompt=prompt or "",
            contract_source=contract_source or "",
            vuln_report=vuln_report or {},
            options=options or {},
            status=WorkflowRun.Status.QUEUED,
        )
        self.run(workflow, user=user, guest_id=guest_id)
        return WorkflowResult(workflow=workflow)

    def run(self, workflow: WorkflowRun, *, user=None, guest_id: str = "") -> WorkflowRun:
        workflow.status = WorkflowRun.Status.RUNNING
        workflow.started_at = workflow.started_at or timezone.now()
        workflow.save(update_fields=["status", "started_at", "updated_at"])

        context: dict[str, Any] = {
            "prompt": workflow.prompt,
            "contract_source": workflow.contract_source,
            "vuln_report": workflow.vuln_report or {},
            "fix_attempts": 0,
            "last_gate": None,
            "user": user or workflow.creator,
            "guest_id": guest_id,
        }

        try:
            # Pattern pre-check: for generation intent, verify prompt matches a supported pattern
            if workflow.intent == WorkflowRun.Intent.GENERATION:
                match = PatternMatcher.from_description(workflow.prompt)
                if not match.matched:
                    logger.warning(
                        "Pattern pre-check: prompt does not match any supported pattern. "
                        "prompt=%.80s reason=%s",
                        workflow.prompt,
                        match.reason,
                    )

            guardrail_result = self._run_guardrails(workflow, context)
            profile = self._profile(workflow, context, guardrail_result=guardrail_result)
            self._plan_step(
                workflow,
                "initial",
                {
                    "intent": workflow.intent,
                    "risk_level": profile.level,
                    "risk_score": profile.score,
                },
            )

            if workflow.intent == WorkflowRun.Intent.AUDIT:
                self._run_audit_workflow(workflow, context, profile)
            elif workflow.intent == WorkflowRun.Intent.GENERATION:
                self._run_generation_workflow(workflow, context)
            elif workflow.intent == WorkflowRun.Intent.FIX:
                # Repairability pre-check before running the fix flow
                repairable = RepairabilityPolicy.check(
                    vuln_report=workflow.vuln_report,
                    contract_source=workflow.contract_source,
                )
                if not repairable.repairable:
                    logger.warning(
                        "Repairability pre-check: vuln report is not repairable. reason=%s",
                        repairable.reason,
                    )
                self._run_fix_workflow(workflow, context)
            elif workflow.intent == WorkflowRun.Intent.FULL_REVIEW:
                self._run_full_review_workflow(workflow, context, profile)
            else:
                self._finish(
                    workflow,
                    status=WorkflowRun.Status.FAILED,
                    final_decision=WorkflowRun.Decision.FAILED_EXECUTION,
                    summary=f"Unsupported workflow intent: {workflow.intent}",
                )
        except GuardrailBlocked:
            self._finish(
                workflow,
                status=WorkflowRun.Status.BLOCKED,
                final_decision=WorkflowRun.Decision.BLOCKED_BY_GUARDRAILS,
                summary="Workflow was blocked by prompt guardrails.",
            )
        except Exception as exc:
            self._finish(
                workflow,
                status=WorkflowRun.Status.FAILED,
                final_decision=WorkflowRun.Decision.FAILED_EXECUTION,
                summary=f"Workflow execution failed: {exc}",
            )
        return workflow

    def _run_guardrails(self, workflow: WorkflowRun, context: dict[str, Any]):
        # Audit and fix workflows receive structured contract code + audit
        # reports, not free-form user prompts.  Security audit content
        # naturally uses terms like "bypass", "exploit", "override" that
        # would otherwise trigger false-positive guardrail blocks.
        if workflow.intent in (WorkflowRun.Intent.AUDIT, WorkflowRun.Intent.FIX):
            return GuardrailResult(
                action="allow",
                risk_level="low",
                risk_score=0,
                categories=[],
                matched_rules=[],
                messages=[],
                log_id=None,
            )

        step = self._start_step(
            workflow,
            WorkflowStep.StepType.GUARDRAIL,
            {"intent": workflow.intent},
        )
        try:
            result = self.guardrails.check_messages(
                app="workflow",
                workflow="adaptive_security_workflow",
                node="input_guardrail",
                messages=[HumanMessage(content=self._guardrail_text(workflow))],
                user=context["user"],
                guest_id=context["guest_id"],
                content_source="workflow_request",
            )
        except GuardrailBlocked:
            self._finish_step(
                step,
                WorkflowStep.Status.BLOCKED,
                "Guardrails blocked the workflow request.",
                {"action": "block"},
            )
            self._evidence(
                workflow,
                EvidenceItem.Source.GUARDRAIL,
                "Prompt guardrails blocked the workflow request.",
                severity="high",
                confidence=0.9,
                metadata={"action": "block"},
            )
            raise
        self._finish_step(
            step,
            WorkflowStep.Status.SUCCEEDED if result.action == "allow" else WorkflowStep.Status.NEEDS_REVIEW,
            f"Guardrails returned {result.action}.",
            {
                "action": result.action,
                "risk_score": result.risk_score,
                "risk_level": result.risk_level,
                "categories": result.categories,
                "log_id": result.log_id,
            },
        )
        self._evidence(
            workflow,
            EvidenceItem.Source.GUARDRAIL,
            f"Prompt guardrails returned {result.action}.",
            severity=result.risk_level,
            confidence=0.8,
            metadata={
                "risk_score": result.risk_score,
                "categories": result.categories,
                "matched_rules": result.matched_rules,
                "log_id": result.log_id,
            },
        )
        return result

    def _profile(self, workflow: WorkflowRun, context: dict[str, Any], **kwargs) -> RiskProfile:
        step = self._start_step(
            workflow,
            WorkflowStep.StepType.RISK_PROFILE,
            {"intent": workflow.intent},
        )
        profile = self.profiler.profile(
            intent=workflow.intent,
            prompt=context.get("prompt", ""),
            contract_source=context.get("contract_source", ""),
            vuln_report=context.get("vuln_report", {}),
            fix_attempts=context.get("fix_attempts", 0),
            **kwargs,
        )
        workflow.risk_score = profile.score
        workflow.risk_level = profile.level
        workflow.save(update_fields=["risk_score", "risk_level", "updated_at"])
        self._finish_step(
            step,
            WorkflowStep.Status.SUCCEEDED,
            f"Risk profile is {profile.level} ({profile.score}).",
            profile.to_dict(),
        )
        self._evidence(
            workflow,
            EvidenceItem.Source.RISK,
            f"Workflow risk scored {profile.score} ({profile.level}).",
            severity=profile.level,
            confidence=0.75,
            metadata=profile.to_dict(),
        )
        return profile

    def _run_audit_workflow(self, workflow: WorkflowRun, context: dict[str, Any], profile: RiskProfile) -> None:
        mode = self.planner.initial_audit_mode(profile.level, workflow.options.get("audit_depth", "auto"))
        gate = self._embedded_audit(
            workflow,
            context,
            contract=context.get("contract_source", ""),
            mode=mode,
            gate_context="adaptive_audit",
        )
        self._handle_gate_decision(workflow, context, gate, intent="audit")

    def _run_generation_workflow(self, workflow: WorkflowRun, context: dict[str, Any]) -> None:
        generation_result = self._generate(workflow, context)
        final_package = generation_result.get("final_package") or {}
        contract = final_package.get("contract_code") or generation_result.get("contract_code") or ""
        context["contract_source"] = contract
        if not contract.strip():
            self._finish(
                workflow,
                status=WorkflowRun.Status.FAILED,
                final_decision=WorkflowRun.Decision.FAILED_EXECUTION,
                summary="Generation did not return contract code.",
            )
            return

        gate = self._embedded_audit(
            workflow,
            context,
            contract=contract,
            mode="quick",
            gate_context="generated_contract",
        ) if not generation_result.get("audit_gate_summary") else _gate_from_dict(
            generation_result.get("audit_gate_summary") or {},
            default_audit_job_id=generation_result.get("post_audit_job_id"),
        )
        if generation_result.get("audit_gate_summary"):
            context["last_gate"] = gate
            if gate.audit_job_id:
                workflow.audit_job_id = gate.audit_job_id
                workflow.save(update_fields=["audit_job", "updated_at"])
            self._record_gate_evidence(workflow, gate)
        self._handle_gate_decision(workflow, context, gate, intent="generation")

    def _run_fix_workflow(self, workflow: WorkflowRun, context: dict[str, Any]) -> None:
        gate = self._fix_then_audit(workflow, context)
        self._handle_gate_decision(workflow, context, gate, intent="fix")

    def _run_full_review_workflow(self, workflow: WorkflowRun, context: dict[str, Any], profile: RiskProfile) -> None:
        contract = context.get("contract_source", "")
        if not contract.strip() and context.get("prompt", "").strip():
            generation_result = self._generate(workflow, context)
            final_package = generation_result.get("final_package") or {}
            contract = final_package.get("contract_code") or generation_result.get("contract_code") or ""
            context["contract_source"] = contract
        if not contract.strip():
            self._finish(
                workflow,
                status=WorkflowRun.Status.FAILED,
                final_decision=WorkflowRun.Decision.FAILED_EXECUTION,
                summary="Full review requires contract source or a generation prompt.",
            )
            return

        mode = self.planner.initial_audit_mode(profile.level, workflow.options.get("audit_depth", "auto"))
        gate = self._embedded_audit(
            workflow,
            context,
            contract=contract,
            mode=mode,
            gate_context="full_review",
        )
        self._handle_gate_decision(workflow, context, gate, intent="full_review")

    def _generate(self, workflow: WorkflowRun, context: dict[str, Any]) -> dict[str, Any]:
        step = self._start_step(
            workflow,
            WorkflowStep.StepType.GENERATION,
            {"prompt_len": len(context.get("prompt", ""))},
        )
        job = GenerationJob.objects.create(
            creator=context["user"] if getattr(context["user"], "is_authenticated", False) else None,
            input_description=context.get("prompt", "") or "Generate a secure Solidity contract.",
            status=GenerationJob.Status.RUNNING,
            started_at=timezone.now(),
            contract_id=_gen_contract_id(context["user"]),
            contract_summary=(context.get("prompt", "") or "generated")[:30].strip(),
        )
        workflow.generation_job = job
        workflow.save(update_fields=["generation_job", "updated_at"])
        try:
            from apps.generation.flow import run_generation

            pattern_id = workflow.options.get("pattern_id", "") or ""
            output_mode = workflow.options.get("mode", workflow.options.get("output_mode", "draft"))
            result = run_generation(
                job.input_description,
                user=context["user"],
                guest_id=context["guest_id"],
                generation_job_id=job.id,
                pattern_id=pattern_id,
                output_mode=output_mode,
            )
            final_package = result.get("final_package") or {}
            support_status = result.get("support_status", "unknown")
            # Pattern refusal -> mark REJECTED
            if support_status == "rejected":
                job.support_status = "rejected"
                job.refusal_reason = result.get("refusal_reason", "")
                job.draft_status = "rejected"
                job.status = GenerationJob.Status.REJECTED
                job.finished_at = timezone.now()
                job.save(update_fields=[
                    "support_status", "refusal_reason", "draft_status",
                    "status", "finished_at",
                ])
                self._finish_step(
                    step,
                    WorkflowStep.Status.FAILED,
                    f"Generation rejected: {job.refusal_reason[:200]}",
                    {"generation_job_id": job.id, "support_status": "rejected"},
                )
                self._evidence(
                    workflow,
                    EvidenceItem.Source.GENERATION,
                    f"Generation rejected: {job.refusal_reason[:200]}",
                    severity="medium",
                    confidence=0.9,
                    metadata={
                        "generation_job_id": job.id,
                        "support_status": "rejected",
                        "refusal_reason": job.refusal_reason,
                        "pattern_id": pattern_id,
                    },
                )
                return result

            job.pattern_id = result.get("pattern_id", "") or pattern_id
            job.pattern_confidence = result.get("pattern_confidence")
            job.support_status = support_status
            job.generated_contract = final_package.get("contract_code", "")
            job.generated_test = final_package.get("test_code", "")
            job.generated_deploy = final_package.get("deploy_script", "")
            job.sandbox_result = result.get("sandbox_result")
            job.final_package = final_package
            job.post_audit_job_id = result.get("post_audit_job_id") or None
            job.audit_gate_status = result.get("audit_gate_status", "")
            job.audit_gate_summary = result.get("audit_gate_summary")
            outcome = summarize_generation_outcome(result)
            delivery_ready = bool(outcome.get("delivery_ready"))
            job.refusal_reason = outcome.get("refusal_reason", "")
            job.draft_status = outcome.get("draft_status", final_package.get("draft_status", ""))
            outcome_status = outcome.get("status")
            if outcome_status == "succeeded":
                job.status = GenerationJob.Status.SUCCEEDED
            elif outcome_status == "needs_review":
                job.status = GenerationJob.Status.NEEDS_REVIEW
            else:
                job.status = GenerationJob.Status.REJECTED
            job.finished_at = timezone.now()
            job.save(update_fields=[
                "pattern_id", "pattern_confidence", "support_status",
                "refusal_reason", "draft_status",
                "generated_contract", "generated_test", "generated_deploy",
                "sandbox_result", "final_package", "post_audit_job",
                "audit_gate_status", "audit_gate_summary", "status", "finished_at",
            ])
            self._finish_step(
                step,
                WorkflowStep.Status.SUCCEEDED if job.status == GenerationJob.Status.SUCCEEDED else (
                    WorkflowStep.Status.NEEDS_REVIEW if job.status == GenerationJob.Status.NEEDS_REVIEW else WorkflowStep.Status.FAILED
                ),
                "Generation agent completed." if job.status == GenerationJob.Status.SUCCEEDED else (
                    f"Generation needs review: {job.refusal_reason[:200]}" if job.status == GenerationJob.Status.NEEDS_REVIEW else f"Generation rejected: {job.refusal_reason[:200]}"
                ),
                {
                    "generation_job_id": job.id,
                    "contract_len": len(job.generated_contract),
                    "audit_gate_status": job.audit_gate_status,
                    "delivery_ready": delivery_ready,
                },
            )
            self._evidence(
                workflow,
                EvidenceItem.Source.GENERATION,
                "Generation agent produced a contract package." if job.status == GenerationJob.Status.SUCCEEDED else (
                    f"Generation produced a draft that needs review: {job.refusal_reason[:200]}" if job.status == GenerationJob.Status.NEEDS_REVIEW else f"Generation rejected: {job.refusal_reason[:200]}"
                ),
                evidence=job.contract_summary,
                severity="low" if job.status == GenerationJob.Status.SUCCEEDED else "medium",
                confidence=0.7,
                metadata={
                    "generation_job_id": job.id,
                    "pattern_id": job.pattern_id,
                    "support_status": support_status,
                    "audit_gate_status": job.audit_gate_status,
                    "delivery_ready": delivery_ready,
                    "has_warnings": bool(outcome.get("has_warnings")),
                    "audit_repair_round": final_package.get("audit_repair_round", 0),
                },
            )
            return result
        except Exception as exc:
            job.status = GenerationJob.Status.FAILED
            job.error_message = str(exc)
            job.finished_at = timezone.now()
            job.save(update_fields=["status", "error_message", "finished_at"])
            self._finish_step(
                step,
                WorkflowStep.Status.FAILED,
                f"Generation failed: {exc}",
                {"generation_job_id": job.id, "error_type": exc.__class__.__name__, "error_message": str(exc)},
            )
            raise

    def _fix_then_audit(self, workflow: WorkflowRun, context: dict[str, Any]) -> AuditGateResult:
        step = self._start_step(
            workflow,
            WorkflowStep.StepType.FIX,
            {"attempt": context.get("fix_attempts", 0) + 1},
        )
        context["fix_attempts"] = int(context.get("fix_attempts", 0)) + 1
        job = FixJob.objects.create(
            creator=context["user"] if getattr(context["user"], "is_authenticated", False) else None,
            original_contract=context.get("contract_source", ""),
            vuln_report=context.get("vuln_report", {}) or self._vuln_report_from_gate(context.get("last_gate")),
            status=FixJob.Status.RUNNING,
            started_at=timezone.now(),
            contract_id=_gen_contract_id(context["user"]),
            contract_summary=_make_summary(context.get("contract_source", "")),
        )
        workflow.fix_job = job
        workflow.save(update_fields=["fix_job", "updated_at"])
        try:
            from apps.fix.flow import run_fix

            output_mode = workflow.options.get("output_mode", "patch")
            result = run_fix(
                job.original_contract,
                job.vuln_report,
                user=context["user"],
                guest_id=context["guest_id"],
                fix_job_id=job.id,
                output_mode=output_mode,
            )
            # Not repairable -> mark REJECTED
            repairable = result.get("repairable")
            if repairable is False:
                job.repairable = False
                job.refusal_reason = result.get("refusal_reason", "")
                job.suggestions_json = result.get("suggestions_json")
                job.pattern_id = result.get("pattern_id", "")
                job.issue_class = result.get("issue_class", "")
                job.status = FixJob.Status.REJECTED
                job.finished_at = timezone.now()
                job.save(update_fields=[
                    "repairable", "refusal_reason", "suggestions_json",
                    "pattern_id", "issue_class", "status", "finished_at",
                ])
                self._finish_step(
                    step,
                    WorkflowStep.Status.FAILED,
                    f"Fix rejected: {job.refusal_reason[:200]}",
                    {"fix_job_id": job.id, "repairable": False},
                )
                self._evidence(
                    workflow,
                    EvidenceItem.Source.FIX,
                    f"Fix rejected: {job.refusal_reason[:200]}",
                    severity="medium",
                    confidence=0.9,
                    metadata={
                        "fix_job_id": job.id,
                        "repairable": False,
                        "refusal_reason": job.refusal_reason,
                        "pattern_id": job.pattern_id,
                        "issue_class": job.issue_class,
                    },
                )
                gate = _gate_from_dict(job.audit_gate_summary or {}, default_audit_job_id=job.post_audit_job_id)
                context["last_gate"] = gate
                return gate

            job.pattern_id = result.get("pattern_id", "")
            job.issue_class = result.get("issue_class", "")
            job.repairable = result.get("repairable")
            job.refusal_reason = result.get("refusal_reason", "")
            job.suggestions_json = result.get("suggestions_json")
            job.fix_plan = result.get("fix_plan", "")
            job.fixed_contract = result.get("fixed_contract", "")
            job.fix_patch = result.get("fix_patch", "")
            job.re_audit_result = result.get("re_audit_result")
            job.final_report = result.get("final_report")
            job.post_audit_job_id = result.get("post_audit_job_id") or None
            job.audit_gate_status = result.get("audit_gate_status", "")
            job.audit_gate_summary = result.get("audit_gate_summary")
            final = result.get("final_report", {}) or {}
            if output_mode == "patch" and (
                final.get("has_high_risk") is True
                or final.get("outcome_status") == "needs_review"
                or job.audit_gate_status in ("failed", "needs_review")
            ):
                job.status = FixJob.Status.NEEDS_REVIEW
            else:
                job.status = FixJob.Status.SUCCEEDED
            job.finished_at = timezone.now()
            job.save(update_fields=[
                "pattern_id", "issue_class", "repairable",
                "refusal_reason", "suggestions_json",
                "fix_plan", "fixed_contract", "fix_patch", "re_audit_result",
                "final_report", "post_audit_job", "audit_gate_status",
                "audit_gate_summary", "status", "finished_at",
            ])
            context["contract_source"] = job.fixed_contract or context.get("contract_source", "")
            self._finish_step(
                step,
                WorkflowStep.Status.SUCCEEDED,
                "Fix agent completed.",
                {
                    "fix_job_id": job.id,
                    "attempt": context["fix_attempts"],
                    "audit_gate_status": job.audit_gate_status,
                    "outcome_status": final.get("outcome_status"),
                    "has_warnings": bool(final.get("has_warnings")),
                    "has_high_risk": bool(final.get("has_high_risk")),
                    "post_audit_job_id": job.post_audit_job_id,
                },
            )
            self._evidence(
                workflow,
                EvidenceItem.Source.FIX,
                f"Fix attempt {context['fix_attempts']} completed.",
                evidence=job.fix_plan[:500],
                severity="low",
                confidence=0.7,
                metadata={
                    "fix_job_id": job.id,
                    "pattern_id": job.pattern_id,
                    "issue_class": job.issue_class,
                    "repairable": job.repairable,
                    "audit_gate_status": job.audit_gate_status,
                    "outcome_status": final.get("outcome_status"),
                    "has_warnings": bool(final.get("has_warnings")),
                    "has_high_risk": bool(final.get("has_high_risk")),
                },
            )
            gate = _gate_from_dict(job.audit_gate_summary or {}, default_audit_job_id=job.post_audit_job_id)
            context["last_gate"] = gate
            return gate
        except Exception as exc:
            job.status = FixJob.Status.FAILED
            job.error_message = str(exc)
            job.finished_at = timezone.now()
            job.save(update_fields=["status", "error_message", "finished_at"])
            self._finish_step(
                step,
                WorkflowStep.Status.FAILED,
                f"Fix failed: {exc}",
                {"fix_job_id": job.id, "error_type": exc.__class__.__name__, "error_message": str(exc)},
            )
            raise

    def _embedded_audit(
        self,
        workflow: WorkflowRun,
        context: dict[str, Any],
        *,
        contract: str,
        mode: str,
        gate_context: str,
    ) -> AuditGateResult:
        step_type = WorkflowStep.StepType.AUDIT_DEEP if mode == "deep" else WorkflowStep.StepType.AUDIT_QUICK
        step = self._start_step(
            workflow,
            step_type,
            {"mode": mode, "gate_context": gate_context, "contract_len": len(contract or "")},
        )
        gate = run_embedded_audit(
            contract=contract,
            mode=mode,
            user=context["user"],
            guest_id=context["guest_id"],
            source_type="workflow",
            source_id=workflow.id,
            gate_context=gate_context,
            title=f"Workflow #{workflow.id} {gate_context}",
        )
        workflow.audit_job_id = gate.audit_job_id
        workflow.save(update_fields=["audit_job", "updated_at"])
        context["last_gate"] = gate
        self._finish_step(
            step,
            WorkflowStep.Status.SUCCEEDED if gate.status == "passed" else WorkflowStep.Status.NEEDS_REVIEW,
            gate.summary,
            gate.to_dict(),
        )
        self._record_gate_evidence(workflow, gate)
        return gate

    def _handle_gate_decision(
        self,
        workflow: WorkflowRun,
        context: dict[str, Any],
        gate: AuditGateResult,
        *,
        intent: str,
    ) -> None:
        self._profile(workflow, context, audit_gate=gate)
        decision = self.planner.after_audit_gate(
            intent=intent,
            gate_status=gate.status,
            risk_level=gate.risk_level,
            fix_attempts=context.get("fix_attempts", 0),
            allow_debate=bool(workflow.options.get("allow_debate", True)),
            confidence=self._confidence_from_gate(gate),
        )
        self._plan_step(workflow, "after_gate", decision.to_dict())

        if decision.next_step == "debate":
            debate_decision = self._debate(workflow, context, gate)
            if debate_decision.next_step == "fix":
                gate = self._fix_then_audit(workflow, context)
                self._handle_gate_decision(workflow, context, gate, intent="fix")
                return
            self._finish_from_plan(workflow, debate_decision)
            return

        if decision.next_step == "fix":
            gate = self._fix_then_audit(workflow, context)
            self._handle_gate_decision(workflow, context, gate, intent="fix")
            return

        self._finish_from_plan(workflow, decision)

    def _debate(self, workflow: WorkflowRun, context: dict[str, Any], gate: AuditGateResult) -> PlanDecision:
        step = self._start_step(
            workflow,
            WorkflowStep.StepType.DEBATE,
            {"audit_job_id": gate.audit_job_id, "gate_status": gate.status},
        )
        final_report = gate.final_report or {}
        debate_summary = final_report.get("debate_summary") if isinstance(final_report, dict) else None
        debate_status = str(final_report.get("debate_status") or "").lower() if isinstance(final_report, dict) else ""
        debate_room_id = final_report.get("debate_room_id") if isinstance(final_report, dict) else None

        if debate_room_id:
            try:
                from apps.debate.models import DebateRoom

                workflow.debate_room = DebateRoom.objects.get(id=debate_room_id)
                workflow.save(update_fields=["debate_room", "updated_at"])
            except Exception:
                pass

        if not isinstance(debate_summary, dict) or debate_status != "succeeded":
            self._finish_step(
                step,
                WorkflowStep.Status.NEEDS_REVIEW,
                "Audit-chain Debate Room did not produce a successful structured result.",
                {
                    "audit_job_id": gate.audit_job_id,
                    "debate_room_id": debate_room_id,
                    "debate_status": debate_status or "missing",
                },
            )
            return PlanDecision("finalize", "Audit-chain Debate Room result is missing or incomplete.", "needs_review")

        self._finish_step(
            step,
            WorkflowStep.Status.SUCCEEDED,
            "Audit-chain Debate Room result consumed.",
            {"debate_room_id": debate_room_id, "summary": debate_summary, "status": debate_status},
        )
        self._evidence(
            workflow,
            EvidenceItem.Source.DEBATE,
            "Debate Room reviewed the audit dispute inside the audit chain.",
            severity=gate.risk_level,
            confidence=self._confidence_from_debate(debate_summary),
            metadata={"debate_room_id": debate_room_id, "summary": debate_summary, "status": debate_status},
        )
        return self.planner.after_debate(
            debate_summary=debate_summary,
            fix_attempts=context.get("fix_attempts", 0),
        )

    def _finish_from_plan(self, workflow: WorkflowRun, decision: PlanDecision) -> None:
        final_decision = decision.final_decision or "needs_review"
        if final_decision in ("passed", "passed_with_warnings", "auto_fixed"):
            status = WorkflowRun.Status.SUCCEEDED
        elif final_decision == "needs_review":
            status = WorkflowRun.Status.NEEDS_REVIEW
        else:
            status = WorkflowRun.Status.FAILED
        self._finish(workflow, status=status, final_decision=final_decision, summary=decision.reason)

    def _finish(self, workflow: WorkflowRun, *, status: str, final_decision: str, summary: str) -> None:
        step = self._start_step(
            workflow,
            WorkflowStep.StepType.FINALIZE,
            {"status": status, "final_decision": final_decision},
        )
        workflow.status = status
        workflow.final_decision = final_decision
        workflow.final_summary = summary
        workflow.finished_at = timezone.now()
        workflow.save(update_fields=["status", "final_decision", "final_summary", "finished_at", "updated_at"])
        self._finish_step(step, WorkflowStep.Status.SUCCEEDED, summary, {"final_decision": final_decision})
        self._evidence(
            workflow,
            EvidenceItem.Source.SYSTEM,
            f"Workflow finalized as {final_decision}.",
            evidence=summary,
            severity=workflow.risk_level or "",
            confidence=0.8,
            metadata={"status": status, "final_decision": final_decision},
        )

    def _plan_step(self, workflow: WorkflowRun, stage: str, payload: dict[str, Any]) -> None:
        step = self._start_step(workflow, WorkflowStep.StepType.PLANNER, {"stage": stage})
        reason = str(payload.get("reason") or f"Planner evaluated {stage}.")
        workflow.planner_reason = reason
        workflow.save(update_fields=["planner_reason", "updated_at"])
        self._finish_step(step, WorkflowStep.Status.SUCCEEDED, reason, payload)
        self._evidence(
            workflow,
            EvidenceItem.Source.PLANNER,
            reason,
            confidence=0.7,
            metadata={"stage": stage, **payload},
        )

    def _start_step(self, workflow: WorkflowRun, step_type: str, input_ref: dict[str, Any] | None = None) -> WorkflowStep:
        last = workflow.steps.order_by("-seq").first()
        seq = int(getattr(last, "seq", 0) or 0) + 1
        return WorkflowStep.objects.create(
            workflow=workflow,
            seq=seq,
            step_type=step_type,
            status=WorkflowStep.Status.RUNNING,
            input_ref=input_ref or {},
            started_at=timezone.now(),
        )

    def _finish_step(
        self,
        step: WorkflowStep,
        status: str,
        summary: str,
        output_ref: dict[str, Any] | None = None,
    ) -> None:
        step.status = status
        step.summary = summary
        step.output_ref = output_ref or {}
        step.finished_at = timezone.now()
        step.save(update_fields=["status", "summary", "output_ref", "finished_at"])

    def _evidence(
        self,
        workflow: WorkflowRun,
        source: str,
        claim: str,
        *,
        evidence: str = "",
        severity: str = "",
        confidence: float = 0.0,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        EvidenceItem.objects.create(
            workflow=workflow,
            source=source,
            claim=claim,
            evidence=evidence or "",
            severity=severity or "",
            confidence=confidence,
            metadata=metadata or {},
        )

    def _record_gate_evidence(self, workflow: WorkflowRun, gate: AuditGateResult) -> None:
        self._evidence(
            workflow,
            EvidenceItem.Source.GATE,
            f"Audit gate returned {gate.status}.",
            evidence=gate.summary,
            severity=gate.risk_level,
            confidence=self._confidence_from_gate(gate) or 0.7,
            metadata=gate.to_dict(),
        )
        for finding in gate.blocking_findings:
            self._evidence(
                workflow,
                EvidenceItem.Source.AUDIT,
                str(finding.get("title") or "Blocking audit finding"),
                evidence=str(finding.get("rationale") or finding),
                severity=str(finding.get("severity") or gate.risk_level),
                confidence=0.75,
                metadata={"audit_job_id": gate.audit_job_id, "finding": finding},
            )

    def _guardrail_text(self, workflow: WorkflowRun) -> str:
        chunks = [
            f"intent: {workflow.intent}",
            f"prompt: {workflow.prompt}",
            f"contract_source: {workflow.contract_source[:4000]}",
            f"vuln_report: {workflow.vuln_report}",
        ]
        return "\n\n".join(chunks)

    def _vuln_report_from_gate(self, gate: AuditGateResult | None) -> dict[str, Any]:
        if gate is None:
            return {}
        return {
            "severity": gate.risk_level,
            "summary": gate.summary,
            "findings": gate.blocking_findings,
            "final_report": gate.final_report,
        }

    def _confidence_from_gate(self, gate: AuditGateResult) -> float | None:
        report = gate.final_report or {}
        for key in ("confidence", "judge_confidence", "audit_confidence"):
            try:
                value = report.get(key)
                if value is not None and value != "":
                    return float(value)
            except (TypeError, ValueError):
                continue
        if gate.status == "passed":
            return 0.75
        if gate.status == "failed" and gate.risk_level in ("high", "critical"):
            return 0.7
        return 0.55

    def _confidence_from_debate(self, summary: dict[str, Any]) -> float:
        judge = summary.get("judge") if isinstance(summary, dict) else {}
        if isinstance(judge, dict):
            try:
                return float(judge.get("confidence") or 0.7)
            except (TypeError, ValueError):
                return 0.7
        return 0.5

    def list_patterns_api(self) -> list[dict[str, Any]]:
        """Return the list of supported contract patterns."""
        return list_supported_patterns()


def _gate_from_dict(data: dict[str, Any], *, default_audit_job_id: int | None = None) -> AuditGateResult:
    return AuditGateResult(
        status=str(data.get("status") or "needs_review"),
        risk_level=str(data.get("risk_level") or "unknown"),
        summary=str(data.get("summary") or "Audit gate result is unavailable."),
        blocking_findings=data.get("blocking_findings") if isinstance(data.get("blocking_findings"), list) else [],
        audit_job_id=int(data.get("audit_job_id") or default_audit_job_id or 0),
        final_report=data.get("final_report") if isinstance(data.get("final_report"), dict) else {},
    )
