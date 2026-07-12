from __future__ import annotations

from rest_framework import serializers

from .models import EvidenceItem, WorkflowRun, WorkflowStep


class WorkflowRunCreateSerializer(serializers.Serializer):
    intent = serializers.ChoiceField(choices=WorkflowRun.Intent.choices)
    prompt = serializers.CharField(required=False, allow_blank=True, default="")
    contract_source = serializers.CharField(required=False, allow_blank=True, default="")
    vuln_report = serializers.JSONField(required=False, default=dict)
    options = serializers.JSONField(required=False, default=dict)

    def validate(self, attrs):
        intent = attrs["intent"]
        prompt = attrs.get("prompt", "")
        contract_source = attrs.get("contract_source", "")
        vuln_report = attrs.get("vuln_report") or {}

        if intent == WorkflowRun.Intent.GENERATION and len(prompt.strip()) < 10:
            raise serializers.ValidationError({"prompt": "Generation workflow requires a prompt with at least 10 characters."})
        if intent == WorkflowRun.Intent.AUDIT and not contract_source.strip():
            raise serializers.ValidationError({"contract_source": "Audit workflow requires contract_source."})
        if intent == WorkflowRun.Intent.FIX and not contract_source.strip():
            raise serializers.ValidationError({"contract_source": "Fix workflow requires contract_source."})
        if intent == WorkflowRun.Intent.FIX and not isinstance(vuln_report, dict):
            raise serializers.ValidationError({"vuln_report": "vuln_report must be an object."})
        if intent == WorkflowRun.Intent.FULL_REVIEW and not (prompt.strip() or contract_source.strip()):
            raise serializers.ValidationError({"detail": "Full review requires either prompt or contract_source."})
        return attrs


class WorkflowStepSerializer(serializers.ModelSerializer):
    class Meta:
        model = WorkflowStep
        fields = [
            "id",
            "seq",
            "step_type",
            "status",
            "input_ref",
            "output_ref",
            "summary",
            "started_at",
            "finished_at",
        ]
        read_only_fields = fields


class EvidenceItemSerializer(serializers.ModelSerializer):
    class Meta:
        model = EvidenceItem
        fields = [
            "id",
            "source",
            "claim",
            "evidence",
            "severity",
            "confidence",
            "metadata",
            "created_at",
        ]
        read_only_fields = fields


class WorkflowRunSerializer(serializers.ModelSerializer):
    steps = WorkflowStepSerializer(many=True, read_only=True)
    evidence_items = EvidenceItemSerializer(many=True, read_only=True)

    class Meta:
        model = WorkflowRun
        fields = [
            "id",
            "creator",
            "intent",
            "status",
            "final_decision",
            "prompt",
            "contract_source",
            "vuln_report",
            "options",
            "risk_score",
            "risk_level",
            "planner_reason",
            "final_summary",
            "generation_job",
            "fix_job",
            "audit_job",
            "debate_room",
            "steps",
            "evidence_items",
            "created_at",
            "started_at",
            "finished_at",
            "updated_at",
        ]
        read_only_fields = [
            "id",
            "creator",
            "status",
            "final_decision",
            "risk_score",
            "risk_level",
            "planner_reason",
            "final_summary",
            "generation_job",
            "fix_job",
            "audit_job",
            "debate_room",
            "steps",
            "evidence_items",
            "created_at",
            "started_at",
            "finished_at",
            "updated_at",
        ]


class WorkflowRunListSerializer(serializers.ModelSerializer):
    class Meta:
        model = WorkflowRun
        fields = [
            "id",
            "intent",
            "status",
            "final_decision",
            "risk_score",
            "risk_level",
            "planner_reason",
            "final_summary",
            "generation_job",
            "fix_job",
            "audit_job",
            "debate_room",
            "created_at",
            "started_at",
            "finished_at",
            "updated_at",
        ]
        read_only_fields = fields

