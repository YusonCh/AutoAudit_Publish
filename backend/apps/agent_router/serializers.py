from __future__ import annotations

from rest_framework import serializers

from .models import AgentDispatch, AgentRun, AgentRunStep


class AgentDispatchRequestSerializer(serializers.Serializer):
    instruction = serializers.CharField(required=True, min_length=1)
    contract_source = serializers.CharField(required=False, allow_blank=True, default="")
    requirements_text = serializers.CharField(required=False, allow_blank=True, default="")
    vuln_report = serializers.JSONField(required=False, allow_null=True, default=None)
    audit_job_id = serializers.IntegerField(required=False, allow_null=True)
    preferred_mode = serializers.ChoiceField(
        choices=("quick", "deep"), required=False, default="deep"
    )
    allow_auto_correction = serializers.BooleanField(required=False, default=True)


class AgentDispatchSerializer(serializers.ModelSerializer):
    class Meta:
        model = AgentDispatch
        fields = [
            "id",
            "instruction",
            "input_summary",
            "llm_selected_workflow",
            "llm_intent",
            "llm_confidence",
            "llm_reason",
            "llm_missing_inputs",
            "router_used_fallback",
            "validated_workflow",
            "correction_applied",
            "correction_reason",
            "status",
            "next_action",
            "suggested_workflow",
            "target_job_type",
            "target_job_id",
            "error_type",
            "error_message",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields


class AgentRunStepSerializer(serializers.ModelSerializer):
    class Meta:
        model = AgentRunStep
        fields = [
            "id",
            "seq",
            "status",
            "phase",
            "node",
            "message",
            "payload_json",
            "created_at",
        ]
        read_only_fields = fields


class AgentRunSerializer(serializers.ModelSerializer):
    steps = AgentRunStepSerializer(many=True, read_only=True)
    dispatch_id = serializers.IntegerField(source="dispatch.id", read_only=True)
    audit_job_id = serializers.IntegerField(read_only=True)
    generation_job_id = serializers.IntegerField(read_only=True)
    fix_job_id = serializers.IntegerField(read_only=True)

    class Meta:
        model = AgentRun
        fields = [
            "id",
            "dispatch_id",
            "instruction",
            "input_summary",
            "status",
            "current_phase",
            "current_node",
            "progress",
            "selected_workflow",
            "validated_workflow",
            "audit_job_id",
            "generation_job_id",
            "fix_job_id",
            "error_type",
            "error_message",
            "state_snapshot",
            "started_at",
            "finished_at",
            "created_at",
            "updated_at",
            "steps",
        ]
        read_only_fields = fields
