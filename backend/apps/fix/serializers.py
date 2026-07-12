from __future__ import annotations

from rest_framework import serializers

from .models import FixEvent, FixJob


class FixJobCreateSerializer(serializers.Serializer):
    audit_job_id = serializers.IntegerField(required=True, allow_null=False)
    original_contract = serializers.CharField(required=False, allow_blank=True, default="")
    vuln_report = serializers.JSONField(required=False, default=dict)
    output_mode = serializers.ChoiceField(
        choices=["patch", "advice"],
        required=False,
        default="patch",
    )


class FixJobSerializer(serializers.ModelSerializer):
    class Meta:
        model = FixJob
        fields = [
            "id", "creator", "audit_job", "contract_id", "contract_summary", "status",
            "original_contract", "vuln_report", "fix_plan",
            "fixed_contract", "fix_patch",
            "re_audit_result", "final_report", "error_message",
            "post_audit_job", "audit_gate_status", "audit_gate_summary",
            "project_id", "created_at", "started_at", "finished_at",
            "pattern_id", "issue_class", "repairable", "refusal_reason",
            "suggestions_json", "output_mode",
        ]
        read_only_fields = [
            "id", "creator", "status", "fix_plan",
            "fixed_contract", "fix_patch", "re_audit_result",
            "final_report", "error_message", "post_audit_job",
            "audit_gate_status", "audit_gate_summary",
            "created_at", "started_at", "finished_at",
            "pattern_id", "issue_class", "repairable", "refusal_reason",
            "suggestions_json", "output_mode",
        ]


class FixEventSerializer(serializers.ModelSerializer):
    class Meta:
        model = FixEvent
        fields = ["id", "seq", "level", "source", "message", "payload_json", "ts"]
        read_only_fields = fields
