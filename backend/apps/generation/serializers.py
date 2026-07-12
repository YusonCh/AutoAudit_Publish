from __future__ import annotations

from rest_framework import serializers

from .models import GenerationEvent, GenerationJob


class GenerationJobCreateSerializer(serializers.Serializer):
    input_description = serializers.CharField(required=True, min_length=10)
    pattern_id = serializers.CharField(required=False, allow_blank=True, default="")
    mode = serializers.ChoiceField(
        choices=["draft", "patterned"],
        required=False,
        default="draft",
    )


class GenerationJobSerializer(serializers.ModelSerializer):
    class Meta:
        model = GenerationJob
        fields = [
            "id", "creator", "contract_id", "contract_summary", "status", "input_description",
            "generated_contract", "generated_test", "generated_deploy",
            "sandbox_result", "final_package", "error_message",
            "post_audit_job", "audit_gate_status", "audit_gate_summary",
            "project_id", "created_at", "started_at", "finished_at",
            "pattern_id", "pattern_confidence", "support_status", "refusal_reason", "draft_status", "output_mode",
        ]
        read_only_fields = [
            "id", "creator", "status", "generated_contract",
            "generated_test", "generated_deploy", "sandbox_result",
            "final_package", "error_message", "post_audit_job",
            "audit_gate_status", "audit_gate_summary", "created_at",
            "started_at", "finished_at",
            "pattern_id", "pattern_confidence", "support_status", "refusal_reason", "draft_status", "output_mode",
        ]


class GenerationEventSerializer(serializers.ModelSerializer):
    class Meta:
        model = GenerationEvent
        fields = ["id", "seq", "level", "source", "message", "payload_json", "ts"]
        read_only_fields = fields
