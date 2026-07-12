from rest_framework import serializers

from .models import AuditEvent, AuditJob


class AuditJobCreateSerializer(serializers.Serializer):
    input_contract = serializers.CharField()
    mode = serializers.ChoiceField(
        choices=("quick", "deep"),
        default="deep",
        help_text="quick=fast mode without Docker PoC execution; deep=Docker Foundry executes forge",
    )
    model_id = serializers.CharField(
        required=False,
        default="",
        allow_blank=True,
        help_text="Optional LLM model ID from SUPPORTED_LLM_MODELS. Leave blank to use the backend default model.",
    )


class AuditJobSerializer(serializers.ModelSerializer):
    class Meta:
        model = AuditJob
        fields = [
            "id",
            "status",
            "mode",
            "model_id",
            "contract_id",
            "contract_summary",
            "source_type",
            "source_id",
            "gate_context",
            "gate_status",
            "gate_summary",
            "created_at",
            "started_at",
            "finished_at",
            "input_contract",
        ]


class AuditEventSerializer(serializers.ModelSerializer):
    class Meta:
        model = AuditEvent
        fields = ["seq", "level", "source", "message", "payload_json", "ts"]
