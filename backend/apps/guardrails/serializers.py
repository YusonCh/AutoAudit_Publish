from __future__ import annotations

from rest_framework import serializers

from .models import GuardrailLog


class GuardrailLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = GuardrailLog
        fields = [
            "id",
            "app",
            "workflow",
            "node",
            "risk_level",
            "action",
            "source",
            "risk_score",
            "categories",
            "matched_rules",
            "classifier_model",
            "classifier_reason",
            "classifier_confidence",
            "original_excerpt",
            "sanitized_excerpt",
            "content_hash",
            "blocked_reason",
            "metadata",
            "created_at",
        ]
        read_only_fields = fields
