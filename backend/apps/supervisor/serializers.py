from __future__ import annotations

from rest_framework import serializers

from .models import SupervisorReview


class SupervisorReviewSerializer(serializers.ModelSerializer):
    agent_run_id = serializers.IntegerField(read_only=True)
    step_id = serializers.IntegerField(read_only=True, allow_null=True)

    class Meta:
        model = SupervisorReview
        fields = [
            "id",
            "agent_run_id",
            "step_id",
            "matched_rules",
            "rule_violations",
            "signals",
            "signal_count",
            "deep_review_triggered",
            "deep_review_result",
            "verdict",
            "severity",
            "summary",
            "mode",
            "phase",
            "node",
            "created_at",
        ]
        read_only_fields = fields


class SupervisorSummarySerializer(serializers.Serializer):
    """Run-level supervisor summary for quick frontend display."""
    run_id = serializers.IntegerField()
    total_reviews = serializers.IntegerField()
    pass_count = serializers.IntegerField()
    warn_count = serializers.IntegerField()
    block_count = serializers.IntegerField()
    latest_verdict = serializers.CharField()
    latest_severity = serializers.CharField()
    latest_summary = serializers.CharField(allow_blank=True)
    has_blocks = serializers.BooleanField()
