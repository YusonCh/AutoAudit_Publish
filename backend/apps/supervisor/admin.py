from __future__ import annotations

from django.contrib import admin

from .models import SupervisorReview


@admin.register(SupervisorReview)
class SupervisorReviewAdmin(admin.ModelAdmin):
    list_display = [
        "id",
        "agent_run_id",
        "phase",
        "verdict",
        "severity",
        "mode",
        "signal_count",
        "deep_review_triggered",
        "created_at",
    ]
    list_filter = ["verdict", "severity", "mode", "phase", "deep_review_triggered"]
    search_fields = ["summary", "agent_run_id"]
    readonly_fields = [
        "matched_rules", "rule_violations", "signals",
        "deep_review_result", "created_at",
    ]
    fieldsets = (
        ("Verdict", {"fields": ("verdict", "severity", "summary", "mode")}),
        ("Relations", {"fields": ("agent_run", "step", "phase", "node")}),
        ("Layer 1", {"fields": ("matched_rules", "rule_violations")}),
        ("Layer 2", {"fields": ("signals", "signal_count")}),
        ("Layer 3", {"fields": ("deep_review_triggered", "deep_review_result")}),
    )
