from django.contrib import admin

from .models import AgentDispatch, AgentRun, AgentRunStep


@admin.register(AgentDispatch)
class AgentDispatchAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "creator",
        "status",
        "llm_selected_workflow",
        "router_used_fallback",
        "validated_workflow",
        "correction_applied",
        "target_job_type",
        "target_job_id",
        "created_at",
    )
    list_filter = (
        "status",
        "llm_selected_workflow",
        "router_used_fallback",
        "validated_workflow",
        "correction_applied",
        "target_job_type",
    )
    search_fields = (
        "instruction",
        "llm_reason",
        "correction_reason",
        "error_message",
    )
    readonly_fields = (
        "created_at",
        "updated_at",
    )


class AgentRunStepInline(admin.TabularInline):
    model = AgentRunStep
    extra = 0
    can_delete = False
    readonly_fields = (
        "seq",
        "status",
        "phase",
        "node",
        "message",
        "payload_json",
        "created_at",
    )


@admin.register(AgentRun)
class AgentRunAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "creator",
        "status",
        "current_phase",
        "current_node",
        "progress",
        "validated_workflow",
        "audit_job_id",
        "generation_job_id",
        "fix_job_id",
        "updated_at",
    )
    list_filter = (
        "status",
        "current_phase",
        "selected_workflow",
        "validated_workflow",
        "created_at",
    )
    search_fields = (
        "instruction",
        "input_summary",
        "current_node",
        "error_message",
    )
    readonly_fields = (
        "created_at",
        "updated_at",
        "started_at",
        "finished_at",
    )
    inlines = [AgentRunStepInline]


@admin.register(AgentRunStep)
class AgentRunStepAdmin(admin.ModelAdmin):
    list_display = ("id", "run", "seq", "status", "phase", "node", "created_at")
    list_filter = ("status", "phase", "node", "created_at")
    search_fields = ("message", "node", "run__instruction")
    readonly_fields = ("created_at",)
