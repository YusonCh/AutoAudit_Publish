from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    dependencies = [
        ("agent_router", "0002_agentdispatch_router_used_fallback"),
        ("audits", "0005_auditjob_contract_summary"),
        ("fix", "0003_fixjob_contract_summary"),
        ("generation", "0003_generationjob_contract_summary"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="AgentRun",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("instruction", models.TextField(blank=True, default="")),
                ("input_summary", models.CharField(blank=True, default="", max_length=255)),
                ("status", models.CharField(choices=[("created", "Created"), ("routing", "Routing"), ("validating", "Validating"), ("dispatching", "Dispatching"), ("dispatched", "Dispatched"), ("running", "Running"), ("waiting_input", "Waiting Input"), ("succeeded", "Succeeded"), ("rejected", "Rejected"), ("failed", "Failed"), ("cancelled", "Cancelled")], default="created", max_length=32)),
                ("current_phase", models.CharField(choices=[("intake", "Intake"), ("routing", "Routing"), ("validation", "Validation"), ("dispatch", "Dispatch"), ("audit", "Audit"), ("generation", "Generation"), ("fix", "Fix"), ("sandbox", "Sandbox"), ("reporting", "Reporting"), ("completed", "Completed")], default="intake", max_length=32)),
                ("current_node", models.CharField(blank=True, default="", max_length=64)),
                ("progress", models.PositiveSmallIntegerField(default=0)),
                ("selected_workflow", models.CharField(blank=True, default="", max_length=64)),
                ("validated_workflow", models.CharField(blank=True, default="", max_length=64)),
                ("error_type", models.CharField(blank=True, default="", max_length=64)),
                ("error_message", models.TextField(blank=True, default="")),
                ("state_snapshot", models.JSONField(blank=True, default=dict)),
                ("started_at", models.DateTimeField(blank=True, null=True)),
                ("finished_at", models.DateTimeField(blank=True, null=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                ("audit_job", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="agent_runs", to="audits.auditjob")),
                ("creator", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="agent_runs", to=settings.AUTH_USER_MODEL)),
                ("dispatch", models.OneToOneField(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="agent_run", to="agent_router.agentdispatch")),
                ("fix_job", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="agent_runs", to="fix.fixjob")),
                ("generation_job", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="agent_runs", to="generation.generationjob")),
            ],
        ),
        migrations.CreateModel(
            name="AgentRunStep",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("seq", models.PositiveIntegerField()),
                ("status", models.CharField(blank=True, default="", max_length=32)),
                ("phase", models.CharField(blank=True, default="", max_length=32)),
                ("node", models.CharField(blank=True, default="", max_length=64)),
                ("message", models.TextField(blank=True, default="")),
                ("payload_json", models.JSONField(blank=True, default=dict)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("run", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="steps", to="agent_router.agentrun")),
            ],
        ),
        migrations.AddIndex(
            model_name="agentrun",
            index=models.Index(fields=["creator", "-created_at"], name="agent_run_creator_4d7d84_idx"),
        ),
        migrations.AddIndex(
            model_name="agentrun",
            index=models.Index(fields=["status", "-updated_at"], name="agent_run_status_0799bd_idx"),
        ),
        migrations.AddIndex(
            model_name="agentrun",
            index=models.Index(fields=["validated_workflow", "-created_at"], name="agent_run_wf_4c8d8a_idx"),
        ),
        migrations.AddIndex(
            model_name="agentrun",
            index=models.Index(fields=["current_phase", "current_node"], name="agent_run_phase_node_idx"),
        ),
        migrations.AlterUniqueTogether(
            name="agentrunstep",
            unique_together={("run", "seq")},
        ),
        migrations.AddIndex(
            model_name="agentrunstep",
            index=models.Index(fields=["run", "seq"], name="agent_step_run_seq_idx"),
        ),
    ]
