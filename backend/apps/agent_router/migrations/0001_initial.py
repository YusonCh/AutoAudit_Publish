# Generated manually for the Agent Router MVP.

from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    initial = True

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="AgentDispatch",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("instruction", models.TextField()),
                ("input_summary", models.CharField(blank=True, default="", max_length=255)),
                ("llm_selected_workflow", models.CharField(blank=True, default="", max_length=64)),
                ("llm_intent", models.CharField(blank=True, default="", max_length=64)),
                ("llm_confidence", models.FloatField(blank=True, null=True)),
                ("llm_reason", models.TextField(blank=True, default="")),
                ("llm_missing_inputs", models.JSONField(blank=True, default=list)),
                ("validated_workflow", models.CharField(blank=True, default="", max_length=64)),
                ("correction_applied", models.BooleanField(default=False)),
                ("correction_reason", models.TextField(blank=True, default="")),
                ("status", models.CharField(choices=[("accepted", "Accepted"), ("dispatched", "Dispatched"), ("rejected", "Rejected"), ("failed", "Failed")], default="accepted", max_length=32)),
                ("next_action", models.CharField(blank=True, default="", max_length=64)),
                ("suggested_workflow", models.CharField(blank=True, default="", max_length=64)),
                ("target_job_type", models.CharField(blank=True, default="", max_length=32)),
                ("target_job_id", models.PositiveIntegerField(blank=True, null=True)),
                ("error_type", models.CharField(blank=True, default="", max_length=64)),
                ("error_message", models.TextField(blank=True, default="")),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                ("creator", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, to=settings.AUTH_USER_MODEL)),
            ],
        ),
        migrations.AddIndex(
            model_name="agentdispatch",
            index=models.Index(fields=["creator", "-created_at"], name="agent_route_creator_5fb13e_idx"),
        ),
        migrations.AddIndex(
            model_name="agentdispatch",
            index=models.Index(fields=["status", "-created_at"], name="agent_route_status_030661_idx"),
        ),
        migrations.AddIndex(
            model_name="agentdispatch",
            index=models.Index(fields=["target_job_type", "target_job_id"], name="agent_route_target_27a1e6_idx"),
        ),
    ]

