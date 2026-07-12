from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    dependencies = [
        ("iam", "0002_userllmconfig_defaultllmusage"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.AlterField(
            model_name="defaultllmusage",
            name="app",
            field=models.CharField(
                choices=[
                    ("audit", "audit"),
                    ("generation", "generate"),
                    ("fix", "fix"),
                    ("chat", "Chat"),
                    ("router", "Router"),
                ],
                max_length=16,
            ),
        ),
        migrations.AlterField(
            model_name="usagerecord",
            name="app",
            field=models.CharField(
                choices=[
                    ("audit", "audit"),
                    ("generation", "generate"),
                    ("fix", "fix"),
                    ("chat", "Chat"),
                    ("router", "Router"),
                ],
                max_length=16,
            ),
        ),
        migrations.CreateModel(
            name="LLMCallLog",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("app", models.CharField(default="", max_length=32)),
                ("workflow", models.CharField(blank=True, default="", max_length=64)),
                ("node", models.CharField(blank=True, default="", max_length=64)),
                ("model", models.CharField(default="unknown", max_length=96)),
                ("provider", models.CharField(blank=True, default="", max_length=24)),
                ("source", models.CharField(blank=True, default="", max_length=24)),
                ("base_url", models.CharField(blank=True, default="", max_length=255)),
                ("tokens_in", models.IntegerField(default=0)),
                ("tokens_out", models.IntegerField(default=0)),
                ("latency_ms", models.IntegerField(default=0)),
                ("success", models.BooleanField(default=True)),
                ("error_type", models.CharField(blank=True, default="", max_length=64)),
                ("error_message", models.TextField(blank=True, default="")),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("user", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="llm_call_logs", to=settings.AUTH_USER_MODEL)),
            ],
            options={
                "indexes": [
                    models.Index(fields=["user", "-created_at"], name="iam_llmcall_user_id_50c87b_idx"),
                    models.Index(fields=["app", "-created_at"], name="iam_llmcall_app_5c7a56_idx"),
                    models.Index(fields=["workflow", "node"], name="iam_llmcall_wf_node_idx"),
                ],
            },
        ),
    ]
