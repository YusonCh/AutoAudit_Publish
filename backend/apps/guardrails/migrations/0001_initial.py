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
            name="GuardrailLog",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("guest_id", models.CharField(blank=True, default="", max_length=64)),
                ("app", models.CharField(max_length=32)),
                ("workflow", models.CharField(blank=True, default="", max_length=64)),
                ("node", models.CharField(blank=True, default="", max_length=64)),
                ("risk_level", models.CharField(choices=[("low", "Low"), ("medium", "Medium"), ("high", "High")], max_length=16)),
                ("action", models.CharField(choices=[("allow", "Allow"), ("sanitize", "Sanitize"), ("block", "Block")], max_length=16)),
                ("source", models.CharField(choices=[("rules", "Rules"), ("classifier", "Classifier"), ("rules_and_classifier", "Rules and Classifier")], max_length=32)),
                ("risk_score", models.PositiveSmallIntegerField(default=0)),
                ("categories", models.JSONField(blank=True, default=list)),
                ("matched_rules", models.JSONField(blank=True, default=list)),
                ("classifier_model", models.CharField(blank=True, default="", max_length=96)),
                ("classifier_reason", models.TextField(blank=True, default="")),
                ("classifier_confidence", models.FloatField(blank=True, null=True)),
                ("original_excerpt", models.TextField(blank=True, default="")),
                ("sanitized_excerpt", models.TextField(blank=True, default="")),
                ("content_hash", models.CharField(db_index=True, max_length=64)),
                ("blocked_reason", models.CharField(blank=True, default="", max_length=255)),
                ("metadata", models.JSONField(blank=True, default=dict)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("user", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="guardrail_logs", to=settings.AUTH_USER_MODEL)),
            ],
            options={
                "ordering": ["-created_at"],
                "indexes": [
                    models.Index(fields=["app", "-created_at"], name="guard_app_created_idx"),
                    models.Index(fields=["action", "-created_at"], name="guard_action_created_idx"),
                    models.Index(fields=["risk_level", "-created_at"], name="guard_risk_created_idx"),
                    models.Index(fields=["user", "-created_at"], name="guard_user_created_idx"),
                ],
            },
        ),
    ]
