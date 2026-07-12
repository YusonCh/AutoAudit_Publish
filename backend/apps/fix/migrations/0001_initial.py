from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True
    dependencies = [
        ("audits", "0001_initial"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="FixJob",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("status", models.CharField(choices=[("queued", "Queued"), ("running", "Running"), ("succeeded", "Succeeded"), ("failed", "Failed"), ("cancelled", "Cancelled")], default="queued", max_length=20)),
                ("original_contract", models.TextField()),
                ("vuln_report", models.JSONField(blank=True, default=None, null=True)),
                ("fix_plan", models.TextField(blank=True, default="")),
                ("fixed_contract", models.TextField(blank=True, default="")),
                ("fix_patch", models.TextField(blank=True, default="")),
                ("re_audit_result", models.JSONField(blank=True, default=None, null=True)),
                ("final_report", models.JSONField(blank=True, default=None, null=True)),
                ("error_message", models.TextField(blank=True, default="")),
                ("project_id", models.BigIntegerField(blank=True, null=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("started_at", models.DateTimeField(blank=True, null=True)),
                ("finished_at", models.DateTimeField(blank=True, null=True)),
                ("audit_job", models.ForeignKey(blank=True, null=True, on_delete=models.SET_NULL, related_name="fix_jobs", to="audits.auditjob")),
                ("creator", models.ForeignKey(blank=True, null=True, on_delete=models.SET_NULL, to=settings.AUTH_USER_MODEL)),
            ],
        ),
        migrations.CreateModel(
            name="FixEvent",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("seq", models.BigIntegerField()),
                ("level", models.CharField(default="info", max_length=16)),
                ("source", models.CharField(default="system", max_length=16)),
                ("message", models.TextField()),
                ("payload_json", models.JSONField(blank=True, default=dict)),
                ("ts", models.DateTimeField(auto_now_add=True)),
                ("job", models.ForeignKey(on_delete=models.CASCADE, related_name="events", to="fix.fixjob")),
            ],
            options={
                "indexes": [models.Index(fields=["job", "seq"], name="fix_fixeven_job_id_9bc327_idx")],
            },
        ),
    ]
