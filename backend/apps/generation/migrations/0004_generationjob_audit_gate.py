from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    dependencies = [
        ("audits", "0006_auditjob_gate_fields"),
        ("generation", "0003_generationjob_contract_summary"),
    ]

    operations = [
        migrations.AlterField(
            model_name="generationjob",
            name="status",
            field=models.CharField(
                choices=[
                    ("queued", "Queued"),
                    ("running", "Running"),
                    ("succeeded", "Succeeded"),
                    ("failed", "Failed"),
                    ("cancelled", "Cancelled"),
                    ("needs_review", "Needs Review"),
                ],
                default="queued",
                max_length=20,
            ),
        ),
        migrations.AddField(
            model_name="generationjob",
            name="post_audit_job",
            field=models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="generation_gate_jobs", to="audits.auditjob"),
        ),
        migrations.AddField(
            model_name="generationjob",
            name="audit_gate_status",
            field=models.CharField(blank=True, default="", max_length=32),
        ),
        migrations.AddField(
            model_name="generationjob",
            name="audit_gate_summary",
            field=models.JSONField(blank=True, default=None, null=True),
        ),
    ]
