from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("audits", "0005_auditjob_contract_summary"),
    ]

    operations = [
        migrations.AddField(
            model_name="auditjob",
            name="source_type",
            field=models.CharField(blank=True, default="", max_length=32),
        ),
        migrations.AddField(
            model_name="auditjob",
            name="source_id",
            field=models.BigIntegerField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="auditjob",
            name="gate_context",
            field=models.CharField(blank=True, default="", max_length=32),
        ),
        migrations.AddField(
            model_name="auditjob",
            name="gate_status",
            field=models.CharField(blank=True, default="", max_length=32),
        ),
        migrations.AddField(
            model_name="auditjob",
            name="gate_summary",
            field=models.JSONField(blank=True, default=None, null=True),
        ),
    ]
