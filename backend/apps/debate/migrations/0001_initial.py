from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    initial = True

    dependencies = [
        ("audits", "0005_auditjob_contract_summary"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="DebateRoom",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("status", models.CharField(choices=[("queued", "Queued"), ("running", "Running"), ("succeeded", "Succeeded"), ("failed", "Failed"), ("skipped", "Skipped")], default="queued", max_length=20)),
                ("summary", models.JSONField(blank=True, default=dict)),
                ("error_message", models.TextField(blank=True, default="")),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("started_at", models.DateTimeField(blank=True, null=True)),
                ("finished_at", models.DateTimeField(blank=True, null=True)),
                ("audit_job", models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, related_name="debate_room", to="audits.auditjob")),
                ("creator", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="debate_rooms", to=settings.AUTH_USER_MODEL)),
            ],
            options={
                "ordering": ["-created_at"],
                "indexes": [
                    models.Index(fields=["creator", "-created_at"], name="debate_creator_created_idx"),
                    models.Index(fields=["status", "-created_at"], name="debate_status_created_idx"),
                ],
            },
        ),
        migrations.CreateModel(
            name="DebateMessage",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("seq", models.PositiveIntegerField()),
                ("role", models.CharField(choices=[("attacker", "Attacker"), ("defender", "Defender"), ("judge", "Judge"), ("system", "System")], max_length=16)),
                ("content", models.TextField()),
                ("payload_json", models.JSONField(blank=True, default=dict)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("room", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="messages", to="debate.debateroom")),
            ],
            options={
                "ordering": ["seq", "id"],
                "indexes": [
                    models.Index(fields=["room", "seq"], name="debate_msg_room_seq_idx"),
                    models.Index(fields=["role", "-created_at"], name="debate_msg_role_created_idx"),
                ],
                "unique_together": {("room", "seq")},
            },
        ),
    ]
