from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True
    dependencies = [
        ("projects", "__first__"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="Artifact",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name", models.CharField(max_length=255)),
                ("artifact_type", models.CharField(choices=[("poc", "PoC 测试代码"), ("report", "审计报告"), ("contract", "合约代码"), ("package", "完整代码包"), ("other", "其他")], default="other", max_length=16)),
                ("content", models.TextField(blank=True, default="")),
                ("file_path", models.CharField(blank=True, default="", max_length=512)),
                ("size_bytes", models.IntegerField(default=0)),
                ("source_type", models.CharField(blank=True, default="", max_length=16)),
                ("source_id", models.BigIntegerField(blank=True, null=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("owner", models.ForeignKey(blank=True, null=True, on_delete=models.SET_NULL, to=settings.AUTH_USER_MODEL)),
                ("project", models.ForeignKey(blank=True, null=True, on_delete=models.SET_NULL, related_name="artifacts", to="projects.project")),
            ],
            options={"ordering": ["-created_at"]},
        ),
    ]
