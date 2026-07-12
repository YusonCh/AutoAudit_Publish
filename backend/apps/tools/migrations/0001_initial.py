from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True
    dependencies = []

    operations = [
        migrations.CreateModel(
            name="ToolDefinition",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name", models.CharField(max_length=128, unique=True)),
                ("display_name", models.CharField(blank=True, default="", max_length=255)),
                ("description", models.TextField(blank=True, default="")),
                ("schema_json", models.JSONField(blank=True, default=dict)),
                ("handler_path", models.CharField(blank=True, default="", max_length=512)),
                ("category", models.CharField(choices=[("sandbox", "sandbox"), ("llm", "大模型"), ("rag", "知识检索"), ("utility", "工具"), ("other", "其他")], default="other", max_length=32)),
                ("is_active", models.BooleanField(default=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
            ],
            options={"ordering": ["category", "name"]},
        ),
    ]
