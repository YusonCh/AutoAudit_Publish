from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("agent_router", "0001_initial"),
    ]

    operations = [
        migrations.AddField(
            model_name="agentdispatch",
            name="router_used_fallback",
            field=models.BooleanField(default=False),
        ),
    ]

