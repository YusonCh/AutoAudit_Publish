from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("generation", "0005_generationjob_draft_status_generationjob_output_mode_and_more"),
    ]

    operations = [
        migrations.AlterField(
            model_name="generationjob",
            name="output_mode",
            field=models.CharField(blank=True, default="draft", max_length=16),
        ),
    ]
