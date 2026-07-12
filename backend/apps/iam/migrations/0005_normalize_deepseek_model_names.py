from django.db import migrations, models


MODEL_RENAMES = {
    "v4-flash": "deepseek-v4-flash",
    "v4-pro": "deepseek-v4-pro",
}


def forwards(apps, schema_editor):
    UserLLMConfig = apps.get_model("iam", "UserLLMConfig")
    for old_model, new_model in MODEL_RENAMES.items():
        UserLLMConfig.objects.filter(model_name=old_model).update(model_name=new_model)


def backwards(apps, schema_editor):
    UserLLMConfig = apps.get_model("iam", "UserLLMConfig")
    for old_model, new_model in MODEL_RENAMES.items():
        UserLLMConfig.objects.filter(model_name=new_model).update(model_name=old_model)


class Migration(migrations.Migration):

    dependencies = [
        ("iam", "0004_alter_userllmconfig_provider"),
    ]

    operations = [
        migrations.AlterField(
            model_name="userllmconfig",
            name="model_name",
            field=models.CharField(default="deepseek-v4-flash", max_length=96),
        ),
        migrations.RunPython(forwards, backwards),
    ]
