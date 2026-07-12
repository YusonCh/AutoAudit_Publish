from django.contrib.auth.models import User
from django.core.management.base import BaseCommand

# Default test account for local/development environments only.
DEMO_USERNAME = "test"
DEMO_PASSWORD = "test123456"
DEMO_EMAIL = "test@example.com"


class Command(BaseCommand):
    help = f"Create or reset demo user: username {DEMO_USERNAME}, password {DEMO_PASSWORD}"

    def handle(self, *args, **options):
        user, created = User.objects.get_or_create(
            username=DEMO_USERNAME,
            defaults={"email": DEMO_EMAIL},
        )
        user.set_password(DEMO_PASSWORD)
        if not user.email:
            user.email = DEMO_EMAIL
        user.save()
        if created:
            self.stdout.write(self.style.SUCCESS(f"Created user {DEMO_USERNAME} / {DEMO_PASSWORD}"))
        else:
            self.stdout.write(self.style.WARNING(f"Reset password for user {DEMO_USERNAME} to {DEMO_PASSWORD}"))
