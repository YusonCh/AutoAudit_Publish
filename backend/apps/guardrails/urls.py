from django.urls import path

from .views import list_logs


urlpatterns = [
    path("logs/", list_logs, name="guardrail-log-list"),
]
