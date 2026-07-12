from django.urls import path

from .views import health, metrics, llm_usage, job_stats

urlpatterns = [
    path("health/", health, name="health"),
    path("metrics/", metrics, name="ops_metrics"),
    path("llm-usage/", llm_usage, name="ops_llm_usage"),
    path("job-stats/", job_stats, name="ops_job_stats"),
]

