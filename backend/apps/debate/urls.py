from django.urls import path

from .views import get_audit_debate, list_debates


urlpatterns = [
    path("", list_debates, name="debate-list"),
    path("audit/<int:audit_job_id>/", get_audit_debate, name="audit-debate-detail"),
]
