from __future__ import annotations

from django.urls import path

from . import views


urlpatterns = [
    path("", views.workflow_list_create, name="workflow-list-create"),
    path("<int:workflow_id>/", views.get_workflow, name="workflow-detail"),
    path("<int:workflow_id>/steps/", views.list_workflow_steps, name="workflow-steps"),
    path("<int:workflow_id>/evidence/", views.list_workflow_evidence, name="workflow-evidence"),
    path("patterns/", views.list_supported_patterns_view, name="workflow-patterns"),
]
