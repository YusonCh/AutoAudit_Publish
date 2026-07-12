from __future__ import annotations

from django.urls import path

from . import views

urlpatterns = [
    path("", views.list_reviews, name="supervisor-list"),
    path("<int:review_id>/", views.get_review, name="supervisor-detail"),
    path("run/<int:run_id>/summary/", views.run_summary, name="supervisor-run-summary"),
    path("dashboard/", views.dashboard, name="supervisor-dashboard"),
]
