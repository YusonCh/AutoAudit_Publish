from django.urls import path

from . import views


urlpatterns = [
    # Dispatch
    path("dispatch/", views.dispatch_agent, name="agent-dispatch"),
    path("dispatches/", views.list_dispatches, name="agent-dispatch-list"),
    path("dispatches/<int:dispatch_id>/", views.get_dispatch, name="agent-dispatch-detail"),
    # Runs
    path("runs/", views.list_runs, name="agent-run-list"),
    path("runs/<int:run_id>/", views.get_run, name="agent-run-detail"),
    # HITL
    path("runs/<int:run_id>/pause/", views.pause_run, name="agent-run-pause"),
    path("runs/<int:run_id>/resume/", views.resume_run, name="agent-run-resume"),
    # Reviews
    path("reviews/", views.list_reviews, name="agent-review-list"),
    path("reviews/<int:review_id>/", views.get_review, name="agent-review-detail"),
    path("reviews/<int:review_id>/approve/", views.approve_review, name="agent-review-approve"),
    path("reviews/<int:review_id>/reject/", views.reject_review, name="agent-review-reject"),
]
