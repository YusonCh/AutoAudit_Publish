from django.urls import path

from .views import fix_list_create, get_fix, list_fix_events

urlpatterns = [
    path("", fix_list_create, name="fix_list_create"),
    path("<int:job_id>/", get_fix, name="get_fix"),
    path("<int:job_id>/events/", list_fix_events, name="fix_list_events"),
]
