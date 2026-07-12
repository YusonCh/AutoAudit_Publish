from django.urls import path

from .views import generation_list_create, get_generation, list_events

urlpatterns = [
    path("", generation_list_create, name="generation_list_create"),
    path("<int:job_id>/", get_generation, name="get_generation"),
    path("<int:job_id>/events/", list_events, name="generation_list_events"),
]
