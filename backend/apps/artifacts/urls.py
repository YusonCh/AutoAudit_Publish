from django.urls import path

from .views import artifact_detail, artifact_list_create

urlpatterns = [
    path("", artifact_list_create, name="artifact_list_create"),
    path("<int:artifact_id>/", artifact_detail, name="artifact_detail"),
]
