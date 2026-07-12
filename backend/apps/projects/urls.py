from django.urls import path

from .views import add_member, create_project, list_projects, project_detail, remove_member

urlpatterns = [
    path("", list_projects, name="project_list"),
    path("create/", create_project, name="project_create"),
    path("<int:project_id>/", project_detail, name="project_detail"),
    path("<int:project_id>/members/add/", add_member, name="project_add_member"),
    path("<int:project_id>/members/<int:user_id>/remove/", remove_member, name="project_remove_member"),
]
