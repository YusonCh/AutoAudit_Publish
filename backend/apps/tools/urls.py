from django.urls import path

from .views import list_tools, tool_detail

urlpatterns = [
    path("", list_tools, name="tools_list"),
    path("<str:name>/", tool_detail, name="tools_detail"),
]
