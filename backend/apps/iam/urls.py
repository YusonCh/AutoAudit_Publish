from django.urls import path

from .views import (
    create_api_key,
    delete_api_key,
    get_profile,
    get_usage,
    llm_config,
    list_api_keys,
    update_profile,
)

urlpatterns = [
    path("profile/", get_profile, name="iam_profile"),
    path("profile/update/", update_profile, name="iam_update_profile"),
    path("api-keys/", list_api_keys, name="iam_list_keys"),
    path("api-keys/create/", create_api_key, name="iam_create_key"),
    path("api-keys/<int:key_id>/delete/", delete_api_key, name="iam_delete_key"),
    path("usage/", get_usage, name="iam_usage"),
    path("llm-config/", llm_config, name="iam_llm_config"),
]
