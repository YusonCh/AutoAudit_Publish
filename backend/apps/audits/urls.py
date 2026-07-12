from django.urls import path

from .views import (
    audit_list_create,
    audit_stats,
    compile_contract,
    extract_from_repo,
    get_audit,
    list_events,
    request_manual_review,
    upload_multimodal,
)

urlpatterns = [
    path("stats/", audit_stats, name="audit_stats"),
    path("", audit_list_create, name="audit_list_create"),
    path("compile/", compile_contract, name="compile_contract"),
    path("upload-multimodal/", upload_multimodal, name="upload_multimodal"),
    path("extract-from-repo/", extract_from_repo, name="extract_from_repo"),
    path("<int:job_id>/", get_audit, name="get_audit"),
    path("<int:job_id>/events/", list_events, name="list_events"),
    path("<int:job_id>/manual-review/", request_manual_review, name="request_manual_review"),
]
