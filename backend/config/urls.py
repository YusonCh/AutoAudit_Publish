from __future__ import annotations

from django.contrib import admin
from django.urls import include, path


urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/auth/", include("apps.authapp.urls")),
    path("api/iam/", include("apps.iam.urls")),
    path("api/projects/", include("apps.projects.urls")),
    path("api/audits/", include("apps.audits.urls")),
    path("api/chat/", include("apps.chat.urls")),
    path("api/generation/", include("apps.generation.urls")),
    path("api/fix/", include("apps.fix.urls")),
    path("api/agent/", include("apps.agent_router.urls")),
    path("api/artifacts/", include("apps.artifacts.urls")),
    path("api/tools/", include("apps.tools.urls")),
    path("api/ops/", include("apps.ops.urls")),
    path("api/guardrails/", include("apps.guardrails.urls")),
    path("api/debates/", include("apps.debate.urls")),
    path("api/workflows/", include("apps.workflows.urls")),
    path("api/supervisor/", include("apps.supervisor.urls")),
    path("api/memory/", include("apps.memory.urls")),
    path("api/alerts/", include("apps.alerts.urls")),
]
