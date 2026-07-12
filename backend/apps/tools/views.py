"""
Tool registry views: list and detail.
"""

from __future__ import annotations

from rest_framework.decorators import api_view
from rest_framework.response import Response

from .models import ToolDefinition
from .runtime.registry import registry
from .serializers import ToolDefinitionSerializer


def _sync_registry_metadata() -> None:
    registry.sync_to_db()


@api_view(["GET"])
def list_tools(request):
    """List all active tools."""
    _sync_registry_metadata()
    category = request.query_params.get("category", "")
    qs = ToolDefinition.objects.filter(is_active=True)
    if category:
        qs = qs.filter(category=category)
    qs = qs.order_by("category", "name")
    return Response(ToolDefinitionSerializer(qs, many=True).data)


@api_view(["GET"])
def tool_detail(request, name: str):
    """Return one active tool."""
    from django.shortcuts import get_object_or_404
    _sync_registry_metadata()
    tool = get_object_or_404(ToolDefinition, name=name, is_active=True)
    return Response(ToolDefinitionSerializer(tool).data)
