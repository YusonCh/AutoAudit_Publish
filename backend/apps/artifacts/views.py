"""
Artifact视图：CRUD（需登录）。
"""

from __future__ import annotations

from django.shortcuts import get_object_or_404
from rest_framework import status
from rest_framework.decorators import api_view
from rest_framework.response import Response

from .models import Artifact
from .serializers import ArtifactCreateSerializer, ArtifactSerializer


@api_view(["GET", "POST"])
def artifact_list_create(request):
    if request.method == "GET":
        qs = Artifact.objects.filter(owner=request.user).order_by("-created_at")
        return Response(ArtifactSerializer(qs, many=True).data)

    ser = ArtifactCreateSerializer(data=request.data)
    ser.is_valid(raise_exception=True)

    artifact = Artifact.objects.create(
        owner=request.user,
        name=ser.validated_data["name"],
        artifact_type=ser.validated_data.get("artifact_type", Artifact.ArtifactType.OTHER),
        content=ser.validated_data.get("content", ""),
        source_type=ser.validated_data.get("source_type", ""),
        source_id=ser.validated_data.get("source_id"),
        size_bytes=len(ser.validated_data.get("content", "")),
    )
    return Response(ArtifactSerializer(artifact).data, status=status.HTTP_201_CREATED)


@api_view(["GET", "DELETE"])
def artifact_detail(request, artifact_id: int):
    artifact = get_object_or_404(Artifact, id=artifact_id, owner=request.user)

    if request.method == "DELETE":
        artifact.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)

    return Response(ArtifactSerializer(artifact).data)
