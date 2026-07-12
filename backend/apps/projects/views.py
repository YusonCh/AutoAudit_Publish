"""
Project views: CRUD plus member management.
"""

from __future__ import annotations

from django.contrib.auth import get_user_model
from django.db.models import Q
from django.shortcuts import get_object_or_404
from rest_framework import status
from rest_framework.decorators import api_view
from rest_framework.response import Response

from .models import Project, ProjectMember
from .serializers import (
    AddMemberSerializer,
    ProjectCreateSerializer,
    ProjectSerializer,
)

User = get_user_model()


@api_view(["POST"])
def create_project(request):
    """Create project"""
    ser = ProjectCreateSerializer(data=request.data)
    ser.is_valid(raise_exception=True)
    project = Project.objects.create(owner=request.user, **ser.validated_data)
    ProjectMember.objects.create(
        project=project, user=request.user, role=ProjectMember.Role.OWNER
    )
    return Response(ProjectSerializer(project).data, status=status.HTTP_201_CREATED)


@api_view(["GET"])
def list_projects(request):
    """Projects involving the user"""
    # Owned by user plus joined projects
    owned = Project.objects.filter(owner=request.user)
    joined = Project.objects.filter(members__user=request.user)
    projects = (owned | joined).distinct().order_by("-updated_at")
    return Response(ProjectSerializer(projects, many=True).data)


@api_view(["GET", "PUT", "DELETE"])
def project_detail(request, project_id: int):
    """Project detail / update / delete"""
    project = get_object_or_404(
        Project.objects.filter(
            Q(owner=request.user) | Q(members__user=request.user)
        ).distinct(),
        id=project_id,
    )

    if request.method == "DELETE":
        if project.owner != request.user:
            return Response({"detail": "Only the project owner can delete"}, status=status.HTTP_403_FORBIDDEN)
        project.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)

    if request.method == "PUT":
        if project.owner != request.user:
            return Response({"detail": "Only the project owner can edit"}, status=status.HTTP_403_FORBIDDEN)
        ser = ProjectCreateSerializer(project, data=request.data, partial=True)
        ser.is_valid(raise_exception=True)
        ser.save()
        return Response(ProjectSerializer(project).data)

    return Response(ProjectSerializer(project).data)


@api_view(["POST"])
def add_member(request, project_id: int):
    """Add project member"""
    project = get_object_or_404(Project, id=project_id, owner=request.user)
    ser = AddMemberSerializer(data=request.data)
    ser.is_valid(raise_exception=True)
    user = get_object_or_404(User, id=ser.validated_data["user_id"])

    member, created = ProjectMember.objects.get_or_create(
        project=project, user=user,
        defaults={"role": ser.validated_data.get("role", ProjectMember.Role.MEMBER)},
    )
    if not created:
        return Response({"detail": "Already a project member"}, status=status.HTTP_409_CONFLICT)

    from .serializers import ProjectMemberSerializer
    return Response(
        ProjectMemberSerializer(member).data, status=status.HTTP_201_CREATED
    )


@api_view(["DELETE"])
def remove_member(request, project_id: int, user_id: int):
    """Remove project member"""
    project = get_object_or_404(Project, id=project_id, owner=request.user)
    member = get_object_or_404(ProjectMember, project=project, user_id=user_id)
    if member.role == ProjectMember.Role.OWNER:
        return Response({"detail": "Cannot remove the project owner"}, status=status.HTTP_400_BAD_REQUEST)
    member.delete()
    return Response(status=status.HTTP_204_NO_CONTENT)

