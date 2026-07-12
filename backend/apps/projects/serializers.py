from __future__ import annotations

from django.contrib.auth import get_user_model
from rest_framework import serializers

from .models import Project, ProjectMember

User = get_user_model()


class ProjectMemberSerializer(serializers.ModelSerializer):
    username = serializers.CharField(source="user.username", read_only=True)
    email = serializers.EmailField(source="user.email", read_only=True)

    class Meta:
        model = ProjectMember
        fields = ["id", "user_id", "username", "email", "role", "joined_at"]
        read_only_fields = ["id", "username", "email", "joined_at"]


class ProjectSerializer(serializers.ModelSerializer):
    owner_name = serializers.CharField(source="owner.username", read_only=True)
    member_count = serializers.SerializerMethodField()
    members = ProjectMemberSerializer(source="members.all", many=True, read_only=True)

    class Meta:
        model = Project
        fields = [
            "id", "name", "description", "owner", "owner_name",
            "member_count", "members", "created_at", "updated_at",
        ]
        read_only_fields = ["id", "owner", "owner_name", "created_at", "updated_at"]

    def get_member_count(self, obj) -> int:
        return getattr(obj, "_member_count", obj.members.count())


class ProjectCreateSerializer(serializers.ModelSerializer):
    class Meta:
        model = Project
        fields = ["name", "description"]


class AddMemberSerializer(serializers.Serializer):
    user_id = serializers.IntegerField(required=True)
    role = serializers.ChoiceField(
        choices=["admin", "member"], default="member"
    )
