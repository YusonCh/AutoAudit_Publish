from __future__ import annotations

from rest_framework import serializers

from .models import Artifact


class ArtifactSerializer(serializers.ModelSerializer):
    class Meta:
        model = Artifact
        fields = [
            "id", "owner", "project", "name", "artifact_type",
            "content", "file_path", "size_bytes",
            "source_type", "source_id", "created_at",
        ]
        read_only_fields = ["id", "owner", "created_at"]


class ArtifactCreateSerializer(serializers.Serializer):
    name = serializers.CharField(required=True)
    artifact_type = serializers.ChoiceField(choices=Artifact.ArtifactType.choices, default="other")
    content = serializers.CharField(required=False, default="")
    source_type = serializers.CharField(required=False, default="")
    source_id = serializers.IntegerField(required=False, allow_null=True)
    project_id = serializers.IntegerField(required=False, allow_null=True)
