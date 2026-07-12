from __future__ import annotations

from rest_framework import serializers

from .models import ToolDefinition


class ToolDefinitionSerializer(serializers.ModelSerializer):
    class Meta:
        model = ToolDefinition
        fields = [
            "id", "name", "display_name", "description",
            "schema_json", "handler_path", "category", "is_active",
            "created_at",
        ]
        read_only_fields = ["id", "created_at"]
