from __future__ import annotations

from rest_framework import serializers

from .models import DebateMessage, DebateRoom


class DebateMessageSerializer(serializers.ModelSerializer):
    class Meta:
        model = DebateMessage
        fields = ["id", "seq", "role", "content", "payload_json", "created_at"]
        read_only_fields = fields


class DebateRoomSerializer(serializers.ModelSerializer):
    messages = DebateMessageSerializer(many=True, read_only=True)

    class Meta:
        model = DebateRoom
        fields = [
            "id",
            "audit_job",
            "status",
            "summary",
            "error_message",
            "created_at",
            "started_at",
            "finished_at",
            "messages",
        ]
        read_only_fields = fields
