from __future__ import annotations

from rest_framework import serializers

from .models import ChatMessage, ChatSession


class ChatSessionSerializer(serializers.ModelSerializer):
    message_count = serializers.SerializerMethodField()
    last_message = serializers.SerializerMethodField()

    class Meta:
        model = ChatSession
        fields = [
            "id", "title", "context_type", "context_id",
            "created_at", "updated_at", "message_count", "last_message",
        ]
        read_only_fields = ["id", "created_at", "updated_at"]

    def get_message_count(self, obj) -> int:
        return getattr(obj, "_message_count", obj.messages.count())

    def get_last_message(self, obj) -> str | None:
        last = obj.messages.last()
        if last:
            preview = last.content[:100]
            return preview + ("..." if len(last.content) > 100 else "")
        return None


class ChatSessionCreateSerializer(serializers.ModelSerializer):
    class Meta:
        model = ChatSession
        fields = ["title", "context_type", "context_id"]


class ChatMessageSerializer(serializers.ModelSerializer):
    class Meta:
        model = ChatMessage
        fields = ["id", "role", "content", "metadata_json", "tokens", "created_at"]
        read_only_fields = ["id", "created_at"]


class ChatSendSerializer(serializers.Serializer):
    content = serializers.CharField(required=True, min_length=1)


class ChatActionSerializer(serializers.Serializer):
    action = serializers.ChoiceField(choices=("audit", "fix", "generation"))
    instruction = serializers.CharField(required=True, min_length=1)
    contract_source = serializers.CharField(required=False, allow_blank=True, default="")
    requirements_text = serializers.CharField(required=False, allow_blank=True, default="")
    vuln_report = serializers.JSONField(required=False, allow_null=True, default=None)
    audit_job_id = serializers.IntegerField(required=False, allow_null=True)
    preferred_mode = serializers.ChoiceField(
        choices=("quick", "deep"), required=False, default="deep"
    )
    allow_auto_correction = serializers.BooleanField(required=False, default=True)
