from __future__ import annotations

from rest_framework import serializers

from .models import ApiKey, UsageRecord, UserLLMConfig, UserProfile
from .supported_models import SUPPORTED_LLM_MODELS, find_supported_llm_model, normalize_supported_model_id


class UserProfileSerializer(serializers.ModelSerializer):
    email = serializers.EmailField(source="user.email", read_only=True)
    username = serializers.CharField(source="user.username", read_only=True)

    class Meta:
        model = UserProfile
        fields = ["id", "username", "email", "role", "avatar", "organization", "created_at"]
        read_only_fields = ["id", "username", "email", "created_at"]


class ApiKeySerializer(serializers.ModelSerializer):
    class Meta:
        model = ApiKey
        fields = ["id", "name", "key_prefix", "is_active", "last_used_at", "expires_at", "created_at"]
        read_only_fields = ["id", "key_prefix", "last_used_at", "created_at"]


class ApiKeyCreateSerializer(serializers.Serializer):
    name = serializers.CharField(required=False, default="Default")


class UsageRecordSerializer(serializers.ModelSerializer):
    class Meta:
        model = UsageRecord
        fields = ["id", "app", "model", "tokens_in", "tokens_out", "created_at"]
        read_only_fields = fields


class UserLLMConfigSerializer(serializers.ModelSerializer):
    has_key = serializers.SerializerMethodField()

    class Meta:
        model = UserLLMConfig
        fields = [
            "provider",
            "base_url",
            "model_name",
            "key_prefix",
            "has_key",
            "is_active",
            "updated_at",
        ]
        read_only_fields = ["key_prefix", "has_key", "updated_at"]

    def get_has_key(self, obj) -> bool:
        return obj.has_key()


class UserLLMConfigUpdateSerializer(serializers.Serializer):
    provider = serializers.ChoiceField(
        choices=UserLLMConfig.Provider.choices, required=False, default=UserLLMConfig.Provider.DEEPSEEK
    )
    base_url = serializers.URLField(required=False, allow_blank=True)
    model_name = serializers.CharField(required=False, allow_blank=True, max_length=96)
    api_key = serializers.CharField(required=False, allow_blank=True, trim_whitespace=True)
    clear_key = serializers.BooleanField(required=False, default=False)

    def validate_model_name(self, value: str) -> str:
        model_name = (value or "").strip()
        if not model_name:
            return model_name
        if find_supported_llm_model(model_name) is None:
            supported = ", ".join(model.id for model in SUPPORTED_LLM_MODELS)
            raise serializers.ValidationError(f"Unsupported model. Choose one of: {supported}")
        return normalize_supported_model_id(model_name)
