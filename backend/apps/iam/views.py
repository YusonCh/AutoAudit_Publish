"""
IAM views: user profile, API keys, usage records.
"""

from __future__ import annotations

from rest_framework import status
from rest_framework.decorators import api_view
from rest_framework.response import Response

from .llm import (
    default_llm_limit,
    default_llm_usage_count,
    encrypt_llm_api_key,
    key_prefix,
)
from .models import ApiKey, UsageRecord, UserLLMConfig, UserProfile
from .serializers import (
    ApiKeyCreateSerializer,
    ApiKeySerializer,
    UsageRecordSerializer,
    UserLLMConfigSerializer,
    UserLLMConfigUpdateSerializer,
    UserProfileSerializer,
)
from .supported_models import default_supported_llm_model, find_supported_llm_model, supported_llm_models_payload


# ── User profile ───────────────────────────────────────────────

@api_view(["GET"])
def get_profile(request):
    """获取当前User profile"""
    profile, _ = UserProfile.objects.get_or_create(user=request.user)
    return Response(UserProfileSerializer(profile).data)


@api_view(["PUT", "PATCH"])
def update_profile(request):
    """更新User profile"""
    profile, _ = UserProfile.objects.get_or_create(user=request.user)
    ser = UserProfileSerializer(profile, data=request.data, partial=True)
    ser.is_valid(raise_exception=True)
    ser.save()
    return Response(ser.data)


# ── API Key ───────────────────────────────────────────────

@api_view(["GET"])
def list_api_keys(request):
    """Get API key list"""
    keys = ApiKey.objects.filter(user=request.user, is_active=True)
    return Response(ApiKeySerializer(keys, many=True).data)


@api_view(["POST"])
def create_api_key(request):
    """Create API key, returning the full key only once"""
    ser = ApiKeyCreateSerializer(data=request.data)
    ser.is_valid(raise_exception=True)
    raw_key, prefix, key_hash = ApiKey.generate_key()
    api_key = ApiKey.objects.create(
        user=request.user,
        name=ser.validated_data.get("name", "Default"),
        key_prefix=prefix,
        key_hash=key_hash,
    )
    return Response({
        **ApiKeySerializer(api_key).data,
        "raw_key": raw_key,
    }, status=status.HTTP_201_CREATED)


@api_view(["DELETE"])
def delete_api_key(request, key_id: int):
    """Delete/deactivate API key"""
    try:
        key = ApiKey.objects.get(id=key_id, user=request.user)
    except ApiKey.DoesNotExist:
        return Response({"detail": "not found"}, status=status.HTTP_404_NOT_FOUND)
    key.is_active = False
    key.save(update_fields=["is_active"])
    return Response(status=status.HTTP_204_NO_CONTENT)


# ── Usage records ───────────────────────────────────────────────

@api_view(["GET"])
def get_usage(request):
    """Get current user LLM usage statistics"""
    records = UsageRecord.objects.filter(user=request.user).order_by("-created_at")[:200]
    return Response(UsageRecordSerializer(records, many=True).data)


# ── User LLM configuration ──────────────────────────────────────────

@api_view(["GET", "PUT", "PATCH", "DELETE"])
def llm_config(request):
    config, _ = UserLLMConfig.objects.get_or_create(user=request.user)

    if request.method == "DELETE":
        config.api_key_encrypted = ""
        config.key_prefix = ""
        config.is_active = False
        config.save(update_fields=["api_key_encrypted", "key_prefix", "is_active", "updated_at"])
        return Response(UserLLMConfigSerializer(config).data)

    if request.method == "GET":
        default_used = default_llm_usage_count(user=request.user)
        return Response(
            {
                "config": UserLLMConfigSerializer(config).data,
                "supported_models": supported_llm_models_payload(),
                "default_quota": {
                    "daily_limit": default_llm_limit(),
                    "used_today": default_used,
                    "remaining_today": max(0, default_llm_limit() - default_used),
                },
            }
        )

    ser = UserLLMConfigUpdateSerializer(data=request.data, partial=True)
    ser.is_valid(raise_exception=True)
    data = ser.validated_data
    selected_model = find_supported_llm_model(
        data.get("model_name") or config.model_name or default_supported_llm_model().id
    ) or default_supported_llm_model()

    config.provider = selected_model.provider
    config.base_url = selected_model.base_url
    config.model_name = selected_model.id

    if data.get("clear_key"):
        config.api_key_encrypted = ""
        config.key_prefix = ""
        config.is_active = False

    raw_key = (data.get("api_key") or "").strip()
    if raw_key:
        config.api_key_encrypted = encrypt_llm_api_key(raw_key)
        config.key_prefix = key_prefix(raw_key)
        config.is_active = True
    elif not data.get("clear_key"):
        config.is_active = bool(config.api_key_encrypted)

    config.save()
    return Response(UserLLMConfigSerializer(config).data)
