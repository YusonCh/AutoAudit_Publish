from __future__ import annotations

import base64
import os
from dataclasses import dataclass

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import Sum
from django.utils import timezone

from .models import DefaultLLMUsage, UsageRecord, UserLLMConfig
from .supported_models import default_supported_llm_model, normalize_supported_model_id


@dataclass(frozen=True)
class LLMSettings:
    api_key: str
    base_url: str
    model: str
    source: str
    provider: str


def _fernet() -> Fernet:
    secret = str(settings.SECRET_KEY).encode("utf-8")
    key = base64.urlsafe_b64encode(secret[:32].ljust(32, b"0"))
    return Fernet(key)


def encrypt_llm_api_key(raw_key: str) -> str:
    return _fernet().encrypt(raw_key.encode("utf-8")).decode("utf-8")


def decrypt_llm_api_key(encrypted: str) -> str:
    try:
        return _fernet().decrypt(encrypted.encode("utf-8")).decode("utf-8")
    except InvalidToken as e:
        raise RuntimeError("User LLM API key cannot be decrypted; save it again.") from e


def key_prefix(raw_key: str) -> str:
    value = raw_key.strip()
    if len(value) <= 10:
        return value[:4]
    return f"{value[:6]}...{value[-4:]}"


def _env_first(*names: str) -> str:
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return ""


def default_llm_limit() -> int:
    raw = os.environ.get("AUTOAUDIT_DEFAULT_LLM_DAILY_LIMIT", "20").strip()
    try:
        parsed = int(raw)
    except ValueError:
        return 20
    return max(0, parsed)


def default_llm_usage_count(user=None, guest_id: str = "", app: str | None = None) -> int:
    qs = DefaultLLMUsage.objects.filter(
        usage_date=timezone.localdate(),
        user=user if getattr(user, "is_authenticated", False) else None,
        guest_id="" if getattr(user, "is_authenticated", False) else (guest_id or ""),
    )
    if app:
        qs = qs.filter(app=app)
    return sum(row.calls for row in qs)


def _consume_default_quota(*, user=None, guest_id: str = "", app: str) -> None:
    # The test account is free for local development and does not consume default quota.
    if getattr(user, "is_authenticated", False) and getattr(user, "username", "") == "test":
        return

    limit = default_llm_limit()
    if limit <= 0:
        raise PermissionDenied("The system default LLM key is unavailable. Enter your own API key in settings.")

    today = timezone.localdate()
    user_value = user if getattr(user, "is_authenticated", False) else None
    guest_value = "" if user_value is not None else (guest_id or "")

    with transaction.atomic():
        used = (
            DefaultLLMUsage.objects.select_for_update()
            .filter(user=user_value, guest_id=guest_value, usage_date=today)
            .aggregate(total=Sum("calls"))
            .get("total")
            or 0
        )
        if used >= limit:
            raise PermissionDenied(
                f"The daily free quota for the system default LLM key has been used up ({limit}/{limit}). "
                "Enter your own API key in settings."
            )
        record, _ = DefaultLLMUsage.objects.select_for_update().get_or_create(
            user=user_value,
            guest_id=guest_value,
            app=app,
            usage_date=today,
            defaults={"calls": 0},
        )
        record.calls += 1
        record.save(update_fields=["calls", "updated_at"])


_PROVIDER_API_KEY_ENV_VARS: dict[str, list[str]] = {
    "deepseek": ["AUTOAUDIT_DEFAULT_DEEPSEEK_API_KEY"],
    "kimi": ["SILICONFLOW_API_KEY", "KIMI_API_KEY", "MOONSHOT_API_KEY"],
    "glm": ["SILICONFLOW_API_KEY", "GLM_API_KEY", "ZHIPU_API_KEY"],
    "qwen": ["SILICONFLOW_API_KEY", "QWEN_API_KEY", "DASHSCOPE_API_KEY"],
    "openai": ["OPENAI_API_KEY"],
    "anthropic": ["ANTHROPIC_API_KEY", "CLAUDE_API_KEY"],
    "google": ["GEMINI_API_KEY", "GOOGLE_API_KEY"],
}


def resolve_llm_settings(*, user=None, guest_id: str = "", app: str = "audit", model_id: str = "") -> LLMSettings:
    # --- When a specific model_id is provided, look up its config ---
    if model_id:
        from .supported_models import find_supported_llm_model

        model_cfg = find_supported_llm_model(model_id)
        if model_cfg is not None:
            api_key = _env_first(*_PROVIDER_API_KEY_ENV_VARS.get(model_cfg.provider, []))
            if not api_key:
                # Try the user's stored API key (same as default path)
                if getattr(user, "is_authenticated", False):
                    config = UserLLMConfig.objects.filter(user=user, is_active=True).first()
                    if config and config.api_key_encrypted:
                        api_key = decrypt_llm_api_key(config.api_key_encrypted)
            if not api_key:
                raise RuntimeError(
                    f"No API key found for model '{model_id}' (provider: {model_cfg.provider}). "
                    f"Set one of: {', '.join(_PROVIDER_API_KEY_ENV_VARS.get(model_cfg.provider, []))}"
                )
            return LLMSettings(
                api_key=api_key,
                base_url=model_cfg.base_url,
                model=model_id,
                source="cross_model",
                provider=model_cfg.provider,
            )

        # model_id not found in supported list — log warning and fall through to default
        import logging
        logging.getLogger(__name__).warning(
            "model_id '%s' not found in SUPPORTED_LLM_MODELS, falling back to default.", model_id
        )

    # --- Existing default logic ---
    default_model = default_supported_llm_model().id
    if getattr(user, "is_authenticated", False):
        config = UserLLMConfig.objects.filter(user=user, is_active=True).first()
        if config and config.api_key_encrypted:
            return LLMSettings(
                api_key=decrypt_llm_api_key(config.api_key_encrypted),
                base_url=config.base_url or "https://api.deepseek.com/v1",
                model=normalize_supported_model_id(config.model_name or default_model),
                source="user",
                provider=config.provider,
            )

    default_key = _env_first("AUTOAUDIT_DEFAULT_DEEPSEEK_API_KEY")
    if not default_key:
        raise RuntimeError(
            "No LLM API key is configured. Enter your own API key in settings, or ask an admin to set "
            "AUTOAUDIT_DEFAULT_DEEPSEEK_API_KEY."
        )

    _consume_default_quota(user=user, guest_id=guest_id, app=app)
    base_url = _env_first("AUTOAUDIT_DEFAULT_DEEPSEEK_API_BASE", "DEEPSEEK_API_BASE", "AUTOAUDIT_LLM_BASE_URL")
    model = _env_first("AUTOAUDIT_DEFAULT_LLM_MODEL", "AUDIT_LLM_MODEL", "AUTOAUDIT_LLM_MODEL")
    return LLMSettings(
        api_key=default_key,
        base_url=base_url or "https://api.deepseek.com/v1",
        model=normalize_supported_model_id(model or default_model),
        source="default",
        provider="deepseek",
    )


def record_llm_usage(*, user=None, app: str, model: str, tokens_in: int = 0, tokens_out: int = 0) -> None:
    UsageRecord.objects.create(
        user=user if getattr(user, "is_authenticated", False) else None,
        app=app,
        model=model or "unknown",
        tokens_in=max(0, int(tokens_in or 0)),
        tokens_out=max(0, int(tokens_out or 0)),
    )
