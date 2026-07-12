from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv
from corsheaders.defaults import default_headers

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _env(name: str, default: str | None = None) -> str | None:
    v = os.environ.get(name)
    if v is None or v == "":
        return default
    return v


def _env_bool(name: str, default: bool = False) -> bool:
    v = os.environ.get(name)
    if v is None or v == "":
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


SECRET_KEY = _env("DJANGO_SECRET_KEY", "dev-insecure-secret-key")
DEBUG = (_env("DJANGO_DEBUG", "1") or "0") in ("1", "true", "True", "yes", "YES")
ALLOWED_HOSTS = [h.strip() for h in (_env("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1") or "").split(",") if h.strip()]

INSTALLED_APPS = [
    "corsheaders",
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "rest_framework",
    "rest_framework_simplejwt.token_blacklist",
    # platform apps
    "apps.authapp",
    "apps.iam",
    "apps.projects",
    "apps.audits",
    "apps.agents",
    "apps.tools",
    "apps.artifacts",
    "apps.ops",
    "apps.chat",
    "apps.generation",
    "apps.fix",
    "apps.agent_router",
    "apps.guardrails",
    "apps.debate",
    "apps.workflows",
    "apps.supervisor",
    "apps.memory",
    "apps.alerts",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "corsheaders.middleware.CorsMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.mysql",
        "NAME": _env("MYSQL_DATABASE", "autoaudit"),
        "USER": _env("MYSQL_USER", "autoaudit"),
        "PASSWORD": _env("MYSQL_PASSWORD", "autoaudit"),
        "HOST": _env("MYSQL_HOST", "127.0.0.1"),
        "PORT": int(_env("MYSQL_PORT", "3306") or "3306"),
        "OPTIONS": {"charset": "utf8mb4"},
    }
}

LANGUAGE_CODE = "zh-hans"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

CORS_ALLOWED_ORIGINS = [
    o.strip()
    for o in (_env("CORS_ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173") or "").split(",")
    if o.strip()
]

# frontend http.ts attaches for anonymous visitors X-Guest-Id；must be included in CORS allowed headers，otherwise preflight 200 after POST still blocked by browser → Axios「Network Error」
CORS_ALLOW_HEADERS = (*default_headers, "x-guest-id")

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": (
        "rest_framework_simplejwt.authentication.JWTAuthentication",
    ),
    "DEFAULT_PERMISSION_CLASSES": (
        "rest_framework.permissions.IsAuthenticated",
    ),
}

from datetime import timedelta

JWT_SIGNING_KEY = _env("JWT_SIGNING_KEY", "") or (
    f"autoaudit-dev-jwt-signing-key::{SECRET_KEY}::local-only-fallback"
)

SIMPLE_JWT = {
    "ACCESS_TOKEN_LIFETIME": timedelta(minutes=int(_env("JWT_ACCESS_MINUTES", "15") or "15")),
    "REFRESH_TOKEN_LIFETIME": timedelta(days=int(_env("JWT_REFRESH_DAYS", "7") or "7")),
    "SIGNING_KEY": JWT_SIGNING_KEY,
    "ROTATE_REFRESH_TOKENS": True,
    "BLACKLIST_AFTER_ROTATION": True,
    "UPDATE_LAST_LOGIN": True,
}

REDIS_URL = _env("REDIS_URL", "redis://127.0.0.1:6379/0")

CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": REDIS_URL,
    }
}

# Celery（default / sandbox Queue name matches worker startup command）
CELERY_BROKER_URL = _env("CELERY_BROKER_URL", "amqp://guest:guest@127.0.0.1:5672//")
CELERY_RESULT_BACKEND = _env("CELERY_RESULT_BACKEND", REDIS_URL)
CELERY_TASK_DEFAULT_QUEUE = "default"
# Default async execution（Celery + RabbitMQ）；Set in dev mode AUTOAUDIT_CELERY_EAGER=1 sync
CELERY_TASK_ALWAYS_EAGER = _env_bool("AUTOAUDIT_CELERY_EAGER", False)
CELERY_TASK_EAGER_PROPAGATES = True
