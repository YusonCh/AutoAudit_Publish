from __future__ import annotations

import os
import time

from django.conf import settings
from django.db import connection
from django.db.models import Count, Sum
from django.utils import timezone
from datetime import timedelta

from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response


@api_view(["GET"])
@permission_classes([AllowAny])
def health(request):
    return Response({"status": "ok"})


def _format_usage_by_app(rows) -> list[dict]:
    return [
        {
            "app": row["app"],
            "tokens_in": row["total_in"] or 0,
            "tokens_out": row["total_out"] or 0,
        }
        for row in rows
    ]


def _format_usage_by_model(rows) -> list[dict]:
    return [
        {
            "model": row["model"] or "unknown",
            "records": row["records"] or 0,
            "tokens_in": row["total_in"] or 0,
            "tokens_out": row["total_out"] or 0,
        }
        for row in rows
    ]


@api_view(["GET"])
def metrics(request):
    """System指标：任务数量、队列状态、DB 连接"""
    from apps.audits.models import AuditJob
    from apps.generation.models import GenerationJob
    from apps.fix.models import FixJob

    # 各任务统计
    audit_total = AuditJob.objects.count()
    gen_total = GenerationJob.objects.count()
    fix_total = FixJob.objects.count()

    # 各状态统计
    audit_agg = dict(AuditJob.objects.values("status").annotate(c=Count("id")).values_list("status", "c"))
    gen_agg = dict(GenerationJob.objects.values("status").annotate(c=Count("id")).values_list("status", "c"))
    fix_agg = dict(FixJob.objects.values("status").annotate(c=Count("id")).values_list("status", "c"))

    # 最近7天新增
    since = timezone.now() - timedelta(days=7)
    audit_7d = AuditJob.objects.filter(created_at__gte=since).count()
    gen_7d = GenerationJob.objects.filter(created_at__gte=since).count()
    fix_7d = FixJob.objects.filter(created_at__gte=since).count()

    return Response({
        "audits": {"total": audit_total, "by_status": audit_agg, "last_7_days": audit_7d},
        "generation": {"total": gen_total, "by_status": gen_agg, "last_7_days": gen_7d},
        "fix": {"total": fix_total, "by_status": fix_agg, "last_7_days": fix_7d},
        "celery_eager": getattr(settings, "CELERY_TASK_ALWAYS_EAGER", True),
        "server_time": timezone.now().isoformat(),
    })


@api_view(["GET"])
def llm_usage(request):
    """LLM 用量聚合（从 UsageRecord 表查询）"""
    try:
        from apps.iam.models import UsageRecord

        # 总量
        total = UsageRecord.objects.count()
        usage_by_app = list(
            UsageRecord.objects.values("app")
            .annotate(total_in=Sum("tokens_in"), total_out=Sum("tokens_out"))
            .order_by("app")
        )
        usage_by_model = list(
            UsageRecord.objects.values("model")
            .annotate(records=Count("id"), total_in=Sum("tokens_in"), total_out=Sum("tokens_out"))
            .order_by("-records", "model")[:8]
        )
        # 最近 24h
        since = timezone.now() - timedelta(hours=24)
        recent = UsageRecord.objects.filter(created_at__gte=since).aggregate(
            s=Sum("tokens_in"), o=Sum("tokens_out")
        )

        return Response({
            "total_records": total,
            "by_app": _format_usage_by_app(usage_by_app),
            "by_model": _format_usage_by_model(usage_by_model),
            "last_24h": {"tokens_in": recent["s"] or 0, "tokens_out": recent["o"] or 0},
        })
    except Exception as e:
        return Response({"error": str(e)})


@api_view(["GET"])
def job_stats(request):
    """Celery / 队列状态"""
    stats = {
        "celery_eager": getattr(settings, "CELERY_TASK_ALWAYS_EAGER", True),
        "broker_url": getattr(settings, "CELERY_BROKER_URL", ""),
    }

    # DB 连接状态
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
        stats["db"] = "connected"
    except Exception:
        stats["db"] = "disconnected"

    return Response(stats)
