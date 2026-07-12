"""
MemorySystem统一服务入口。

Exposes:
  push_to_memory(session, user_msg, assistant_msg)  → write to Redis buffer and trigger compression if needed
  inject_memory_context(session, user_input)        → return memory text injectable into the system prompt
  finalize_session(session)                         → 关闭会话, Final compression
"""

from __future__ import annotations

import logging
from typing import Any

from . import buffer as buf
from .compressor import compress_session_buffer

logger = logging.getLogger("autoaudit.memory")


def push_to_memory(
    session,
    *,
    user_msg,
    assistant_msg,
) -> dict[str, Any]:
    """
    Write one conversation turn into Redis buffer.

    Called in chat_stream/chat_non_stream after saving user_msg and
    assistant_msg.

    Returns:
        {"buffer_size": int, "needs_compress": bool, "triggered": bool}
    """
    try:
        # 写入User消息
        buf.push_message(
            session_id=session.id,
            msg_id=user_msg.id,
            role="user",
            content=user_msg.content,
        )
        # 写入Assistant消息
        info = buf.push_message(
            session_id=session.id,
            msg_id=assistant_msg.id,
            role="assistant",
            content=assistant_msg.content,
        )

        # Trigger async compression after threshold
        if info["needs_compress"]:
            compress_session_buffer.delay(session.id)
            return {**info, "triggered": True}

        return {**info, "triggered": False}

    except Exception:
        logger.warning("push_to_memory failed for session %s", session.id, exc_info=True)
        return {"buffer_size": 0, "needs_compress": False, "triggered": False, "error": True}


def inject_memory_context(session) -> str:
    """
    Get memory text injectable into the system prompt.

    Return an empty string when there is no memory.

    Combines:
      1. Redis rolling summary (rolling summary for the current session)
      2. MySQL is_active MemorySnapshot (persistent memory from historical conversations, top 3)
    """
    parts = []

    try:
        # 1. rolling summary for the current session
        rolling = buf.get_rolling_summary(session.id)
        if rolling and len(rolling) > 10:
            parts.append("## Current Session History Summary ##\n" + rolling)

        # 2. historical long-term memory (no retrieval; directly fetch recent high-importance memories)
        from .models import MemorySnapshot
        user = session.owner if session.owner else None

        qs = MemorySnapshot.objects.filter(
            is_active=True,
            importance__gte=0.5,
        ).exclude(session_id=session.id)

        if user:
            qs = qs.filter(user=user)
        elif session.owner is None:
            qs = qs.filter(guest_id="")  # do not search across guests yet

        snapshots = list(qs.order_by("-importance", "-created_at")[:3])
        if snapshots:
            parts.append("## Relevant Historical Memory ##")
            for i, sn in enumerate(snapshots):
                parts.append(f"Memory {i+1} ({sn.get_memory_type_display()}): {sn.summary[:400]}")
                if sn.keywords:
                    parts.append(f"  Keywords: {', '.join(sn.keywords[:5])}")

    except Exception:
        logger.warning("inject_memory_context failed for session %s", session.id, exc_info=True)

    return "\n\n".join(parts)


def finalize_session(session) -> dict[str, Any]:
    """
    when the session closes调用：排空 buffer → Final compression → 清理 Redis。

    May be triggered by the ChatSession delete signal.
    """
    from .compressor import finalize_session_memory

    try:
        result = finalize_session_memory.delay(session.id)
        return {"status": "dispatched", "task_id": result.id}
    except Exception as e:
        logger.warning("finalize_session failed for session %s: %s", session.id, e)
        buf.cleanup_session(session.id)
        return {"status": "cleaned_up", "error": str(e)}
