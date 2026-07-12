"""
LLM conversation memory compressor.

Two trigger modes:
  1. Incremental compression: when the buffer reaches 30 entries, merge 25 entries with the existing rolling summary.
  2. Final compression: when the session closes, drain the buffer and rolling summary into final merged memory.

Celery tasks: compress_session_buffer / finalize_session_memory
"""

from __future__ import annotations

import json
from typing import Any

from celery import shared_task
from django.utils import timezone
from langchain_core.messages import SystemMessage, HumanMessage

from apps.iam.llm_service import invoke_llm
from . import buffer as buf

# ── LLM Prompt ──────────────────────────────────

COMPRESS_SYSTEM_PROMPT = """\
You are a conversation memory compressor. Compress the chat into a structured summary.
Output ONLY valid JSON (no markdown fences, no extra text):

{
  "summary": "300-500 character summary. Preserve key facts, technical details, code patterns, and decisions. Discard greetings, confirmations, and filler.",
  "keywords": ["keyword1", "keyword2", "keyword3"],
  "entities": {
    "contracts": [],
    "vulnerabilities": [],
    "technologies": []
  },
  "key_decisions": [
    {"decision": "...", "reason": "...", "impact": "..."}
  ],
  "user_preferences": {
    "style": "",
    "focus_areas": []
  },
  "importance": 0.0
}

Rules:
- importance: 0.0-1.0. 1.0 = critical security decisions, contract logic. 0.2 = casual chat.
- keywords: max 8 technical keywords
- entities: only include items actually mentioned
- key_decisions: only real decisions made (audit mode chosen, fix applied, etc.)
- user_preferences: extract coding style, security focus, preferred patterns
- Never invent information not in the conversation.
"""


def _build_compress_prompt(
    rolling_summary: str,
    new_messages: list[dict[str, Any]],
) -> str:
    """Build compression prompt."""
    formatted = []
    for m in new_messages:
        role_label = "User" if m["role"] == "user" else "Assistant"
        formatted.append(f"[{role_label}]: {m['content'][:500]}")

    dialogue = "\n\n".join(formatted)

    parts = []
    if rolling_summary:
        parts.append(f"Existing rolling summary:\n{rolling_summary}")
        parts.append("\nMerge the following new dialogue into the existing summary:")
    else:
        parts.append("Compress the following dialogue into a structured summary:")

    parts.append(f"\nNew dialogue:\n{dialogue}")
    return "\n".join(parts)


def _estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


# -- Core compression functions -------------------------------

def compress_messages(
    rolling_summary: str,
    messages: list[dict[str, Any]],
    user=None,
    guest_id: str = "",
) -> dict[str, Any]:
    """
    Call the LLM to compress a list of messages.

    Returns:
        Parsed JSON dict or {"error": "..."}
    """
    prompt = _build_compress_prompt(rolling_summary, messages)
    llm_messages = [
        SystemMessage(content=COMPRESS_SYSTEM_PROMPT),
        HumanMessage(content=prompt),
    ]

    try:
        result = invoke_llm(
            app="memory",
            workflow="memory",
            node="compress",
            messages=llm_messages,
            user=user,
            guest_id=guest_id,
            temperature=0.3,
            max_tokens=800,
            expect_json=True,
            guardrails_enabled=False,  # Compression does not need guardrails
        )

        if result.parsed_json and isinstance(result.parsed_json, dict):
            output = result.parsed_json
            output["_compressed_tokens"] = result.tokens_out
            output["_original_tokens"] = _estimate_tokens(prompt)
            return output

        return {"error": "parsed_json is empty or invalid", "raw": result.content[:200]}

    except Exception as e:
        return {"error": str(e)}


def compress_and_save(
    session,
    messages: list[dict[str, Any]],
    *,
    is_final: bool = False,
) -> Any | None:
    """
    Compress and persist.
    Read current rolling_summary -> LLM compression -> save to MySQL -> update Redis rolling.
    """
    from .models import MemorySnapshot

    rolling = buf.get_rolling_summary(session.id)

    result = compress_messages(
        rolling_summary=rolling,
        messages=messages,
        user=session.owner,
    )

    if "error" in result:
        return None

    # Build MemorySnapshot
    original_tokens = result.get("_original_tokens", 0)
    compressed_tokens = result.get("_compressed_tokens", 0)
    ratio = compressed_tokens / original_tokens if original_tokens else 1.0

    msg_ids = [m["msg_id"] for m in messages if m.get("msg_id")]
    first_msg = min(msg_ids) if msg_ids else None
    last_msg = max(msg_ids) if msg_ids else None

    snapshot = MemorySnapshot.objects.create(
        user=session.owner,
        session=session,
        summary=result.get("summary", ""),
        keywords=result.get("keywords", []),
        entities=result.get("entities", {}),
        key_decisions=result.get("key_decisions", []),
        user_preferences=result.get("user_preferences", {}),
        first_message_id=first_msg,
        last_message_id=last_msg,
        message_count=len(messages),
        original_tokens=original_tokens,
        compressed_tokens=compressed_tokens,
        compression_ratio=ratio,
        importance=result.get("importance", 0.5),
        is_final=is_final,
    )

    # Update Redis rolling summary when not final
    if not is_final:
        buf.set_rolling_summary(session.id, result.get("summary", ""))

    return snapshot


# -- Celery tasks ---------------------------------------------

@shared_task(
    bind=True,
    max_retries=1,
    default_retry_delay=30,
    name="memory_compress_buffer",
)
def compress_session_buffer(self, session_id: int) -> dict[str, Any] | None:
    """
    Incremental compression: triggered when buffer reaches 30 messages.
    Pull messages from Redis buffer -> merge rolling summary -> LLM compression -> persist.
    """
    from apps.chat.models import ChatSession

    try:
        session = ChatSession.objects.get(pk=session_id)
    except ChatSession.DoesNotExist:
        return {"error": f"session {session_id} not found"}

    messages = buf.pop_buffer_for_compress(session_id)
    if not messages:
        return {"status": "no_messages", "session_id": session_id}

    snapshot = compress_and_save(session, messages, is_final=False)

    return {
        "status": "compressed",
        "session_id": session_id,
        "messages_compressed": len(messages),
        "snapshot_id": snapshot.pk if snapshot else None,
    }


@shared_task(
    bind=True,
    max_retries=1,
    default_retry_delay=30,
    name="memory_finalize_session",
)
def finalize_session_memory(self, session_id: int) -> dict[str, Any]:
    """
    Final compression triggered when the session closes.
    Drain buffer -> merge rolling summary -> LLM final compression -> persist -> clean Redis.
    """
    from apps.chat.models import ChatSession

    try:
        session = ChatSession.objects.get(pk=session_id)
    except ChatSession.DoesNotExist:
        return {"error": f"session {session_id} not found"}

    messages = buf.drain_buffer(session_id)
    rolling = buf.get_rolling_summary(session_id)

    if not messages and not rolling:
        buf.cleanup_session(session_id)
        return {"status": "no_messages", "session_id": session_id}

    # If buffered messages remain, run final compression.
    if messages:
        snapshot = compress_and_save(session, messages, is_final=True)
    else:
        # If only rolling summary exists, save directly
        from .models import MemorySnapshot
        snapshot = MemorySnapshot.objects.create(
            user=session.owner,
            session=session,
            summary=rolling,
            message_count=0,
            is_final=True,
            importance=0.7,
        )

    buf.cleanup_session(session_id)

    return {
        "status": "finalized",
        "session_id": session_id,
        "snapshot_id": snapshot.pk if snapshot else None,
    }
