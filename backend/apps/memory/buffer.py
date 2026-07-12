"""
Redis short-term memory buffer management.

Structure:
  session:{id}:buffer  → LIST   # message buffer (JSON), triggers compression at 30 messages
  session:{id}:rolling → STRING # rolling summary accumulated after compression
  session:{id}:meta    → HASH   # message_count, total_messages, last_compressed_at

Single-message format:
  {"msg_id": 123, "role": "user", "content": "...", "ts": "2026-..."}
"""

from __future__ import annotations

import json
import time
from typing import Any

import redis
from django.conf import settings

# -- Constants -----------------------------------------------
BUFFER_THRESHOLD = 30          # number of buffer messages before compression
BUFFER_KEEP_AFTER_COMPRESS = 5  # number of tail messages kept after compression for context
BUFFER_TTL_SECONDS = 24 * 3600  # buffer TTL: 24 hours

_redis_client = None


def _redis():
    global _redis_client
    if _redis_client is None:
        # Use the same Redis URL from settings (REDIS_URL or CACHE location)
        redis_url = getattr(settings, "REDIS_URL", None) or \
                    getattr(settings, "CACHES", {}).get("default", {}).get("LOCATION", "redis://127.0.0.1:6379/0")
        _redis_client = redis.from_url(redis_url, decode_responses=True)
    return _redis_client


def _buffer_key(session_id: int) -> str:
    return f"session:{session_id}:buffer"


def _rolling_key(session_id: int) -> str:
    return f"session:{session_id}:rolling"


def _meta_key(session_id: int) -> str:
    return f"session:{session_id}:meta"


# -- Buffer operations ---------------------------------------

def push_message(
    session_id: int,
    msg_id: int,
    role: str,
    content: str,
) -> dict[str, Any]:
    """
    Push one message into the Redis buffer.
    Return whether compression should be triggered.
    """
    r = _redis()

    entry = json.dumps({
        "msg_id": msg_id,
        "role": role,
        "content": content,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }, ensure_ascii=False)

    bk = _buffer_key(session_id)
    mk = _meta_key(session_id)

    r.lpush(bk, entry)
    r.expire(bk, BUFFER_TTL_SECONDS)

    # Update metadata
    r.hincrby(mk, "message_count", 1)
    r.hincrby(mk, "total_messages", 1)
    r.expire(mk, BUFFER_TTL_SECONDS)

    count = int(r.hget(mk, "message_count") or 0)
    needs_compress = count >= BUFFER_THRESHOLD

    return {
        "buffer_size": count,
        "needs_compress": needs_compress,
    }


def pop_buffer_for_compress(
    session_id: int,
) -> list[dict[str, Any]]:
    """
    Pop messages to compress from the buffer while keeping the last N messages.
    Return popped messages in chronological order.
    """
    r = _redis()
    bk = _buffer_key(session_id)
    mk = _meta_key(session_id)

    total = r.llen(bk)
    if total <= BUFFER_KEEP_AFTER_COMPRESS:
        return []

    # Pop total - BUFFER_KEEP_AFTER_COMPRESS messages
    take = total - BUFFER_KEEP_AFTER_COMPRESS
    messages = []
    for _ in range(take):
        raw = r.rpop(bk)  # RPOP: pop from tail, oldest first
        if raw:
            messages.append(json.loads(raw))

    # Update count
    r.hset(mk, "message_count", r.llen(bk))
    r.expire(bk, BUFFER_TTL_SECONDS)
    r.expire(mk, BUFFER_TTL_SECONDS)

    # Return chronological order
    messages.reverse()
    return messages


def drain_buffer(session_id: int) -> list[dict[str, Any]]:
    """Drain the entire buffer, used when the session ends."""
    r = _redis()
    bk = _buffer_key(session_id)
    messages = []
    while True:
        raw = r.rpop(bk)
        if not raw:
            break
        messages.append(json.loads(raw))
    messages.reverse()
    r.delete(_meta_key(session_id))
    return messages


# -- Rolling summary operations ------------------------------

def get_rolling_summary(session_id: int) -> str:
    """Get rolling summary."""
    r = _redis()
    val = r.get(_rolling_key(session_id))
    return val or ""


def set_rolling_summary(session_id: int, summary: str) -> None:
    """Update rolling summary."""
    r = _redis()
    rk = _rolling_key(session_id)
    r.set(rk, summary)
    r.expire(rk, BUFFER_TTL_SECONDS)


def delete_rolling_summary(session_id: int) -> None:
    """Delete rolling summary."""
    _redis().delete(_rolling_key(session_id))


# -- Session-level cleanup -----------------------------------

def cleanup_session(session_id: int) -> None:
    """Clean all Redis keys for the session."""
    r = _redis()
    r.delete(_buffer_key(session_id))
    r.delete(_rolling_key(session_id))
    r.delete(_meta_key(session_id))


def get_buffer_info(session_id: int) -> dict[str, Any]:
    """Get buffer state for debugging."""
    r = _redis()
    bk = _buffer_key(session_id)
    mk = _meta_key(session_id)
    return {
        "buffer_size": r.llen(bk),
        "has_rolling": bool(r.exists(_rolling_key(session_id))),
        "meta": {k: v for k, v in (r.hgetall(mk) or {}).items()},
    }
