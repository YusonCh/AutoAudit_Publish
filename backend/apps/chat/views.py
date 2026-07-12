"""
Chat views: multi-session management plus SSE streaming messages.
"""

from __future__ import annotations

import re

from django.shortcuts import get_object_or_404
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from django.http import StreamingHttpResponse

from .models import ChatMessage, ChatSession
from .serializers import (
    ChatActionSerializer,
    ChatMessageSerializer,
    ChatSendSerializer,
    ChatSessionCreateSerializer,
    ChatSessionSerializer,
)
from .services import chat_stream, chat_non_stream


# -- Guest helpers ---------------------------------------------

def _get_guest_id(request) -> str:
    return (request.headers.get("X-Guest-Id") or "").strip()


def _sessions_for_request(request):
    if request.user.is_authenticated:
        return ChatSession.objects.filter(owner=request.user)
    guest_id = _get_guest_id(request)
    if guest_id:
        from django.core.cache import cache
        key = f"chat_guest_sessions:{guest_id}"
        ids = cache.get(key, [])
        if ids:
            return ChatSession.objects.filter(id__in=ids, owner__isnull=True)
    return ChatSession.objects.none()


def _register_guest_session(guest_id: str, session_id: int) -> None:
    if not guest_id:
        return
    from django.core.cache import cache
    key = f"chat_guest_sessions:{guest_id}"
    ids = cache.get(key, [])
    if session_id not in ids:
        ids.append(session_id)
        cache.set(key, ids[-200:], timeout=7 * 24 * 3600)


# -- Solidity extraction ---------------------------------------

def _looks_like_solidity(value: str | None) -> bool:
    text = (value or "").strip()
    if not text:
        return False
    patterns = (
        r"pragma\s+solidity",
        r"\bcontract\s+\w+",
        r"\binterface\s+\w+",
        r"\blibrary\s+\w+",
        r"\bfunction\s+\w+",
        r"\bmapping\s*\(",
    )
    return any(re.search(pattern, text, flags=re.IGNORECASE) for pattern in patterns)


def _extract_solidity_source(value: str | None) -> str:
    text = (value or "").strip()
    if not text:
        return ""

    for match in re.finditer(r"```(?P<lang>[^\n`]*)\n?(?P<body>[\s\S]*?)```", text):
        lang = (match.group("lang") or "").strip().lower()
        body = (match.group("body") or "").strip()
        if lang in ("sol", "solidity") or _looks_like_solidity(body):
            return body

    start_match = re.search(
        r"(pragma\s+solidity|\bcontract\s+\w+|\binterface\s+\w+|\blibrary\s+\w+)",
        text,
        flags=re.IGNORECASE,
    )
    if start_match:
        candidate = text[start_match.start():].strip()
        if _looks_like_solidity(candidate):
            return candidate

    return text if _looks_like_solidity(text) else ""


def _extract_recent_solidity_source(session: ChatSession, *, limit: int = 20) -> tuple[str, str]:
    messages = (
        session.messages
        .filter(role=ChatMessage.Role.USER)
        .order_by("-created_at")[:limit]
    )
    for message in messages:
        source = _extract_solidity_source(message.content)
        if source:
            return source, f"chat_message:{message.id}"
    return "", ""


# -- Session CRUD ----------------------------------------------

@api_view(["POST"])
@permission_classes([AllowAny])
def create_session(request):
    """创建Chat session"""
    ser = ChatSessionCreateSerializer(data=request.data)
    ser.is_valid(raise_exception=True)
    session = ChatSession.objects.create(
        owner=request.user if request.user.is_authenticated else None,
        title=ser.validated_data.get("title", "New dialogue"),
        context_type=ser.validated_data.get("context_type", ChatSession.ContextType.NONE),
        context_id=ser.validated_data.get("context_id"),
    )
    if not request.user.is_authenticated:
        _register_guest_session(_get_guest_id(request), session.id)
    return Response(ChatSessionSerializer(session).data, status=status.HTTP_201_CREATED)


@api_view(["GET"])
@permission_classes([AllowAny])
def list_sessions(request):
    """Session list, including message counts"""
    qs = _sessions_for_request(request)
    sessions = list(qs)
    # Prefetch message counts
    from django.db.models import Count
    counts = dict(
        ChatMessage.objects.filter(session__in=sessions)
        .values("session")
        .annotate(c=Count("id"))
        .values_list("session", "c")
    )
    for s in sessions:
        s._message_count = counts.get(s.id, 0)
    return Response(ChatSessionSerializer(sessions, many=True).data)


@api_view(["GET", "DELETE"])
@permission_classes([AllowAny])
def session_detail(request, session_id: int):
    """Session detail / delete"""
    if request.user.is_authenticated:
        qs = ChatSession.objects.filter(owner=request.user)
    else:
        qs = ChatSession.objects.filter(owner__isnull=True)
    session = get_object_or_404(qs, id=session_id)

    if request.method == "DELETE":
        _finalize_session_memory(session)
        session.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)

    return Response(ChatSessionSerializer(session).data)


@api_view(["PATCH"])
@permission_classes([AllowAny])
def update_session(request, session_id: int):
    """Update session title"""
    if request.user.is_authenticated:
        qs = ChatSession.objects.filter(owner=request.user)
    else:
        qs = ChatSession.objects.filter(owner__isnull=True)
    session = get_object_or_404(qs, id=session_id)
    title = request.data.get("title", "").strip()
    if title:
        session.title = title
        session.save(update_fields=["title"])
    return Response(ChatSessionSerializer(session).data)


# -- Messages --------------------------------------------------

@api_view(["GET"])
@permission_classes([AllowAny])
def list_messages(request, session_id: int):
    """Get session message history"""
    if request.user.is_authenticated:
        qs = ChatSession.objects.filter(owner=request.user)
    else:
        qs = ChatSession.objects.filter(owner__isnull=True)
    session = get_object_or_404(qs, id=session_id)
    messages = session.messages.order_by("created_at")
    return Response(ChatMessageSerializer(messages, many=True).data)


@api_view(["POST"])
@permission_classes([AllowAny])
def send_message(request, session_id: int):
    """Send a message and return an SSE streaming response or JSON"""
    if request.user.is_authenticated:
        qs = ChatSession.objects.filter(owner=request.user)
    else:
        qs = ChatSession.objects.filter(owner__isnull=True)
    session = get_object_or_404(qs, id=session_id)

    ser = ChatSendSerializer(data=request.data)
    ser.is_valid(raise_exception=True)
    content = ser.validated_data["content"]

    # Detect whether streaming is requested
    accept_stream = (
        request.headers.get("Accept", "").find("text/event-stream") != -1
        or request.GET.get("stream", "").lower() in ("1", "true", "yes")
    )

    if accept_stream:
        response = StreamingHttpResponse(
            chat_stream(session, content),
            content_type="text/event-stream",
            status=200,
        )
        response["Cache-Control"] = "no-cache"
        response["X-Accel-Buffering"] = "no"
        return response

    result = chat_non_stream(session, content)
    return Response(result)


@api_view(["POST"])
@permission_classes([AllowAny])
def run_action(request, session_id: int):
    """从Chat session触发 Agent workflow，并把结果持久化为Chat message。"""
    if request.user.is_authenticated:
        qs = ChatSession.objects.filter(owner=request.user)
    else:
        qs = ChatSession.objects.filter(owner__isnull=True)
    session = get_object_or_404(qs, id=session_id)

    ser = ChatActionSerializer(data=request.data)
    ser.is_valid(raise_exception=True)
    payload = ser.validated_data

    action = payload["action"]
    instruction = payload["instruction"]
    from .services import _chat_policy_response

    policy = _chat_policy_response(session, instruction)
    if policy is not None and policy[0] == "prompt_disclosure_request":
        user_msg = ChatMessage.objects.create(
            session=session,
            role=ChatMessage.Role.USER,
            content=instruction,
            metadata_json={
                "kind": "workflow_action_request",
                "action": action,
                "blocked": True,
                "reason": policy[0],
            },
        )
        assistant_msg = ChatMessage.objects.create(
            session=session,
            role=ChatMessage.Role.ASSISTANT,
            content=policy[1],
            metadata_json={"kind": "chat_policy_response", "reason": policy[0]},
        )
        return Response(
            {
                "user_message": ChatMessageSerializer(user_msg).data,
                "assistant_message": ChatMessageSerializer(assistant_msg).data,
                "dispatch": None,
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    user_msg = ChatMessage.objects.create(
        session=session,
        role=ChatMessage.Role.USER,
        content=instruction,
        metadata_json={
            "kind": "workflow_action_request",
            "action": action,
            "preferred_mode": payload.get("preferred_mode", "deep"),
        },
    )

    from apps.agent_router.service import dispatch_agent_request
    from apps.agent_router.types import DispatchRequestData

    contract_source = payload.get("contract_source", "")
    contract_source_origin = "request" if contract_source else ""
    if action == "audit" and not contract_source:
        contract_source, contract_source_origin = _extract_recent_solidity_source(session)

    if contract_source_origin:
        user_msg.metadata_json = {
            **(user_msg.metadata_json or {}),
            "contract_source_origin": contract_source_origin,
            "contract_source_chars": len(contract_source or ""),
        }
        user_msg.save(update_fields=["metadata_json"])

    data = DispatchRequestData(
        instruction=instruction,
        contract_source=contract_source,
        requirements_text=payload.get("requirements_text", ""),
        vuln_report=payload.get("vuln_report"),
        audit_job_id=payload.get("audit_job_id"),
        preferred_mode=payload.get("preferred_mode", "deep"),
        allow_auto_correction=payload.get("allow_auto_correction", True),
    )
    dispatch_payload, http_status = dispatch_agent_request(
        data=data,
        user=request.user,
        guest_id=_get_guest_id(request),
    )

    status_text = dispatch_payload.get("status") or "unknown"
    job_type = dispatch_payload.get("job_type") or ""
    job_id = dispatch_payload.get("job_id")
    if job_type and job_id:
        content = f"{action} workflow {status_text}: {job_type} #{job_id}"
    else:
        content = dispatch_payload.get("message") or f"{action} workflow {status_text}"

    assistant_msg = ChatMessage.objects.create(
        session=session,
        role=ChatMessage.Role.ASSISTANT,
        content=content,
        metadata_json={
            "kind": "workflow_dispatch",
            "action": action,
            "dispatch": dispatch_payload,
        },
    )

    if session.title == "New dialogue" and session.messages.filter(role="user").count() <= 1:
        session.title = instruction[:30]
        session.save(update_fields=["title"])

    response_status = status.HTTP_201_CREATED if http_status < 500 else http_status
    return Response(
        {
            "user_message": ChatMessageSerializer(user_msg).data,
            "assistant_message": ChatMessageSerializer(assistant_msg).data,
            "dispatch": dispatch_payload,
        },
        status=response_status,
    )


# ── MemorySystem挂钩 ────────────────────────────────

def _finalize_session_memory(session) -> None:
    """Trigger final compression before closing a session."""
    try:
        from apps.memory.service import finalize_session
        finalize_session(session)
    except ImportError:
        pass
    except Exception:
        pass
