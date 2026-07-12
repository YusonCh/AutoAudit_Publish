from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import Any, Generator

from langchain_openai import ChatOpenAI

from .llm import resolve_llm_settings
from .models import LLMCallLog, UsageRecord


@dataclass(frozen=True)
class LLMCallResult:
    content: str
    parsed_json: dict[str, Any] | None
    model: str
    provider: str
    source: str
    latency_ms: int
    tokens_in: int
    tokens_out: int
    success: bool
    error_type: str = ""
    error_message: str = ""


def _message_text(message: Any) -> str:
    content = getattr(message, "content", message)
    if isinstance(content, str):
        return content
    return str(content)


def _estimate_tokens(text: str) -> int:
    if not text:
        return 0
    # Conservative rough estimate for observability before provider usage metadata is wired.
    return max(1, len(text) // 4)


def _extract_json(text: str) -> dict[str, Any]:
    value = (text or "").strip()
    fenced = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", value)
    if fenced:
        value = fenced.group(1).strip()
    else:
        obj = re.search(r"\{[\s\S]*\}", value)
        if obj:
            value = obj.group(0)

    # 1) direct parse
    try:
        parsed = json.loads(value)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # 2) fix unterminated strings: append missing closing quote + brace
    stripped = value.rstrip()
    if stripped.endswith('"'):
        stripped += "}"  # missing closing brace after final string
    else:
        # try appending `"}`
        stripped += '"}'
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # 3) last resort: scan for the outermost {} and balance braces
    start = value.find("{")
    if start >= 0:
        # find matching closing brace by counting
        depth = 0
        end = start
        for i in range(start, len(value)):
            ch = value[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        if end > start:
            candidate = value[start:end]
            try:
                parsed = json.loads(candidate)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass

    raise ValueError("LLM response is not valid JSON and could not be recovered.")


def invoke_llm(
    *,
    app: str,
    workflow: str = "",
    node: str = "",
    messages: list[Any],
    user=None,
    guest_id: str = "",
    model_id: str = "",
    temperature: float = 0.1,
    max_tokens: int = 700,
    expect_json: bool = False,
    guardrails_enabled: bool = True,
    content_source: str = "llm_messages",
) -> LLMCallResult:
    if guardrails_enabled:
        from apps.guardrails.service import GuardrailService

        guardrail_result = GuardrailService().check_messages(
            app=app,
            workflow=workflow,
            node=node,
            messages=messages,
            user=user,
            guest_id=guest_id,
            content_source=content_source,
        )
        messages = guardrail_result.messages

    settings = resolve_llm_settings(user=user, guest_id=guest_id, app=app, model_id=model_id)
    input_text = "\n".join(_message_text(message) for message in messages)
    tokens_in = _estimate_tokens(input_text)
    started = time.monotonic()

    try:
        llm = ChatOpenAI(
            model=settings.model,
            api_key=settings.api_key,
            base_url=settings.base_url,
            temperature=temperature,
            max_tokens=max_tokens,
        )
        response = llm.invoke(messages)
        content = str(getattr(response, "content", response) or "")
        parsed_json = None
        if expect_json:
            try:
                parsed_json = _extract_json(content)
            except (json.JSONDecodeError, ValueError):
                parsed_json = None
        tokens_out = _estimate_tokens(content)
        latency_ms = int((time.monotonic() - started) * 1000)

        LLMCallLog.objects.create(
            user=user if getattr(user, "is_authenticated", False) else None,
            app=app,
            workflow=workflow,
            node=node,
            model=settings.model,
            provider=settings.provider,
            source=settings.source,
            base_url=settings.base_url,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            latency_ms=latency_ms,
            success=True,
        )
        try:
            UsageRecord.objects.create(
                user=user if getattr(user, "is_authenticated", False) else None,
                app=app,
                model=settings.model,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
            )
        except Exception:
            # Detailed call logs are authoritative for the new path; keep legacy usage best-effort.
            pass

        return LLMCallResult(
            content=content,
            parsed_json=parsed_json,
            model=settings.model,
            provider=settings.provider,
            source=settings.source,
            latency_ms=latency_ms,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            success=True,
        )
    except Exception as exc:
        latency_ms = int((time.monotonic() - started) * 1000)
        LLMCallLog.objects.create(
            user=user if getattr(user, "is_authenticated", False) else None,
            app=app,
            workflow=workflow,
            node=node,
            model=settings.model,
            provider=settings.provider,
            source=settings.source,
            base_url=settings.base_url,
            tokens_in=tokens_in,
            tokens_out=0,
            latency_ms=latency_ms,
            success=False,
            error_type=exc.__class__.__name__,
            error_message=str(exc),
        )
        raise


def stream_llm(
    *,
    app: str,
    workflow: str = "",
    node: str = "",
    messages: list[Any],
    user=None,
    guest_id: str = "",
    model_id: str = "",
    temperature: float = 0.7,
    guardrails_enabled: bool = True,
    content_source: str = "llm_messages",
) -> Generator[str, None, None]:
    if guardrails_enabled:
        from apps.guardrails.service import GuardrailService

        guardrail_result = GuardrailService().check_messages(
            app=app,
            workflow=workflow,
            node=node,
            messages=messages,
            user=user,
            guest_id=guest_id,
            content_source=content_source,
        )
        messages = guardrail_result.messages

    settings = resolve_llm_settings(user=user, guest_id=guest_id, app=app, model_id=model_id)
    input_text = "\n".join(_message_text(message) for message in messages)
    tokens_in = _estimate_tokens(input_text)
    started = time.monotonic()
    full_content = ""

    try:
        llm = ChatOpenAI(
            model=settings.model,
            api_key=settings.api_key,
            base_url=settings.base_url,
            temperature=temperature,
            streaming=True,
        )
        for chunk in llm.stream(messages):
            delta = str(getattr(chunk, "content", chunk) or "")
            if delta:
                full_content += delta
                yield delta

        tokens_out = _estimate_tokens(full_content)
        latency_ms = int((time.monotonic() - started) * 1000)
        LLMCallLog.objects.create(
            user=user if getattr(user, "is_authenticated", False) else None,
            app=app,
            workflow=workflow,
            node=node,
            model=settings.model,
            provider=settings.provider,
            source=settings.source,
            base_url=settings.base_url,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            latency_ms=latency_ms,
            success=True,
        )
        try:
            UsageRecord.objects.create(
                user=user if getattr(user, "is_authenticated", False) else None,
                app=app,
                model=settings.model,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
            )
        except Exception:
            pass
    except Exception as exc:
        latency_ms = int((time.monotonic() - started) * 1000)
        LLMCallLog.objects.create(
            user=user if getattr(user, "is_authenticated", False) else None,
            app=app,
            workflow=workflow,
            node=node,
            model=settings.model,
            provider=settings.provider,
            source=settings.source,
            base_url=settings.base_url,
            tokens_in=tokens_in,
            tokens_out=_estimate_tokens(full_content),
            latency_ms=latency_ms,
            success=False,
            error_type=exc.__class__.__name__,
            error_message=str(exc),
        )
        raise
