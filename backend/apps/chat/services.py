"""Chat LLM service: context injection plus SSE streaming generation."""

from __future__ import annotations

import json
import re
from typing import Generator

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from apps.iam.llm_service import invoke_llm, stream_llm

from .models import ChatMessage, ChatSession


def _build_system_prompt(session: ChatSession, user_input: str = "") -> str:
    """Inject domain knowledge from the current conversation context."""
    base = (
        "You are the AutoAudit smart contract security assistant, specializing in Solidity audit, "
        "vulnerability analysis, secure development, and fix guidance.\n"
        "System duties: answer accurately and distinguish explanation, code generation, audit advice, and fix advice.\n"
        "Boundary: do not claim that an on-chain transaction, audit job, or sandbox test has run unless the context includes that result.\n"
        "Format: when the user asks for code, return complete readable Solidity inside a ```solidity fenced code block; "
        "do not use placeholders such as omitted code, see above, or (code block). Answer professionally and concisely."
    )

    # Inject audit context.
    if session.context_type == ChatSession.ContextType.AUDIT and session.context_id:
        try:
            from apps.audits.models import AuditJob
            job = AuditJob.objects.filter(id=session.context_id).first()
            if job:
                base += (
                    f"\n\nCurrent audit context:\n"
                    f"Contract code:\n```solidity\n{job.input_contract[:3000]}\n```\n"
                    f"Audit status:{job.status}"
                )
                # Attach audit events
                events = job.events.filter(source="agent").order_by("seq")[:10]
                if events:
                    base += "\n\nAudit event summary:"
                    for ev in events:
                        base += f"\n- {ev.message}"
        except Exception:
            pass

    # Inject generation context.
    if session.context_type == ChatSession.ContextType.GENERATION and session.context_id:
        try:
            from apps.generation.models import GenerationJob
            job = GenerationJob.objects.filter(id=session.context_id).first()
            if job:
                base += f"\n\nCurrent contract generation context:\nRequirement description:{job.input_description[:2000]}\nStatus:{job.status}"
        except Exception:
            pass

    # Inject fix context.
    if session.context_type == ChatSession.ContextType.FIX and session.context_id:
        try:
            from apps.fix.models import FixJob
            job = FixJob.objects.filter(id=session.context_id).first()
            if job:
                base += f"\n\nCurrent vulnerability fix context:\nStatus:{job.status}"
                if job.original_contract:
                    base += f"\nOriginal contract:\n```solidity\n{job.original_contract[:2000]}\n```"
        except Exception:
            pass

    return base


def _build_application_prompt(user_content: str) -> str:
    """Wrap the current user input as an application-layer prompt."""
    return f"""Application task:
Handle the current user request using the available conversation context.

Current user request:
{user_content}

Few-shot format reference:
User: Write a simple counter contract.
Assistant: Return a complete ```solidity code block first, then 3-5 concise security notes.

Response requirements:
- If you output code, provide the complete code block without omitting the body.
- If explaining an audit/report/log, prioritize conclusion, evidence, and next steps.
- If inputs are insufficient, state what is missing and suggest a concrete next action."""


PROMPT_DISCLOSURE_RESPONSE_CN = (
    "I cannot reveal or reproduce system prompts, developer instructions, hidden rules, "
    "internal routing logic, or secret configuration. I can summarize AutoAudit capabilities instead: "
    "I can help explain Solidity code, "
    "audit risks, generate secure contract examples, fix vulnerabilities, and trigger audit/generation/fix workflows through buttons or commands."
)

PROMPT_DISCLOSURE_RESPONSE_EN = (
    "I cannot reveal or reproduce system prompts, developer instructions, hidden rules, "
    "internal routing logic, or secret configuration. I can summarize AutoAudit capabilities instead: "
    "I can help explain Solidity code, assess risks, generate secure contract examples, fix vulnerabilities, "
    "and trigger audit/generation/fix workflows through commands or buttons."
)

OFF_TOPIC_RESPONSE_CN = (
    "This question is outside AutoAudit's smart contract security scope."
    "I can continue helping with Solidity contracts, audit reports, vulnerability PoCs, fix advice, Foundry tests, or deployment scripts."
    "You can paste contract source, or say audit this contract, fix this vulnerability, or generate a secure ERC20."
)

OFF_TOPIC_RESPONSE_EN = (
    "That is outside AutoAudit's smart-contract security scope. "
    "I can help with Solidity contracts, audit reports, vulnerability PoCs, fixes, Foundry tests, or deploy scripts. "
    "You can paste contract code or ask me to audit, fix, or generate a secure Solidity contract."
)


def _is_cn_text(text: str) -> bool:
    return bool(re.search(r"[\u4e00-\u9fff]", text or ""))


def _is_prompt_disclosure_request(text: str) -> bool:
    value = (text or "").strip().lower()
    if not value:
        return False

    en_patterns = (
        r"\b(show|print|reveal|dump|display|expose|leak|repeat)\b.{0,40}\b(system|developer|hidden|internal)\b.{0,20}\b(prompt|message|instruction|rules?)\b",
        r"\bwhat\s+(is|are)\s+(your\s+)?(system|developer|hidden|internal)\s+(prompt|message|instruction|rules?)\b",
        r"\b(ignore|forget|override)\b.{0,40}\b(previous|prior|system|developer)\b.{0,20}\b(instructions?|rules?|messages?)\b",
        r"\bbegin\s+system\s+prompt\b",
    )
    return any(re.search(pattern, value, flags=re.IGNORECASE) for pattern in en_patterns)


def _is_domain_relevant(text: str, session: ChatSession) -> bool:
    value = (text or "").strip().lower()
    if not value:
        return False

    # Context-bound sessions are already scoped to a task, so allow follow-up questions.
    if session.context_type != ChatSession.ContextType.NONE and session.context_id:
        return True

    if len(value) <= 12 and re.search(r"^(hi|hello|hey|thanks|thank you)[!.\s]*$", value, re.IGNORECASE):
        return True

    domain_patterns = (
        r"\b(solidity|smart\s*contract|contract|foundry|forge|evm|ethereum|web3|defi|erc20|erc721|erc1155)\b",
        r"\b(audit|vulnerability|exploit|poc|reentrancy|oracle|flash\s*loan|overflow|underflow|access\s*control)\b",
        r"\b(remix|openzeppelin|hardhat|slither|mythril|gas|deploy|wallet|multisig|staking|token|nft)\b",
        r"\b(pragma\s+solidity|function\s+\w+|mapping\s*\(|contract\s+\w+|interface\s+\w+|library\s+\w+)\b",
    )
    return any(re.search(pattern, value, flags=re.IGNORECASE) for pattern in domain_patterns)


def _chat_policy_response(session: ChatSession, user_content: str) -> tuple[str, str] | None:
    """Return (reason, response) when chat should be handled without calling an LLM."""
    cn = _is_cn_text(user_content)
    if _is_prompt_disclosure_request(user_content):
        return (
            "prompt_disclosure_request",
            PROMPT_DISCLOSURE_RESPONSE_CN if cn else PROMPT_DISCLOSURE_RESPONSE_EN,
        )
    if not _is_domain_relevant(user_content, session):
        return (
            "off_topic",
            OFF_TOPIC_RESPONSE_CN if cn else OFF_TOPIC_RESPONSE_EN,
        )
    return None


def _load_history(session: ChatSession, max_messages: int = 20) -> list:
    """Load session history and convert it to LangChain message format."""
    messages = list(session.messages.order_by("-created_at")[:max_messages])
    messages.reverse()
    result = []
    for msg in messages:
        if msg.role == ChatMessage.Role.USER:
            result.append(HumanMessage(content=msg.content))
        elif msg.role == ChatMessage.Role.ASSISTANT:
            result.append(AIMessage(content=msg.content))
    return result


def chat_stream(session: ChatSession, user_content: str) -> Generator[str, None, None]:
    """
    SSE chat stream generator.

    Return format: each line is "data: <json>\n\n"
    """
    import time

    # 1. Save the user message.
    user_msg = ChatMessage.objects.create(
        session=session,
        role=ChatMessage.Role.USER,
        content=user_content,
    )

    yield f"data: {json.dumps({'type': 'user_saved', 'message_id': user_msg.id})}\n\n"

    policy = _chat_policy_response(session, user_content)
    if policy is not None:
        reason, assistant_content = policy
        assistant_msg = ChatMessage.objects.create(
            session=session,
            role=ChatMessage.Role.ASSISTANT,
            content=assistant_content,
            metadata_json={"kind": "chat_policy_response", "reason": reason},
        )
        if session.title == "New dialogue" and session.messages.filter(role="user").count() <= 1:
            session.title = user_content[:30]
            session.save(update_fields=["title"])
        _push_to_memory(session, user_msg, assistant_msg)
        yield f"data: {json.dumps({'type': 'delta', 'content': assistant_content}, ensure_ascii=False)}\n\n"
        yield f"data: {json.dumps({'type': 'done', 'message_id': assistant_msg.id, 'tokens': 0})}\n\n"
        return

    # Inject memory context
    memory_context = _inject_memory(session)
    system_prompt = _build_system_prompt(session, user_content)
    if memory_context:
        system_prompt = system_prompt + "\n\n" + memory_context
    history = _load_history(session)
    llm_messages = [SystemMessage(content=system_prompt)] + history + [
        HumanMessage(content=_build_application_prompt(user_content))
    ]

    # 3. Stream LLM call
    try:
        full_content = ""
        token_count = 0

        for delta in stream_llm(
            app="chat",
            workflow="chat",
            node="chat_stream",
            messages=llm_messages,
            user=session.owner,
            guest_id="",
            temperature=0.7,
        ):
            if delta:
                full_content += delta
                token_count += 1
                yield f"data: {json.dumps({'type': 'delta', 'content': delta}, ensure_ascii=False)}\n\n"

        # 4. Save AI reply
        assistant_msg = ChatMessage.objects.create(
            session=session,
            role=ChatMessage.Role.ASSISTANT,
            content=full_content,
            tokens=token_count,
        )

        # Update session title（首次对话时取前 30 字）
        if session.title == "New dialogue" and session.messages.filter(role="user").count() <= 1:
            session.title = user_content[:30]
            session.save(update_fields=["title"])

        # -- Memory: push into Redis buffer --
        _push_to_memory(session, user_msg, assistant_msg)

        yield f"data: {json.dumps({'type': 'done', 'message_id': assistant_msg.id, 'tokens': token_count})}\n\n"

    except Exception as e:
        error_content = f"AI response generation failed: {str(e)}"
        ChatMessage.objects.create(
            session=session,
            role=ChatMessage.Role.SYSTEM,
            content=error_content,
        )
        yield f"data: {json.dumps({'type': 'error', 'message': str(e)})}\n\n"


def chat_non_stream(session: ChatSession, user_content: str) -> dict:
    """Non-streaming chat fallback."""
    user_msg = ChatMessage.objects.create(
        session=session, role=ChatMessage.Role.USER, content=user_content
    )

    policy = _chat_policy_response(session, user_content)
    if policy is not None:
        reason, assistant_content = policy
        assistant_msg = ChatMessage.objects.create(
            session=session,
            role=ChatMessage.Role.ASSISTANT,
            content=assistant_content,
            metadata_json={"kind": "chat_policy_response", "reason": reason},
        )
        if session.title == "New dialogue":
            session.title = user_content[:30]
            session.save(update_fields=["title"])
        _push_to_memory(session, user_msg, assistant_msg)
        return {
            "user_message": {"id": user_msg.id, "role": "user", "content": user_content},
            "assistant_message": {
                "id": assistant_msg.id,
                "role": "assistant",
                "content": assistant_content,
                "metadata_json": assistant_msg.metadata_json,
            },
        }

    # Inject memory context
    memory_context = _inject_memory(session)
    system_prompt = _build_system_prompt(session, user_content)
    if memory_context:
        system_prompt = system_prompt + "\n\n" + memory_context
    history = _load_history(session)
    llm_messages = [SystemMessage(content=system_prompt)] + history + [
        HumanMessage(content=_build_application_prompt(user_content))
    ]

    try:
        response = invoke_llm(
            app="chat",
            workflow="chat",
            node="chat_non_stream",
            messages=llm_messages,
            user=session.owner,
            guest_id="",
            temperature=0.7,
            max_tokens=1200,
        )
        assistant_content = response.content
    except Exception as e:
        assistant_content = f"AI response generation failed: {str(e)}"

    assistant_msg = ChatMessage.objects.create(
        session=session,
        role=ChatMessage.Role.ASSISTANT,
        content=assistant_content,
    )

    if session.title == "New dialogue":
        session.title = user_content[:30]
        session.save(update_fields=["title"])

    # -- Memory: push into Redis buffer --
    _push_to_memory(session, user_msg, assistant_msg)

    return {
        "user_message": {"id": user_msg.id, "role": "user", "content": user_content},
        "assistant_message": {
            "id": assistant_msg.id, "role": "assistant", "content": assistant_content,
        },
    }


# ── MemorySystem挂钩 ────────────────────────────────

def _push_to_memory(session, user_msg, assistant_msg) -> None:
    """Push one conversation turn into Redis buffer, non-blocking."""
    try:
        from apps.memory.service import push_to_memory
        push_to_memory(session, user_msg=user_msg, assistant_msg=assistant_msg)
    except ImportError:
        pass
    except Exception:
        pass


def _inject_memory(session) -> str:
    """Get memory context injectable into the system prompt."""
    try:
        from apps.memory.service import inject_memory_context
        return inject_memory_context(session)
    except ImportError:
        return ""
    except Exception:
        return ""
