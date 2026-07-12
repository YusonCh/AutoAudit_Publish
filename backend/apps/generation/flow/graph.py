"""
LangGraph contract generation graph:
pattern_match → (refuse | analyze) → generate → validate_package → audit_generated → (repair_generated → audit_generated)* → (sandbox_verify | refuse) → package
"""

from __future__ import annotations

from .state import GenerationState
from .nodes import (
    MAX_AUDIT_REPAIR_ROUNDS,
    analyze_node,
    audit_generated_contract_node,
    generate_node,
    package_node,
    pattern_match_node,
    refuse_node,
    route_after_package_validation,
    route_after_pattern_match,
    repair_generated_contract_node,
    route_after_audit_node,
    sandbox_verify_node,
    validate_generated_package_node,
)

try:
    from langgraph.graph import END, StateGraph
except ImportError:
    StateGraph = None
    END = None

_GEN_APP = None


def build_gen_graph():
    """Build and compile the contract generation graph."""
    if StateGraph is None:
        return None

    global _GEN_APP
    if _GEN_APP is not None:
        return _GEN_APP

    graph = StateGraph(GenerationState)

    graph.add_node("pattern_match", pattern_match_node)
    graph.add_node("refuse", refuse_node)
    graph.add_node("analyze", analyze_node)
    graph.add_node("generate", generate_node)
    graph.add_node("validate_package", validate_generated_package_node)
    graph.add_node("audit_generated", audit_generated_contract_node)
    graph.add_node("repair_generated", repair_generated_contract_node)
    graph.add_node("sandbox_verify", sandbox_verify_node)
    graph.add_node("package", package_node)

    graph.set_entry_point("pattern_match")
    graph.add_conditional_edges(
        "pattern_match",
        route_after_pattern_match,
        {
            "analyze": "analyze",
            "refuse": "refuse",
        },
    )
    graph.add_edge("refuse", END)
    graph.add_edge("analyze", "generate")
    graph.add_edge("generate", "validate_package")
    graph.add_conditional_edges(
        "validate_package",
        route_after_package_validation,
        {
            "validate_package": "validate_package",
            "audit_generated": "audit_generated",
            "sandbox_verify": "sandbox_verify",
            "refuse": "refuse",
        },
    )
    graph.add_conditional_edges(
        "audit_generated",
        route_after_audit_node,
        {
            "repair_generated": "repair_generated",
            "sandbox_verify": "sandbox_verify",
            "refuse": "refuse",
        },
    )
    graph.add_edge("repair_generated", "audit_generated")
    graph.add_edge("sandbox_verify", "package")
    graph.add_edge("package", END)

    _GEN_APP = graph.compile()
    return _GEN_APP


def run_generation(requirements_text: str, *, user=None, guest_id: str = "", generation_job_id: int | None = None, pattern_id: str = "", output_mode: str = "draft") -> dict:
    """Run contract generation pipeline"""
    if not requirements_text.strip():
        raise RuntimeError("requirements_text is empty")

    app = build_gen_graph()

    initial: GenerationState = {
        "requirements_text": requirements_text,
        "user": user,
        "guest_id": guest_id,
        "generation_job_id": generation_job_id,
        "pattern_id": pattern_id,
        "output_mode": output_mode,
        "status_log": [],
    }

    if app is None:
        # 降级：Manual顺序执行
        state: dict = {
            "requirements_text": requirements_text,
            "user": user,
            "guest_id": guest_id,
            "generation_job_id": generation_job_id,
            "pattern_id": pattern_id,
            "output_mode": output_mode,
            "status_log": [],
        }
        state.update(pattern_match_node(state))
        if route_after_pattern_match(state) == "refuse":
            state.update(refuse_node(state))
            return state
        state.update(analyze_node(state))
        state.update(generate_node(state))
        for _ in range(3):
            state.update(validate_generated_package_node(state))
            route = route_after_package_validation(state)
            if route == "refuse":
                state.update(refuse_node(state))
                return state
            if route == "sandbox_verify":
                state.update(sandbox_verify_node(state))
                state.update(package_node(state))
                return state
            if route != "validate_package":
                break
        for _ in range(MAX_AUDIT_REPAIR_ROUNDS + 1):
            state.update(audit_generated_contract_node(state))
            route = route_after_audit_node(state)
            if route == "refuse":
                state.update(refuse_node(state))
                return state
            if route != "repair_generated":
                break
            state.update(repair_generated_contract_node(state))
        state.update(sandbox_verify_node(state))
        state.update(package_node(state))
        return state

    result = app.invoke(initial)
    return result


def run_generation_stream(requirements_text: str, *, user=None, guest_id: str = "", generation_job_id: int | None = None, pattern_id: str = "", output_mode: str = "draft"):
    """Stream contract generation and return state step by step"""
    if not requirements_text.strip():
        raise RuntimeError("requirements_text is empty")

    app = build_gen_graph()

    initial: GenerationState = {
        "requirements_text": requirements_text,
        "user": user,
        "guest_id": guest_id,
        "generation_job_id": generation_job_id,
        "pattern_id": pattern_id,
        "output_mode": output_mode,
        "status_log": [],
    }

    if app is None:
        state: dict = {
            "requirements_text": requirements_text,
            "user": user,
            "guest_id": guest_id,
            "generation_job_id": generation_job_id,
            "pattern_id": pattern_id,
            "output_mode": output_mode,
            "status_log": [],
        }
        state.update(pattern_match_node(state))
        yield state
        if route_after_pattern_match(state) == "refuse":
            state.update(refuse_node(state))
            yield state
            return
        state.update(analyze_node(state))
        yield state
        state.update(generate_node(state))
        yield state
        for _ in range(3):
            state.update(validate_generated_package_node(state))
            yield state
            route = route_after_package_validation(state)
            if route == "refuse":
                state.update(refuse_node(state))
                yield state
                return
            if route == "sandbox_verify":
                state.update(sandbox_verify_node(state))
                yield state
                state.update(package_node(state))
                yield state
                return
            if route != "validate_package":
                break
        for _ in range(MAX_AUDIT_REPAIR_ROUNDS + 1):
            state.update(audit_generated_contract_node(state))
            yield state
            route = route_after_audit_node(state)
            if route == "refuse":
                state.update(refuse_node(state))
                yield state
                return
            if route != "repair_generated":
                break
            state.update(repair_generated_contract_node(state))
            yield state
        state.update(sandbox_verify_node(state))
        yield state
        state.update(package_node(state))
        yield state
        return

    for s in app.stream(initial, stream_mode="values"):
        yield s
