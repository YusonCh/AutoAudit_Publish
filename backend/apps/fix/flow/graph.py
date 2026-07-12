"""
LangGraph vulnerability fix graph:
analyze_vuln → generate_fix → re_audit → (repair_from_audit → re_audit)* → report
"""

from __future__ import annotations

from .state import FixState
from .nodes import (
    MAX_FIX_AUDIT_REPAIR_ROUNDS,
    analyze_vuln_node,
    classify_and_check_node,
    fix_report_node,
    generate_fix_node,
    pattern_match_node,
    re_audit_node,
    refuse_node,
    repair_from_audit_node,
    route_after_classify,
    route_after_generate_fix_node,
    route_after_re_audit_node,
)

try:
    from langgraph.graph import END, StateGraph
except ImportError:
    StateGraph = None
    END = None

_FIX_APP = None


def build_fix_graph():
    """Build and compile vulnerability fix graph."""
    if StateGraph is None:
        return None

    global _FIX_APP
    if _FIX_APP is not None:
        return _FIX_APP

    graph = StateGraph(FixState)

    graph.add_node("pattern_match", pattern_match_node)
    graph.add_node("classify_and_check", classify_and_check_node)
    graph.add_node("refuse", refuse_node)
    graph.add_node("analyze_vuln", analyze_vuln_node)
    graph.add_node("generate_fix", generate_fix_node)
    graph.add_node("re_audit", re_audit_node)
    graph.add_node("repair_from_audit", repair_from_audit_node)
    graph.add_node("report", fix_report_node)

    graph.set_entry_point("pattern_match")
    graph.add_edge("pattern_match", "classify_and_check")
    graph.add_conditional_edges(
        "classify_and_check",
        route_after_classify,
        {
            "analyze_vuln": "analyze_vuln",
            "refuse": "refuse",
        },
    )
    graph.add_edge("refuse", END)
    graph.add_edge("analyze_vuln", "generate_fix")
    graph.add_conditional_edges(
        "generate_fix",
        route_after_generate_fix_node,
        {
            "report": "report",
            "re_audit": "re_audit",
        },
    )
    graph.add_conditional_edges(
        "re_audit",
        route_after_re_audit_node,
        {
            "repair_from_audit": "repair_from_audit",
            "report": "report",
        },
    )
    graph.add_edge("repair_from_audit", "re_audit")
    graph.add_edge("report", END)

    _FIX_APP = graph.compile()
    return _FIX_APP


def run_fix(
    original_contract: str,
    vuln_report: dict | None = None,
    *,
    user=None,
    guest_id: str = "",
    fix_job_id: int | None = None,
    output_mode: str = "patch",
) -> dict:
    """Run vulnerability fix pipeline"""
    report = vuln_report or {}
    app = build_fix_graph()

    initial: FixState = {
        "original_contract": original_contract,
        "vuln_report": report,
        "user": user,
        "guest_id": guest_id,
        "fix_job_id": fix_job_id,
        "output_mode": output_mode,
        "status_log": [],
    }

    if app is None:
        state: dict = {
            "original_contract": original_contract,
            "vuln_report": report,
            "user": user,
            "guest_id": guest_id,
            "fix_job_id": fix_job_id,
            "output_mode": output_mode,
            "status_log": [],
        }
        state.update(pattern_match_node(state))
        state.update(classify_and_check_node(state))
        if route_after_classify(state) == "refuse":
            state.update(refuse_node(state))
            return state
        state.update(analyze_vuln_node(state))
        state.update(generate_fix_node(state))
        if route_after_generate_fix_node(state) == "report":
            state.update(fix_report_node(state))
            return state
        for _ in range(MAX_FIX_AUDIT_REPAIR_ROUNDS + 1):
            state.update(re_audit_node(state))
            if route_after_re_audit_node(state) != "repair_from_audit":
                break
            state.update(repair_from_audit_node(state))
        state.update(fix_report_node(state))
        return state

    result = app.invoke(initial)
    return result


def run_fix_stream(
    original_contract: str,
    vuln_report: dict | None = None,
    *,
    user=None,
    guest_id: str = "",
    fix_job_id: int | None = None,
    output_mode: str = "patch",
):
    """Stream vulnerability fix execution"""
    report = vuln_report or {}
    app = build_fix_graph()

    initial: FixState = {
        "original_contract": original_contract,
        "vuln_report": report,
        "user": user,
        "guest_id": guest_id,
        "fix_job_id": fix_job_id,
        "output_mode": output_mode,
        "status_log": [],
    }

    if app is None:
        state: dict = {
            "original_contract": original_contract,
            "vuln_report": report,
            "user": user,
            "guest_id": guest_id,
            "fix_job_id": fix_job_id,
            "output_mode": output_mode,
            "status_log": [],
        }
        state.update(pattern_match_node(state))
        yield state
        state.update(classify_and_check_node(state))
        yield state
        if route_after_classify(state) == "refuse":
            state.update(refuse_node(state))
            yield state
            return
        state.update(analyze_vuln_node(state))
        yield state
        state.update(generate_fix_node(state))
        yield state
        if route_after_generate_fix_node(state) == "report":
            state.update(fix_report_node(state))
            yield state
            return
        for _ in range(MAX_FIX_AUDIT_REPAIR_ROUNDS + 1):
            state.update(re_audit_node(state))
            yield state
            if route_after_re_audit_node(state) != "repair_from_audit":
                break
            state.update(repair_from_audit_node(state))
            yield state
        state.update(fix_report_node(state))
        yield state
        return

    for s in app.stream(initial, stream_mode="values"):
        yield s
