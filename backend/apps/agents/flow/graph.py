"""
LangGraph 审计图定义：
- kg_mapper: 查询 knowdit KG，召回历史 DeFi semantic → finding 证据
- candidate_analyzer: 基于当前代码 + KG 证据生成候选漏洞
- auditor: Chroma RAG + LLM 生成验证 PoC，无 Mock/启发式跳过
- sandbox: Docker Foundry（forge test），无确定性 PoC 兜底
- generate_report: 汇总 KG/RAG/PoC/沙盒执行结果
- debate: Debate Room 交叉质询并写回 final_report

从仓库根目录运行：python -m backend.apps.agents.flow.graph
"""

import sys
from pathlib import Path

_root = Path(__file__).resolve().parent.parent.parent.parent.parent
if str(_root) not in sys.path:
    sys.path.insert(0, str(_root))

from .state import AuditState
from .nodes import (
    auditor_node,
    candidate_analyzer_node,
    debate_node,
    import_gate_node,
    kg_mapper_node,
    rag_auditor_node,
    report_node,
    sandbox_node,
    sandbox_reflection_node,
)

try:
    from langgraph.graph import END, StateGraph
except ImportError:
    StateGraph = None
    END = None


_APP = None


def build_graph():
    """构建并编译图。若无 langgraph 则返回 None。"""
    if StateGraph is None:
        return None

    global _APP
    if _APP is not None:
        return _APP

    graph = StateGraph(AuditState)

    graph.add_node("kg_mapper", kg_mapper_node)
    graph.add_node("rag_auditor", rag_auditor_node)
    graph.add_node("candidate_analyzer", candidate_analyzer_node)
    graph.add_node("auditor", auditor_node)
    graph.add_node("import_gate", import_gate_node)
    graph.add_node("sandbox", sandbox_node)
    graph.add_node("sandbox_reflection", sandbox_reflection_node)
    graph.add_node("generate_report", report_node)
    graph.add_node("debate", debate_node)

    graph.set_entry_point("kg_mapper")
    graph.add_edge("kg_mapper", "rag_auditor")
    graph.add_edge("rag_auditor", "candidate_analyzer")
    graph.add_edge("candidate_analyzer", "auditor")
    graph.add_edge("auditor", "import_gate")

    # Conditional routing: skip sandbox if import gate blocked
    def _route_after_import_gate(state: dict) -> str:
        gate = state.get("import_gate_result") or {}
        if gate.get("passed", True):
            return "sandbox"
        return "sandbox_reflection"

    graph.add_conditional_edges(
        "import_gate",
        _route_after_import_gate,
        {"sandbox": "sandbox", "sandbox_reflection": "sandbox_reflection"},
    )

    graph.add_edge("sandbox", "sandbox_reflection")
    graph.add_edge("sandbox_reflection", "generate_report")
    graph.add_edge("generate_report", "debate")
    graph.add_edge("debate", END)

    _APP = graph.compile()
    return _APP


def run_audit(
    contract_source: str,
    audit_mode: str = "deep",
    *,
    model_id: str = "",
    audit_job=None,
    user=None,
    guest_id: str = "",
    candidate_findings: list | None = None,
) -> dict:
    """
    单次审计入口。可替换为 stream 供前端消费。
    audit_mode: deep=Docker Foundry 执行 PoC；quick=跳过 Docker，仅保留 RAG+LLM PoC。
    model_id: 可选，指定 LLM 模型 ID（来自 SUPPORTED_LLM_MODELS），空=后端default。
    """
    mode = (audit_mode or "deep").strip().lower()
    if mode not in ("quick", "deep"):
        mode = "deep"

    app = build_graph()
    if app is None:
        # 降级：无 langgraph 依赖时，按固定顺序执行节点，保证 demo 可跑通
        state: dict = {
            "contract_source": contract_source,
            "audit_mode": mode,
            "model_id": model_id,
            "audit_job": audit_job,
            "user": user,
            "guest_id": guest_id,
            "candidate_findings": candidate_findings or [],
            "status_log": [],
        }
        state.update(kg_mapper_node(state))
        state.update(rag_auditor_node(state))
        state.update(candidate_analyzer_node(state))
        state.update(auditor_node(state))
        state.update(import_gate_node(state))
        gate_passed = (state.get("import_gate_result") or {}).get("passed", True)
        if gate_passed:
            state.update(sandbox_node(state))
        else:
            state["sandbox_result"] = {
                "success": False, "exit_code": None,
                "stdout": "", "stderr": (state.get("import_gate_result") or {}).get("message", ""),
                "error_type": "import_gate_blocked",
                "compiler_errors": None,
                "test_summary": "Not executed（environment not supported）",
                "timed_out": False, "skipped": True,
            }
        state.update(sandbox_reflection_node(state))
        state.update(report_node(state))
        state.update(debate_node(state))
        return state

    initial: AuditState = {
        "contract_source": contract_source,
        "audit_mode": mode,
        "model_id": model_id,
        "audit_job": audit_job,
        "user": user,
        "guest_id": guest_id,
        "candidate_findings": candidate_findings or [],
        "status_log": [],
    }
    result = app.invoke(initial)
    return result


def run_audit_stream(
    contract_source: str,
    audit_mode: str = "deep",
    *,
    model_id: str = "",
    audit_job=None,
    user=None,
    guest_id: str = "",
    candidate_findings: list | None = None,
):
    """
    流式审计Entry points:按节点执行顺序持续返回最新状态，用于前端实时展示进度。
    """
    mode = (audit_mode or "deep").strip().lower()
    if mode not in ("quick", "deep"):
        mode = "deep"

    app = build_graph()
    if app is None:
        # 降级：无 langgraph 依赖时，Manual依次调用三个节点并逐步 yield
        state: dict = {
            "contract_source": contract_source,
            "audit_mode": mode,
            "model_id": model_id,
            "audit_job": audit_job,
            "user": user,
            "guest_id": guest_id,
            "candidate_findings": candidate_findings or [],
            "status_log": [],
        }
        state.update(kg_mapper_node(state))
        yield state
        state.update(rag_auditor_node(state))
        yield state
        state.update(candidate_analyzer_node(state))
        yield state
        state.update(auditor_node(state))
        yield state
        state.update(import_gate_node(state))
        yield state
        gate_passed = (state.get("import_gate_result") or {}).get("passed", True)
        if gate_passed:
            state.update(sandbox_node(state))
        else:
            state["sandbox_result"] = {
                "success": False, "exit_code": None,
                "stdout": "", "stderr": (state.get("import_gate_result") or {}).get("message", ""),
                "error_type": "import_gate_blocked",
                "compiler_errors": None,
                "test_summary": "Not executed（environment not supported）",
                "timed_out": False, "skipped": True,
            }
        yield state
        state.update(sandbox_reflection_node(state))
        yield state
        state.update(report_node(state))
        yield state
        state.update(debate_node(state))
        yield state
        return

    initial: AuditState = {
        "contract_source": contract_source,
        "audit_mode": mode,
        "model_id": model_id,
        "audit_job": audit_job,
        "user": user,
        "guest_id": guest_id,
        "candidate_findings": candidate_findings or [],
        "status_log": [],
    }
    # 使用 LangGraph 的 stream 接口，直接按状态流输出
    for s in app.stream(initial, stream_mode="values"):
        yield s


if __name__ == "__main__":
    import json
    # 本地快速测试（RAG + 生成 PoC，无沙盒）
    demo_contract = """
    contract VulnerableVault {
        mapping(address => uint256) public balances;
        function deposit() external payable { balances[msg.sender] += msg.value; }
        function withdraw() external {
            uint256 amt = balances[msg.sender];
            (bool ok,) = msg.sender.call{value: amt}("");
            require(ok);
            balances[msg.sender] = 0;
        }
    }
    """
    out = run_audit(demo_contract)

    # 输出到终端
    print("=== Status log ===")
    for entry in out.get("status_log") or []:
        print(f"  [{entry.get('node')}] {entry.get('message')}")

    report = out.get("final_report")
    if report:
        print("\n=== Final report ===")
        print("  vuln_hypothesis:", (report.get("vuln_hypothesis") or "")[:200])
        print("  rag_context_count:", report.get("rag_context_count"))
        poc = report.get("generated_poc") or ""
        print("  generated_poc (length):", len(poc), "chars")
        if poc:
            print("  generated_poc (preview):\n" + poc[:500] + ("..." if len(poc) > 500 else ""))

    # 输出到带序列号的子文件夹，避免多次测试覆盖
    base_out = Path(__file__).resolve().parent.parent.parent.parent / "agent_output"
    try:
        base_out.mkdir(parents=True, exist_ok=True)
        # 已有 001, 002, ... 则取最大+1，否则从 001 开始
        existing = [d.name for d in base_out.iterdir() if d.is_dir() and d.name.isdigit()]
        next_num = max([int(n) for n in existing], default=0) + 1
        run_id = f"{next_num:03d}"
        out_dir = base_out / run_id
        out_dir.mkdir(parents=True, exist_ok=True)

        # 1. 报告（不含 generated_poc 正文，仅注明 PoC 文件路径）
        report_dump = {
            "run_id": run_id,
            "status_log": out.get("status_log"),
            "final_report": report if report else None,
        }
        report_path = out_dir / "report.json"
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(report_dump, f, ensure_ascii=False, indent=2)

        # 2. generated_poc 单独写入 .sol 文件
        poc_content = (report.get("generated_poc") or "") if report else ""
        poc_path = out_dir / "Attack.t.sol"
        with open(poc_path, "w", encoding="utf-8") as f:
            f.write(poc_content)

        print(f"\n>>> Output folder: {out_dir}  (run #{run_id})")
        print(f"    - report.json   (status_log + final_report)")
        print(f"    - Attack.t.sol  (generated_poc)")
    except Exception as e:
        print(f"\n>>> Could not write output: {e}")
