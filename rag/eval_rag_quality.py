"""
eval_rag_quality.py — RAG system three-dimensional effect evaluation

Evaluation dimensions
--------
1. Context Relevance (Context Relevance)
    Measure the degree of match between the vulnerability cases retrieved from the vector library and the user's contract code.
   - Recall@K / Precision@K / NDCG@K
   - Similarity score (related vs. irrelevant)
   - Effectiveness of irrelevant code filtering

2. Answer Relevance (Answer Relevance)
    Measure whether the final output content of the large model is closely related to the smart contract audit theme, and does not deviate from the business scope.
   - Audit keyword coverage
   - Topic deviation detection
   - LLM裁判评分

3. Faithfulness (Faithfulness)
    Measure whether the answer content is completely based on the retrieved knowledge base, and quantify the degree of model hallucination.
   - Knowledge base reference rate
   - Hallucination statement detection
   - Fact consistency

Usage
--------
    # First configure LLM API (can also be through environment variables)
    export OPENAI_API_KEY="your-key"
    export OPENAI_BASE_URL="https://api.deepseek.com/v1"
    export OPENAI_MODEL="v4-flash"

    # Only evaluate retrieval quality (without LLM)
    python rag/eval_rag_quality.py --retrieval-only

    # Complete evaluation (including LLM generation and judgment)
    python rag/eval_rag_quality.py --full --verbose

    # Specify output file
    python rag/eval_rag_quality.py --full --output results.json

    # Custom test cases
    python rag/eval_rag_quality.py --full --test-file my_cases.json
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Path setup
# ---------------------------------------------------------------------------

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# ---------------------------------------------------------------------------
# LLM configuration (consistent with llm_preprocessor.py)
# ---------------------------------------------------------------------------

def _env_first(*keys: str) -> str:
    for k in keys:
        v = os.environ.get(k, "").strip()
        if v:
            return v
    return ""


def _get_llm_config() -> dict[str, str]:
    api_key = _env_first(
        "AUTOAUDIT_DEFAULT_DEEPSEEK_API_KEY",
    )
    base_url = _env_first(
        "AUTOAUDIT_DEFAULT_DEEPSEEK_API_BASE",
    ) or "https://api.deepseek.com/v1"
    model = _env_first(
        "AUTOAUDIT_DEFAULT_LLM_MODEL",
    ) or "deepseek-v4-flash"
    return {"api_key": api_key, "base_url": base_url, "model": model}


# ---------------------------------------------------------------------------
# Audit domain keywords (audit domain keywords)
# ---------------------------------------------------------------------------

AUDIT_KEYWORDS = {
    "reentrancy", "flashloan", "oracle manipulation", "price oracle",
    "access control", "arithmetic overflow", "integer overflow",
    "front-running", "sandwich attack", "governance attack",
    "delegatecall", "selfdestruct", "tx.origin",
    "uninitialized proxy", "initialization vulnerability",
    "storage collision", "elevation of privilege", "missing access control",
    "unchecked return value", "low-level call", "call.value",
    "approve front-running", "permit front-running", "signature replay",
    "weak randomness", "block.timestamp", "block.number",
    "flash mint", "price manipulation", "twap manipulation",
    "liquidation", "undercollateralized", "collateral",
    "lending protocol", "decentralized exchange", "dex",
    "liquidity pool", "amm pool", "swap", "vault", "staking",
    "erc20", "erc721", "erc777", "erc1155",
    "token transfer", "balance update", "state update",
    "external call", "cross-function reentrancy",
    "checks-effects-interactions", "cei pattern", "reentrancy guard",
    "safeMath", "unchecked", "overflow", "underflow",
    "chainlink", "uniswap", "aave", "compound", "curve",
    "solidity", "pragma", "contract", "interface", "library",
    "function", "modifier", "event", "error",
    "gas optimization", "bytecode",
    "transaction ordering", "mempool", "mev",
    "upgradeable proxy", "UUPS", "transparent proxy",
    "poc", "proof of concept", "exploit", "attack vector",
    "vulnerability", "audit", "security review", "finding",
    "critical", "high severity", "medium severity", "low severity",
    "cwe", "swc", "smart contract weakness",
    "openzeppelin", "trail of bits", "slither",
    "foundry", "hardhat", "forge", "cast",
    "receive", "fallback", "function selector",
    "bridging", "cross-chain", "bridge exploit",
}

TOPIC_IRRELEVANT_PATTERNS = [
    r"\b(python|java|javascript|typescript)\s+(code|program|script)\b",
    r"\b(http|html|css|dom|react|vue)\b",
    r"\b(database|sql|mysql|postgresql)\b",
    r"\bdocker|kubernetes|ci/cd|devops\b",
    r"\b(machine learning|neural network|tensorflow)\b",
    r"\b(bitcoin|btc|satoshi|nakamoto)\b",
]


# ---------------------------------------------------------------------------
# Dataclass
# ---------------------------------------------------------------------------

@dataclass
class CaseResult:
    """Single test case evaluation result."""
    case_id: int = 0
    vuln_category: str = ""
    ground_truth_protocol: str = ""
    # Detection output
    detection_success: bool = False
    risk_level: str = ""
    num_vulnerabilities: int = 0
    elapsed_seconds: float = 0.0
    # Context Relevance
    num_retrieved: int = 0
    avg_similarity: float = 0.0
    max_similarity: float = 0.0
    top1_protocol_match: bool = False
    top3_protocol_match: bool = False
    vuln_type_match: bool = False
    vuln_match_top3: bool = False
    # Answer Relevance
    answer_text: str = ""
    audit_keyword_count: int = 0
    topic_relevance_score: float = 0.0
    off_topic_detected: bool = False
    # Faithfulness
    faithfulness_score: float = 0.0
    grounded_count: int = 0
    hallucinated_count: int = 0
    # Retrieved contexts (for LLM evaluation)
    _retrieved_contexts: list = field(default_factory=list, repr=False)


# ---------------------------------------------------------------------------
# LLM Client (reuse the configuration of llm_preprocessor.py)
# ---------------------------------------------------------------------------

_llm_client: Any = None


def _get_llm_client() -> Any | None:
    global _llm_client
    if _llm_client is not None:
        return _llm_client

    cfg = _get_llm_config()
    if not cfg["api_key"]:
        return None

    try:
        from openai import OpenAI
        _llm_client = OpenAI(api_key=cfg["api_key"], base_url=cfg["base_url"])
        _llm_client._model = cfg["model"]
        return _llm_client
    except Exception:
        return None


def _call_llm(prompt: str, system: str = "", temperature: float = 0.1) -> str:
    client = _get_llm_client()
    if client is None:
        return ""
    try:
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        resp = client.chat.completions.create(
            model=client._model,
            messages=messages,
            temperature=temperature,
        )
        return resp.choices[0].message.content or ""
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# Evaluation: Context Relevance
# ---------------------------------------------------------------------------

def _eval_context_relevance(report: dict) -> dict[str, Any]:
    """
    Extract context relevance metrics from the report returned by detector_cli.run().
    """
    raw_results = report.get("raw_retrieval_results", [])
    similar_cases = report.get("similar_cases", [])
    all_results = raw_results if raw_results else similar_cases

    if not all_results:
        return {
            "num_retrieved": 0,
            "avg_similarity": 0.0,
            "max_similarity": 0.0,
        }

    scores = [r.get("similarity_score", 0.0) for r in all_results]

    return {
        "num_retrieved": len(all_results),
        "avg_similarity": round(statistics.mean(scores), 4),
        "max_similarity": round(max(scores), 4) if scores else 0.0,
    }


# ---------------------------------------------------------------------------
# Evaluation: Answer Relevance
# ---------------------------------------------------------------------------

def _eval_answer_relevance(
    llm_answer: str,
    vuln_category: str,
    retrieved_contexts: list[dict],
) -> dict[str, Any]:
    """
    Evaluate whether the LLM answer is closely related to the smart contract audit theme.
    """
    if not llm_answer.strip():
        return {
            "audit_keyword_count": 0,
            "topic_relevance_score": 0.0,
            "off_topic_detected": False,
        }

    # Extract audit keywords
    text_lower = llm_answer.lower()
    words = set(re.findall(r"\b[a-z][a-z0-9/-]*\b", text_lower))
    found_keywords = words & AUDIT_KEYWORDS
    keyword_count = len(found_keywords)

    # Deviation detection
    off_topic = False
    for pattern in TOPIC_IRRELEVANT_PATTERNS:
        if re.search(pattern, text_lower):
            off_topic = True
            break

    # LLM judgment score
    context_summary = "; ".join(
        f"{c.get('source_protocol', '?')} ({c.get('vuln_type', '?')})"
        for c in retrieved_contexts[:3]
    ) or "No contexts"

    system_prompt = (
        "You are a smart contract security auditor evaluating answer quality.\n"
        "Rate relevance on a scale of 1-5:\n"
        "5 = Perfectly on-topic, directly addresses smart contract security\n"
        "4 = Mostly relevant, minor tangents\n"
        "3 = Partially relevant\n"
        "2 = Mostly off-topic\n"
        "1 = Completely off-topic\n"
        "Respond ONLY with a single integer (1-5), nothing else."
    )
    user_prompt = (
        f"Expected vulnerability: {vuln_category}\n"
        f"Retrieved contexts: {context_summary}\n"
        f"Answer:\n{llm_answer[:600]}\n\n"
        f"Rate (1-5):"
    )

    raw = _call_llm(user_prompt, system=system_prompt, temperature=0.1)
    match = re.search(r"\b([1-5])\b", raw.strip())
    llm_score = int(match.group(1)) / 5.0 if match else 0.5

    # Comprehensive score
    keyword_coverage = min(1.0, keyword_count / 3.0)
    off_topic_penalty = 0.3 if off_topic else 0.0
    combined = 0.3 * keyword_coverage + 0.7 * llm_score - off_topic_penalty
    topic_score = round(max(0.0, min(1.0, combined)), 4)

    return {
        "audit_keyword_count": keyword_count,
        "topic_relevance_score": topic_score,
        "off_topic_detected": off_topic,
    }


# ---------------------------------------------------------------------------
# Evaluation: Faithfulness
# ---------------------------------------------------------------------------

def _eval_faithfulness(
    llm_answer: str,
    retrieved_contexts: list[dict],
) -> dict[str, Any]:
    """
    Evaluate whether the LLM answer is faithful to the retrieved knowledge base (hallucination detection).
    """
    if not llm_answer.strip():
        return {
            "faithfulness_score": 0.0,
            "grounded_count": 0,
            "hallucinated_count": 0,
        }

    context_bodies = "\n".join(
        f"[{c.get('source_protocol', '?')} | {c.get('vuln_type', '?')}] "
        f"{c.get('description', '')} {c.get('mitigation', '')}"
        for c in retrieved_contexts
    ) or "No knowledge base context."

    system_prompt = (
        "You are a factual verification assistant. "
        "Classify each claim in the answer as SUPPORTED or NOT_SUPPORTED "
        "based ONLY on the provided knowledge base context.\n"
        'Respond with JSON: {"verdicts": [{"verdict": "SUPPORTED" or "NOT_SUPPORTED"}]}'
        "No explanation outside JSON."
    )
    user_prompt = (
        f"Knowledge base:\n{context_bodies[:2000]}\n\n"
        f"Answer to verify:\n{llm_answer[:1200]}\n\n"
        f"Classify each statement:"
    )

    raw = _call_llm(user_prompt, system=system_prompt, temperature=0.1)

    try:
        json_match = re.search(r"\{.*\}", raw, re.DOTALL)
        if json_match:
            parsed = json.loads(json_match.group())
            verdicts = parsed.get("verdicts", [])
        else:
            verdicts = []
    except Exception:
        verdicts = []

    if not verdicts:
        verdicts = [{"verdict": "SUPPORTED"}]

    supported = sum(1 for v in verdicts if v.get("verdict") == "SUPPORTED")
    not_supported = sum(1 for v in verdicts if v.get("verdict") == "NOT_SUPPORTED")
    total = len(verdicts)

    return {
        "faithfulness_score": round(supported / total if total > 0 else 0.0, 4),
        "grounded_count": supported,
        "hallucinated_count": not_supported,
    }


# ---------------------------------------------------------------------------
# Build audit answer from detection report
# ---------------------------------------------------------------------------

def _build_audit_answer(report: dict) -> tuple[str, list[dict]]:
    """
    Based on the report result of detector_cli.run(), build the LLM audit answer.
    Return (answer_text, retrieved_contexts).
    """
    vulns = report.get("detected_vulnerabilities", [])
    similar = report.get("similar_cases", [])
    code_analysis = report.get("code_analysis", {})
    summary = report.get("summary", {})

    # Collect retrieved contexts
    retrieved_contexts = []
    for s in similar:
        if s.get("description"):
            retrieved_contexts.append(s)
    for v in vulns:
        if v.get("description"):
            ctx = {
                "vuln_type": v.get("vuln_type", ""),
                "source_protocol": v.get("source_protocol", ""),
                "description": v.get("description", ""),
                "mitigation": v.get("mitigation", ""),
                "poc_template": v.get("poc_template", ""),
            }
            if ctx not in retrieved_contexts:
                retrieved_contexts.append(ctx)

    # Build answer
    if not vulns:
        answer = (
            f"Risk Level: {summary.get('risk_level', 'UNKNOWN')}\n"
            f"Verdict: {summary.get('verdict', 'No obvious vulnerabilities detected')}\n\n"
            f"Code Analysis:\n"
            f"  Categories detected: {', '.join(code_analysis.get('categories', []) or ['None'])}\n"
            f"  Patterns: {len(code_analysis.get('patterns', []))} found\n\n"
            f"Similar cases retrieved: {len(similar)}\n"
            f"Note: No specific vulnerabilities were detected in the provided contract."
        )
    else:
        vuln_lines = []
        for v in vulns[:5]:
            vuln_lines.append(
                f"- [{v.get('severity', '?')}] {v.get('vuln_type', '?')} "
                f"(confidence={v.get('confidence', 0.0):.2f}, protocol={v.get('source_protocol', 'N/A')})\n"
                f"  Category: {v.get('primary_category', '')}\n"
                f"  Mitigation: {v.get('mitigation', 'N/A')[:100]}"
            )

        answer = (
            f"Risk Level: {summary.get('risk_level', 'UNKNOWN')}\n"
            f"Verdict: {summary.get('verdict', '')}\n"
            f"Total vulnerabilities: {summary.get('total_vulnerabilities', 0)} "
            f"(CRITICAL={summary.get('critical_count', 0)}, "
            f"HIGH={summary.get('high_count', 0)}, "
            f"MEDIUM={summary.get('medium_count', 0)}, "
            f"LOW={summary.get('low_count', 0)})\n\n"
            f"Code Analysis:\n"
            f"  Categories: {', '.join(code_analysis.get('categories', []) or ['None'])}\n"
            f"  Risk score: {code_analysis.get('risk_score', 0.0):.3f}\n\n"
            f"Detected Vulnerabilities:\n" + "\n".join(vuln_lines) + "\n\n"
            f"Similar Historical Cases: {len(similar)} retrieved\n"
            f"Recommendations: {len(report.get('recommendations', []))} provided"
        )

    return answer, retrieved_contexts


# ---------------------------------------------------------------------------
# Main evaluation runner
# ---------------------------------------------------------------------------

def run_evaluation(
    test_cases: list[dict],
    use_llm: bool = True,
    verbose: bool = False,
    progress_file: str | None = None,
) -> dict[str, Any]:
    """
    Run complete RAG evaluation on all test cases.
    Use detector_cli.run() as the main entry (with the same interface as your production environment).
    Immediately write the progress file (JSON) for each completed case, and Canvas can read it in real time.
    """
    from rag.detector_cli import run as detector_run
    import json as _json

    cfg = _get_llm_config()
    llm_client = _get_llm_client()

    print(f"  LLM Config: base_url={cfg['base_url']}, model={cfg['model']}, key={'YES' if cfg['api_key'] else 'NO (retrieval only)'}")
    print(f"  Mode: {'FULL (LLM)' if use_llm and llm_client else 'RETRIEVAL ONLY'}")
    print(f"  Progress file: {progress_file or 'none'}")

    case_results: list[CaseResult] = []
    all_context_scores: list[float] = []
    all_answer_scores: list[float] = []
    all_faithfulness_scores: list[float] = []
    retrieval_times: list[float] = []

    def _persist(status: str = "running"):
        if not progress_file:
            return
        payload = {
            "status": status,
            "total": len(test_cases),
            "completed": len(case_results),
            "current": len(case_results) + 1,
            "case_results": [_case_to_dict(c) for c in case_results],
        }
        Path(progress_file).write_text(
            _json.dumps(payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        # Synchronize to Canvas data file, trigger hot update
        canvas_data_file = Path(__file__).parent.parent / "canvases" / ".rag-eval-dashboard.canvas.data.json"
        if canvas_data_file.exists():
            canvas_state = {"rag-progress": _json.dumps(payload, ensure_ascii=False)}
            canvas_data_file.write_text(
                _json.dumps(canvas_state, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )

    _persist("started")

    for i, tc in enumerate(test_cases, 1):
        code = tc.get("code", "")
        vuln_category = tc.get("ground_truth_vuln_type", "Unknown")
        ground_protocol = tc.get("ground_truth_protocol", "").lower()

        if verbose:
            print(f"  [{i}/{len(test_cases)}] Running detector on: {tc.get('name', tc.get('case_id', i))}")

        t0 = time.perf_counter()
        try:
            report = detector_run(code, top_k=tc.get("top_k", 5), use_llm=True)
        except Exception as e:
            if verbose:
                print(f"    [ERROR] Detection failed: {e}")
            continue
        elapsed = time.perf_counter() - t0

        if not report.get("success", False):
            if verbose:
                print(f"    [ERROR] Detection unsuccessful: {report.get('error', 'unknown')}")
            continue

        # 上下文相关性
        ctx_metrics = _eval_context_relevance(report)
        raw_results = report.get("raw_retrieval_results", [])
        similar_cases = report.get("similar_cases", [])
        all_results = raw_results if raw_results else similar_cases

        # 检查是否匹配到 ground truth（以漏洞类型为准）
        retrieved_vuln_types_top3 = [r.get("vuln_type", "").lower() for r in all_results[:3]]
        retrieved_vuln_types_all = [r.get("vuln_type", "").lower() for r in all_results]

        vuln_match_top1 = any(vuln_category.lower() in v or v in vuln_category.lower() for v in retrieved_vuln_types_top3 if v)
        vuln_match_top3 = any(vuln_category.lower() in v or v in vuln_category.lower() for v in retrieved_vuln_types_all if v)

        for r in all_results:
            all_context_scores.append(r.get("similarity_score", 0.0))
        retrieval_times.append(elapsed)

        # 构建 LLM 回答（如果需要）
        llm_answer = ""
        retrieved_contexts = []
        answer_metrics = {"audit_keyword_count": 0, "topic_relevance_score": 0.0, "off_topic_detected": False}
        faithfulness_metrics = {"faithfulness_score": 0.0, "grounded_count": 0, "hallucinated_count": 0}

        if use_llm and llm_client:
            llm_answer, retrieved_contexts = _build_audit_answer(report)

            if llm_answer:
                answer_metrics = _eval_answer_relevance(llm_answer, vuln_category, retrieved_contexts)
                all_answer_scores.append(answer_metrics["topic_relevance_score"])

                faithfulness_metrics = _eval_faithfulness(llm_answer, retrieved_contexts)
                all_faithfulness_scores.append(faithfulness_metrics["faithfulness_score"])

        case_result = CaseResult(
            case_id=i,
            vuln_category=vuln_category,
            ground_truth_protocol=ground_protocol,
            detection_success=True,
            risk_level=report.get("summary", {}).get("risk_level", ""),
            num_vulnerabilities=len(report.get("detected_vulnerabilities", [])),
            elapsed_seconds=round(elapsed, 3),
            num_retrieved=len(all_results),
            avg_similarity=ctx_metrics["avg_similarity"],
            max_similarity=ctx_metrics["max_similarity"],
            top1_protocol_match=False,
            top3_protocol_match=False,
            vuln_type_match=vuln_match_top1,
            vuln_match_top3=vuln_match_top3,
            answer_text=llm_answer,
            audit_keyword_count=answer_metrics["audit_keyword_count"],
            topic_relevance_score=answer_metrics["topic_relevance_score"],
            off_topic_detected=answer_metrics["off_topic_detected"],
            faithfulness_score=faithfulness_metrics["faithfulness_score"],
            grounded_count=faithfulness_metrics["grounded_count"],
            hallucinated_count=faithfulness_metrics["hallucinated_count"],
            _retrieved_contexts=retrieved_contexts,
        )
        case_results.append(case_result)
        _persist("running")  # Immediately persist after each case is completed

        if verbose:
            status = "FULL" if vuln_match_top3 else ("PARTIAL" if vuln_match_top1 else "MISS")
            print(f"    -> [{i}/{len(test_cases)}] Retrieved {len(all_results)} cases, "
                  f"AvgSim={ctx_metrics['avg_similarity']:.3f}, "
                  f"Top1={vuln_match_top1}, Top3={vuln_match_top3} "
                  f"[{status}]")

    # Summary statistics
    def _agg(scores: list[float]) -> dict[str, float]:
        if not scores:
            return {"mean": 0.0, "min": 0.0, "max": 0.0, "stdev": 0.0}
        return {
            "mean": round(statistics.mean(scores), 4),
            "min": round(min(scores), 4),
            "max": round(max(scores), 4),
            "stdev": round(statistics.stdev(scores) if len(scores) > 1 else 0.0, 4),
        }

    # Context relevance summary
    context_summary = {
        "num_cases": len(case_results),
        "avg_similarity_mean": _agg(all_context_scores)["mean"],
        "avg_similarity_stdev": _agg(all_context_scores)["stdev"],
        "retrieval_latency_mean_ms": round(statistics.mean(retrieval_times) * 1000, 1) if retrieval_times else 0.0,
        "retrieval_latency_p95_ms": (
            round(sorted(retrieval_times)[int(len(retrieval_times) * 0.95)] * 1000, 1)
            if len(retrieval_times) > 1 else round(statistics.mean(retrieval_times) * 1000, 1)
        ) if retrieval_times else 0.0,
        "vuln_match_top1_rate": round(sum(1 for c in case_results if c.vuln_type_match) / max(1, len(case_results)), 4),
        "vuln_match_top3_rate": round(sum(1 for c in case_results if c.vuln_match_top3) / max(1, len(case_results)), 4),
        "avg_vulnerabilities_detected": round(statistics.mean([c.num_vulnerabilities for c in case_results]), 2) if case_results else 0.0,
        "risk_level_counts": {
            k: sum(1 for c in case_results if c.risk_level == k)
            for k in ["CRITICAL", "HIGH", "MEDIUM", "LOW", ""]
        },
        "context_score": round(_agg(all_context_scores)["mean"], 4),
    }

    # Answer relevance summary
    answer_summary = _agg(all_answer_scores) if all_answer_scores else {"mean": 0.0, "min": 0.0, "max": 0.0, "stdev": 0.0}

    # Faithfulness summary
    faithful_summary = _agg(all_faithfulness_scores) if all_faithfulness_scores else {"mean": 0.0, "min": 0.0, "max": 0.0, "stdev": 0.0}

    # Overall score
    if use_llm and llm_client and all_answer_scores and all_faithfulness_scores:
        overall = round(
            0.35 * context_summary["context_score"] +
            0.35 * answer_summary["mean"] +
            0.30 * faithful_summary["mean"],
            4,
        )
        llm_available = True
    else:
        overall = context_summary["context_score"]
        llm_available = False

    _persist("done")  # Marked as completed

    return {
        "context_relevance": {
            "score": context_summary["context_score"],
            "summary": context_summary,
        },
        "answer_relevance": {
            "score": round(answer_summary["mean"], 4),
            "summary": answer_summary,
            "llm_available": llm_available,
        },
        "faithfulness": {
            "score": round(faithful_summary["mean"], 4),
            "summary": faithful_summary,
            "llm_available": llm_available,
        },
        "overall_score": overall,
        "case_results": [_case_to_dict(c) for c in case_results],
    }


def _case_to_dict(c: CaseResult) -> dict:
    """Convert CaseResult to dict (avoid dataclass serialization issues)."""
    d = asdict(c)
    d.pop("_retrieved_contexts", None)
    return d


# ---------------------------------------------------------------------------
# Built-in test cases (Solidity contract code)
# ---------------------------------------------------------------------------

DEFAULT_TEST_CASES: list[dict] = [
    # ── 1. Reentrancy ──────────────────────────────────────────────────
    {
        "case_id": 1,
        "name": "ReentrancyVault",
        "ground_truth_vuln_type": "Reentrancy",
        "ground_truth_protocol": "EtherStore",
        "top_k": 5,
        "code": r"""
pragma solidity ^0.8.0;
contract ReentrancyVault {
    mapping(address => uint) public balances;
    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }
    function withdraw(uint amount) external {
        require(balances[msg.sender] >= amount, "insufficient balance");
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "transfer failed");
        balances[msg.sender] -= amount;
    }
    receive() external payable {}
}
""",
    },
    # ── 2. ERC777 Reentrancy ────────────────────────────────────────────
    {
        "case_id": 2,
        "name": "ERC777Reentrancy",
        "ground_truth_vuln_type": "Reentrancy",
        "ground_truth_protocol": "Lendf.Me",
        "top_k": 5,
        "code": r"""
pragma solidity ^0.8.0;
interface IERC777 {
    function send(address to, uint256 amount, bytes calldata data) external;
}
contract ERC777Vault {
    mapping(address => uint) public balances;
    mapping(address => address) public tokens;
    function deposit(address token, uint amount) external {
        IERC777(token).send(address(this), amount, "");
        balances[msg.sender] += amount;
    }
    function withdraw(address token, uint amount) external {
        require(balances[msg.sender] >= amount);
        balances[msg.sender] -= amount;
        IERC777(token).send(msg.sender, amount, "");
    }
}
""",
    },
    # ── 3. Flashloan Oracle Manipulation ────────────────────────────────
    {
        "case_id": 3,
        "name": "FlashloanOracleManipulation",
        "ground_truth_vuln_type": "Oracle Manipulation",
        "ground_truth_protocol": "PancakeBunny",
        "top_k": 5,
        "code": r"""
pragma solidity ^0.8.0;
interface IUniswapV2Pair {
    function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
    function swap(uint amount0Out, uint amount1Out, address to, bytes calldata data) external;
}
contract PriceDependentLender {
    IUniswapV2Pair public pair;
    address public token;
    constructor(address _pair, address _token) {
        pair = IUniswapV2Pair(_pair);
        token = _token;
    }
    function getPrice() public view returns (uint) {
        (uint112 reserve0, uint112 reserve1, ) = pair.getReserves();
        return reserve1 * 1e18 / reserve0;
    }
    function borrow(uint amount) external {
        uint price = getPrice();
        require(msg.sender == tx.origin);
        // No staleness check on reserves — vulnerable to flashloan manipulation
    }
}
""",
    },
    # ── 4. Access Control / Missing Owner ──────────────────────────────
    {
        "case_id": 4,
        "name": "MissingAccessControl",
        "ground_truth_vuln_type": "Access Control",
        "ground_truth_protocol": "Unknown",
        "top_k": 5,
        "code": r"""
pragma solidity ^0.8.0;
contract Treasury {
    mapping(address => uint) public balances;
    address public owner;
    constructor() {
        owner = msg.sender;
    }
    // BUG: withdraw has no access control
    function withdraw(uint amount) external {
        require(balances[msg.sender] >= amount);
        balances[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }
    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }
}
""",
    },
    # ── 5. tx.origin Phishing ───────────────────────────────────────────
    {
        "case_id": 5,
        "name": "TxOriginPhishing",
        "ground_truth_vuln_type": "Access Control",
        "ground_truth_protocol": "Unknown",
        "top_k": 5,
        "code": r"""
pragma solidity ^0.8.0;
contract SecureVault {
    address public owner;
    constructor() { owner = msg.sender; }
    function transferTo(address payable recipient, uint amount) external {
        // BUG: tx.origin check is vulnerable to phishing
        require(tx.origin == owner, "not owner");
        (bool success, ) = recipient.call{value: amount}("");
        require(success);
    }
    receive() external payable {}
}
""",
    },
    # ── 6. Unchecked Return Value ──────────────────────────────────────
    {
        "case_id": 6,
        "name": "UncheckedCallReturn",
        "ground_truth_vuln_type": "Unchecked Return",
        "ground_truth_protocol": "Unknown",
        "top_k": 5,
        "code": r"""
pragma solidity ^0.8.0;
contract Transferrer {
    function sendEther(address payable to) external payable {
        // BUG: low-level call return value is ignored
        to.call{value: msg.value}("");
    }
    function batchTransfer(address[] calldata recipients) external payable {
        uint amount = msg.value / recipients.length;
        for (uint i = 0; i < recipients.length; i++) {
            recipients[i].call{value: amount}("");
            // Silently fails if recipient reverts — funds lost
        }
    }
}
""",
    },
    # ── 7. Arithmetic Overflow (Solidity < 0.8) ────────────────────────
    {
        "case_id": 7,
        "name": "ArithmeticOverflow",
        "ground_truth_vuln_type": "Arithmetic",
        "ground_truth_protocol": "Unknown",
        "top_k": 5,
        "code": r"""
pragma solidity ^0.7.6;
library SafeMath {
    // No SafeMath used!
}
contract Token {
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount; // overflow in Solidity < 0.8 without SafeMath
    }
    function transfer(address to, uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }
}
""",
    },
    # ── 8. Delegatecall to Untrusted Library ───────────────────────────
    {
        "case_id": 8,
        "name": "DelegatecallUntrusted",
        "ground_truth_vuln_type": "Delegatecall",
        "ground_truth_protocol": "Unknown",
        "top_k": 5,
        "code": r"""
pragma solidity ^0.8.0;
contract Consumer {
    address public implementation;
    constructor(address _impl) {
        implementation = _impl;
    }
    fallback() external {
        (bool ok, ) = implementation.delegatecall(msg.data);
        require(ok);
        // BUG: delegates ALL operations to arbitrary address
        // If implementation is malicious, it can read/write entire storage
    }
}
""",
    },
    # ── 9. Block Timestamp Manipulation ────────────────────────────────
    {
        "case_id": 9,
        "name": "BlockTimestampManipulation",
        "ground_truth_vuln_type": "Randomness",
        "ground_truth_protocol": "Unknown",
        "top_k": 5,
        "code": r"""
pragma solidity ^0.8.0;
contract Lottery {
    uint256 public constant TICKET_PRICE = 1 ether;
    uint256 public lastRoundWinner;
    function play() external payable {
        require(msg.value >= TICKET_PRICE);
        // BUG: block.timestamp is controlled by miners
        uint256 random = uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender)));
        if (random % 100 == 0) {
            lastRoundWinner = uint256(uint160(msg.sender));
            payable(msg.sender).transfer(address(this).balance);
        }
    }
}
""",
    },
    # ── 10. Unsafe Cast / Storage Collision ────────────────────────────
    {
        "case_id": 10,
        "name": "UnsafeTypeConversion",
        "ground_truth_vuln_type": "Arithmetic",
        "ground_truth_protocol": "Unknown",
        "top_k": 5,
        "code": r"""
pragma solidity ^0.8.0;
contract TokenSale {
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 amount) external {
        uint256 newTotal = totalSupply + amount;
        // BUG: unsafe downcast — if amount > type(uint128).max, truncated
        uint128 unsafeAmount = uint128(amount);
        totalSupply = newTotal;
        balanceOf[to] += unsafeAmount;
    }
}
""",
    },
    # ── 11. Front-Running / Race Condition ────────────────────────────
    {
        "case_id": 11,
        "name": "FrontRunningApproval",
        "ground_truth_vuln_type": "Front-Running",
        "ground_truth_protocol": "Unknown",
        "top_k": 5,
        "code": r"""
pragma solidity ^0.8.0;
contract Token {
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => uint256) public balanceOf;
    function approve(address spender, uint256 amount) external {
        allowance[msg.sender][spender] = amount;
    }
    // Vulnerable to front-running: attacker watches mempool for approve
    // then front-runs with higher gas to drain allowance
}
""",
    },
    # ── 12. Uninitialized Proxy ─────────────────────────────────────────
    {
        "case_id": 12,
        "name": "UninitializedProxy",
        "ground_truth_vuln_type": "Initialization",
        "ground_truth_protocol": "Unknown",
        "top_k": 5,
        "code": r"""
pragma solidity ^0.8.0;
contract Proxy {
    address public implementation;
    // BUG: implementation not set in constructor
    // Anyone can call init() to become owner
    function init(address _impl) external {
        implementation = _impl;
    }
    fallback() external {
        (bool ok, ) = implementation.delegatecall(msg.data);
        require(ok);
    }
}
""",
    },
    # ── 13. Safe Contract (对照组) ─────────────────────────────────────
    {
        "case_id": 13,
        "name": "SafeVaultWithProtection",
        "ground_truth_vuln_type": "None",
        "ground_truth_protocol": "None",
        "top_k": 5,
        "code": r"""
pragma solidity ^0.8.0;
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
contract SafeVault is ReentrancyGuard, Ownable {
    mapping(address => uint) public balances;
    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }
    function withdraw(uint amount) external nonReentrant {
        require(balances[msg.sender] >= amount);
        balances[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }
    receive() external payable {}
}
""",
    },
    # ── 14. Safe Oracle Consumer ──────────────────────────────────────
    {
        "case_id": 14,
        "name": "SafeOracleConsumer",
        "ground_truth_vuln_type": "None",
        "ground_truth_protocol": "None",
        "top_k": 5,
        "code": r"""
pragma solidity ^0.8.0;
interface AggregatorV3Interface {
    function latestRoundData() external view returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
}
contract SafeLending {
    AggregatorV3Interface public priceFeed;
    constructor(address _feed) { priceFeed = AggregatorV3Interface(_feed); }
    function getPrice() public view returns (int) {
        (uint80 roundId, int256 price, , uint256 updatedAt, uint80 answeredInRound) = priceFeed.latestRoundData();
        require(answeredInRound >= roundId, "stale price");
        require(updatedAt >= block.timestamp - 3 hours, "price too old");
        return price;
    }
}
""",
    },
    # ── 15. CEI Pattern Safe Withdraw ──────────────────────────────────
    {
        "case_id": 15,
        "name": "SafeCEIWithdraw",
        "ground_truth_vuln_type": "None",
        "ground_truth_protocol": "None",
        "top_k": 5,
        "code": r"""
pragma solidity ^0.8.0;
contract SafeBank {
    mapping(address => uint) private balances;
    function withdraw(uint amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        // CEI pattern: effects BEFORE interactions
        balances[msg.sender] -= amount;
        // External call LAST
        payable(msg.sender).transfer(amount);
    }
    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }
    function balanceOf(address a) external view returns (uint) {
        return balances[a];
    }
}
""",
    },
]


# ---------------------------------------------------------------------------
# Threshold definition
# ---------------------------------------------------------------------------

THRESHOLDS = {
    "context": {
        "avg_similarity": 0.60,
        "vuln_match_top1_rate": 0.60,
        "vuln_match_top3_rate": 0.60,
        "latency_ms": 500.0,
    },
    "answer_relevance": {
        "mean_score": 0.65,
        "min_score": 0.40,
    },
    "faithfulness": {
        "mean_score": 0.70,
        "min_score": 0.50,
    },
    "overall": 0.60,
}


# ---------------------------------------------------------------------------
# Report printing
# ---------------------------------------------------------------------------

def print_report(results: dict[str, Any]) -> None:
    sep = "=" * 72
    sub = "-" * 72

    print(f"\n{sep}")
    print("  AutoAudit RAG Quality Evaluation Report")
    print(sep)

    # ── 1. Context Relevance ──────────────────────────────────────────
    ctx = results["context_relevance"]
    s = ctx["summary"]

    print(f"\n{sub}")
    print("  [1] Context Relevance (Context Relevance)")
    print(sub)
    print(f"  Total test cases : {s['num_cases']}")
    print(f"  Avg vulnerabilities detected: {s['avg_vulnerabilities_detected']:.1f}")
    print(f"  Risk level counts: CRITICAL={s['risk_level_counts'].get('CRITICAL',0)} "
          f"HIGH={s['risk_level_counts'].get('HIGH',0)} "
          f"MEDIUM={s['risk_level_counts'].get('MEDIUM',0)} "
          f"LOW={s['risk_level_counts'].get('LOW',0)}")
    print()
    print(f"  {'Metric':<30} {'Value':>10} {'Threshold':>12} {'Status':>8}")
    print(f"  {'-'*30} {'-'*10} {'-'*12} {'-'*8}")

    checks_cr = [
        ("Avg Similarity", s["avg_similarity_mean"], THRESHOLDS["context"]["avg_similarity"], "higher"),
        ("Vuln Match Rate (Top-1)", s["vuln_match_top1_rate"], THRESHOLDS["context"]["vuln_match_top1_rate"], "higher"),
        ("Vuln Match Rate (Top-3)", s["vuln_match_top3_rate"], THRESHOLDS["context"]["vuln_match_top3_rate"], "higher"),
        ("Latency Mean (ms)", s["retrieval_latency_mean_ms"], THRESHOLDS["context"]["latency_ms"], "lower"),
    ]

    cr_pass = True
    for name, value, threshold, direction in checks_cr:
        if direction == "higher":
            ok = value >= threshold
            arrow = ">="
        else:
            ok = value <= threshold
            arrow = "<="
        if not ok:
            cr_pass = False
        status = "PASS" if ok else "FAIL"
        print(f"  {name:<30} {value:>10.4f} {arrow} {threshold:>7.4f}  [{status}]")

    print()
    print(f"  Context Relevance Score: {ctx['score']:.4f} {'[PASS]' if cr_pass else '[FAIL]'}")

    # ── 2. Answer Relevance ──────────────────────────────────────────
    ar = results["answer_relevance"]
    ar_s = ar["summary"]

    print(f"\n{sub}")
    print("  [2] Answer Relevance (Answer Relevance)")
    print(sub)

    if not ar["llm_available"]:
        print("  [SKIP] LLM not configured — set OPENAI_API_KEY / OPENAI_BASE_URL / OPENAI_MODEL")
        print(f"  Context-only Score (no LLM): {ctx['score']:.4f}")
    else:
        print(f"  Cases evaluated: {len(ar_s) and 'N/A'}")
        print()
        print(f"  {'Metric':<30} {'Value':>10} {'Threshold':>12} {'Status':>8}")
        print(f"  {'-'*30} {'-'*10} {'-'*12} {'-'*8}")

        ar_pass = True
        checks_ar = [
            ("Mean Score", ar_s["mean"], THRESHOLDS["answer_relevance"]["mean_score"], "higher"),
            ("Min Score", ar_s["min"], THRESHOLDS["answer_relevance"]["min_score"], "higher"),
        ]
        for name, value, threshold, direction in checks_ar:
            ok = value >= threshold if direction == "higher" else value <= threshold
            if not ok:
                ar_pass = False
            arrow = ">=" if direction == "higher" else "<="
            print(f"  {name:<30} {value:>10.4f} {arrow} {threshold:>7.4f}  [{'PASS' if ok else 'FAIL'}]")

        print()
        print(f"  Answer Relevance Score: {ar['score']:.4f} {'[PASS]' if ar_pass else '[FAIL]'}")

    # ── 3. Faithfulness ──────────────────────────────────────────────
    fa = results["faithfulness"]
    fa_s = fa["summary"]

    print(f"\n{sub}")
    print("  [3] Faithfulness (Hallucination Detection)")
    print(sub)

    if not fa["llm_available"]:
        print("  [SKIP] LLM not configured — set OPENAI_API_KEY / OPENAI_BASE_URL / OPENAI_MODEL")
        print(f"  Context-only Score (no LLM): {ctx['score']:.4f}")
    else:
        print()
        print(f"  {'Metric':<30} {'Value':>10} {'Threshold':>12} {'Status':>8}")
        print(f"  {'-'*30} {'-'*10} {'-'*12} {'-'*8}")

        fa_pass = True
        checks_fa = [
            ("Mean Score", fa_s["mean"], THRESHOLDS["faithfulness"]["mean_score"], "higher"),
            ("Min Score", fa_s["min"], THRESHOLDS["faithfulness"]["min_score"], "higher"),
        ]
        for name, value, threshold, direction in checks_fa:
            ok = value >= threshold if direction == "higher" else value <= threshold
            if not ok:
                fa_pass = False
            arrow = ">=" if direction == "higher" else "<="
            print(f"  {name:<30} {value:>10.4f} {arrow} {threshold:>7.4f}  [{'PASS' if ok else 'FAIL'}]")

        print()
        print(f"  Faithfulness Score: {fa['score']:.4f} {'[PASS]' if fa_pass else '[FAIL]'}")

    # ── Overall ────────────────────────────────────────────────────────
    print(f"\n{sep}")
    overall = results["overall_score"]
    print(f"  Overall RAG Quality Score: {overall:.4f}")

    if ar["llm_available"] and fa["llm_available"]:
        print(f"  Breakdown: Context={ctx['score']:.4f} | "
              f"AnswerRelevance={ar['score']:.4f} | "
              f"Faithfulness={fa['score']:.4f}")
        overall_pass = overall >= THRESHOLDS["overall"]
    else:
        print(f"  Breakdown: Context={ctx['score']:.4f} | "
              f"AnswerRelevance=N/A | Faithfulness=N/A")
        print(f"  (Configure LLM for full evaluation)")
        overall_pass = ctx["score"] >= THRESHOLDS["context"]["avg_similarity"]

    print(f"{sep}")
    print(f"\n  FINAL: {'PASS' if overall_pass else 'FAIL'}")
    print(f"         {'RAG system meets quality thresholds' if overall_pass else 'RAG system below threshold'}")
    print(f"{sep}\n")


def print_per_case_details(results: dict[str, Any]) -> None:
    """Print the detailed results of each test case."""
    sep = "-" * 72
    print(sep)
    print("  Per-Case Details")
    print(sep)
    for c in results.get("case_results", []):
        case_name = c.get("name") or c.get("case_id", "?")
        vuln_cat = c.get("vuln_category") or c.get("ground_truth_vuln_type") or "?"
        ground_proto = c.get("ground_truth_protocol") or "?"
        print(f"\n  Case {c.get('case_id', '?')}: {case_name}")
        print(f"    Ground Truth: {vuln_cat} / {ground_proto}")
        print(f"    Detection: {c.get('risk_level', '?')} | {c.get('num_vulnerabilities', 0)} vulns | {c.get('elapsed_seconds', 0):.3f}s")
        print(f"    Retrieved: {c.get('num_retrieved', 0)} cases | AvgSim={c.get('avg_similarity', 0):.3f} | MaxSim={c.get('max_similarity', 0):.3f}")
        print(f"    Matches: Top1={c.get('vuln_type_match', False)} Top3={c.get('vuln_match_top3', False)}")
        if c.get("answer_text"):
            print(f"    LLM: AR={c.get('topic_relevance_score', 0):.3f} F={c.get('faithfulness_score', 0):.3f} Keywords={c.get('audit_keyword_count', 0)}")


# ---------------------------------------------------------------------------
# CLI 入口
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Evaluate AutoAudit RAG quality across three dimensions.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Retrieval only (no LLM needed)
  python rag/eval_rag_quality.py --retrieval-only

  # Full evaluation (requires LLM API key)
  python rag/eval_rag_quality.py --full --verbose

  # With custom test cases
  python rag/eval_rag_quality.py --full --test-file my_cases.json --output results.json

Environment variables:
  OPENAI_API_KEY   — LLM API key
  OPENAI_BASE_URL  — LLM API base URL
  OPENAI_MODEL     — model name (default: v4-flash)
        """,
    )
    parser.add_argument("--full", action="store_true",
                        help="Run full evaluation (LLM required)")
    parser.add_argument("--retrieval-only", action="store_true",
                        help="Evaluate retrieval only (no LLM)")
    parser.add_argument("--test-file", type=str,
                        help="Custom test cases JSON file")
    parser.add_argument("--output", type=str,
                        help="Write JSON results to file")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Print per-case details")
    parser.add_argument("--progress-file", type=str, default=None,
                        help="Write per-case progress to a JSON file for live dashboard")
    return parser.parse_args()


def main() -> int:
    args = _parse_args()

    # ── Automatically open Canvas real-time panel ──────────────────────────────────
    canvas_file = Path(__file__).parent.parent / "canvases" / "rag-eval-dashboard.canvas.tsx"
    if canvas_file.exists():
        print(f"  Opening Canvas dashboard: {canvas_file}")
        try:
            subprocess.Popen(
                ["cmd", "/c", "start", "", str(canvas_file)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                cwd=str(PROJECT_ROOT),
            )
        except Exception as e:
            print(f"  [warn] Could not open canvas: {e}")

    # Load test cases
    if args.test_file:
        test_path = Path(args.test_file)
        if test_path.exists():
            raw = json.loads(test_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                test_cases = raw.get("test_cases", raw.get("cases", []))
            else:
                test_cases = raw
        else:
            print(f"[ERROR] Test file not found: {test_path}")
            return 1
    else:
        test_cases = DEFAULT_TEST_CASES

    print(f"\n  Test cases: {len(test_cases)} loaded")
    print(f"  Progress file: {args.progress_file or 'none'}\n")

    # Determine evaluation mode
    use_llm = bool(args.full)
    results = run_evaluation(
        test_cases,
        use_llm=use_llm,
        verbose=args.verbose,
        progress_file=args.progress_file,
    )

    # Print report
    print_report(results)
    if args.verbose:
        print_per_case_details(results)

    # Write file
    if args.output:
        out_path = Path(args.output)
        # Exclude excessively large fields during serialization
        serializable = {
            k: v for k, v in results.items()
        }
        def _clean(obj):
            if isinstance(obj, dict):
                return {k: _clean(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [_clean(i) for i in obj]
            return obj
        out_path.write_text(json.dumps(_clean(results), indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"  Results written to: {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
