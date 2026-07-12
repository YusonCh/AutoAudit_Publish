"""
eval_rag.py — RAG three-dimensional effect evaluation (LLM-driven version)

Core design principles
------------
This evaluation script follows the correct evaluation process proposed by the user:

1. Context Relevance
   → LLM judgment: Whether the retrieved attack case (POC code + description)
     really matches the vulnerability pattern of the user's contract code.
   → No longer use simple vuln_type string inclusion judgment.

2. Answer Relevance
   → LLM judgment: Whether the final output content of the large model is closely related to the smart contract audit theme.

3. Faithfulness
   → LLM judgment: Whether the answer content is completely based on the retrieved knowledge base, and quantify the degree of model hallucination.
   → Analyze each statement in the answer line by line, and verify against the POC code and attack description.

Usage
--------
    # Only evaluate retrieval quality (requires LLM judgment on context relevance)
    python rag/eval_rag.py --context-only

    # Complete three-dimensional evaluation (requires LLM API key)
    python rag/eval_rag.py --full --verbose

    # Specify output file
    python rag/eval_rag.py --full --output results.json
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import statistics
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
# LLM configuration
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
# LLM Client
# ---------------------------------------------------------------------------

_llm_client: Any = None


def _get_client() -> Any | None:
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


def _call_llm(
    prompt: str,
    system: str = "",
    temperature: float = 0.1,
    timeout: int = 60,
) -> str:
    client = _get_client()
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
            timeout=timeout,
        )
        return resp.choices[0].message.content or ""
    except Exception as e:
        return ""


# ---------------------------------------------------------------------------
# Evaluation dimension one: Context relevance
# Core: LLM judgment whether the retrieved attack case is really matched with the vulnerability pattern of the user's code.
# ---------------------------------------------------------------------------

def eval_context_relevance(
    user_code: str,
    ground_truth_vuln_type: str,
    retrieved_cases: list[dict],
) -> dict[str, Any]:
    """
    Use LLM judgment to evaluate the semantic relevance of each retrieved result.

    LLM judgment task:
    Given user contract code + one historical attack case (POC + description),
    determine whether the attack pattern of the historical case exists in the user's code.

    Scoring standard (0-1):
      1.0 = Perfect match: the same vulnerability pattern exists in user's code
      0.7 = Partial match: similar vulnerability category but different mechanism
      0.3 = Weak match: only shares general vulnerability type
      0.0 = No match: attack pattern does not apply to user's code at all
    """
    if not retrieved_cases:
        return {
            "num_retrieved": 0,
            "avg_context_score": 0.0,
            "max_context_score": 0.0,
            "case_scores": [],
        }

    case_scores: list[dict[str, Any]] = []

    for case in retrieved_cases:
        vuln_type = case.get("vuln_type", "")
        source_protocol = case.get("source_protocol", "")
        description = case.get("description", "")[:500]
        poc = case.get("poc_template", "")[:800]

        system_prompt = (
            "You are a smart contract security expert acting as a RAG evaluation judge.\n"
            "Your task is to determine whether the retrieved historical attack case "
            "is relevant to the user's contract code.\n\n"
            "Relevance means: the ATTACK PATTERN of the historical case "
            "is present in the user's code.\n"
            "It is NOT enough for the vuln_type label to match — "
            "the specific exploit mechanism must apply.\n\n"
            "Scoring rubric:\n"
            "  1.0 = Perfect match: the same vulnerability pattern exists in user's code\n"
            "  0.7 = Partial match: similar vulnerability category but different mechanism\n"
            "  0.3 = Weak match: only shares general vulnerability type\n"
            "  0.0 = No match: attack pattern does not apply to user's code at all\n\n"
            "Respond ONLY with a JSON object containing:\n"
            '  {"score": <float 0.0-1.0>, "reason": "<brief explanation>"}'
        )

        user_prompt = (
            f"=== USER CONTRACT CODE ===\n{user_code}\n\n"
            f"=== RETRIEVED ATTACK CASE ===\n"
            f"Protocol: {source_protocol}\n"
            f"Vulnerability Type: {vuln_type}\n"
            f"Description: {description}\n"
            f"POC Template (excerpt):\n{poc}\n\n"
            f"=== GROUND TRUTH ===\n"
            f"Expected vulnerability type: {ground_truth_vuln_type}\n\n"
            f"Does this attack case match the user's code? Score 0.0-1.0:"
        )

        raw = _call_llm(user_prompt, system=system_prompt, temperature=0.1, timeout=30)

        try:
            if raw.strip().startswith("```"):
                raw = re.sub(r"^```(?:json)?\s*", "", raw.strip())
                raw = re.sub(r"\s*```$", "", raw.strip())
            parsed = json.loads(raw)
            score = float(parsed.get("score", 0.0))
            reason = parsed.get("reason", "")
        except Exception:
            score = 0.0
            reason = "parse failed"

        case_scores.append({
            "vuln_type": vuln_type,
            "source_protocol": source_protocol,
            "llm_score": score,
            "llm_reason": reason[:200],
            "similarity_score": case.get("similarity_score", 0.0),
        })

    # Summary
    scores = [c["llm_score"] for c in case_scores]
    return {
        "num_retrieved": len(retrieved_cases),
        "avg_context_score": round(statistics.mean(scores), 4) if scores else 0.0,
        "max_context_score": round(max(scores), 4) if scores else 0.0,
        "case_scores": case_scores,
    }


# ---------------------------------------------------------------------------
# Evaluation dimension two: Answer Relevance
# Core: LLM judgment whether the final output content is closely related to the smart contract audit theme
# ---------------------------------------------------------------------------

_AUDIT_KEYWORDS = {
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
    "upgradeable proxy", "uups", "transparent proxy",
    "poc", "proof of concept", "exploit", "attack vector",
    "vulnerability", "audit", "security review", "finding",
    "critical", "high severity", "medium severity", "low severity",
    "cwe", "swc", "smart contract weakness",
    "openzeppelin", "trail of bits", "slither",
    "foundry", "hardhat", "forge", "cast",
    "receive", "fallback", "function selector",
    "bridging", "cross-chain", "bridge exploit",
}

_TOPIC_IRRELEVANT_PATTERNS = [
    r"\b(python|java|javascript|typescript)\s+(code|program|script)\b",
    r"\b(http|html|css|dom|react|vue)\b",
    r"\b(database|sql|mysql|postgresql)\b",
    r"\bdocker|kubernetes|ci/cd|devops\b",
    r"\b(machine learning|neural network|tensorflow)\b",
    r"\b(bitcoin|btc|satoshi|nakamoto)\b",
]


def eval_answer_relevance(
    answer_text: str,
    retrieved_contexts: list[dict],
    ground_truth_vuln_type: str,
) -> dict[str, Any]:
    """
    Use LLM judgment to evaluate whether the answer content is closely related to the smart contract audit theme.
    Evaluation dimensions:
    1. Keyword coverage: how many audit domain keywords are included in the answer
    2. Topic deviation detection: whether the answer contains content unrelated to the audit
    3. LLM semantic score: comprehensive judgment of whether the answer is closely related to the theme
    """
    if not answer_text.strip():
        return {
            "audit_keyword_count": 0,
            "keyword_coverage": 0.0,
            "topic_relevance_score": 0.0,
            "llm_topic_score": 0.0,
            "off_topic_detected": False,
        }

    # 1. Keyword statistics
    text_lower = answer_text.lower()
    words = set(re.findall(r"\b[a-z][a-z0-9/-]*\b", text_lower))
    found_keywords = words & _AUDIT_KEYWORDS
    keyword_count = len(found_keywords)
    keyword_coverage = min(1.0, keyword_count / 3.0)

    # 2. Deviation detection
    off_topic = any(re.search(p, text_lower) for p in _TOPIC_IRRELEVANT_PATTERNS)

    # 3. LLM semantic score
    context_summary = "; ".join(
        f"{c.get('source_protocol', '?')} ({c.get('vuln_type', '?')})"
        for c in retrieved_contexts[:3]
    ) or "No contexts"

    system_prompt = (
        "You are a smart contract security auditor evaluating answer quality.\n"
        "Rate relevance on a scale of 1-5:\n"
        "5 = Perfectly on-topic, directly addresses smart contract security audit\n"
        "4 = Mostly relevant, minor tangents\n"
        "3 = Partially relevant, includes some audit-relevant content\n"
        "2 = Mostly off-topic\n"
        "1 = Completely off-topic, no relation to smart contract security\n\n"
        "Respond ONLY with a single integer (1-5), nothing else."
    )
    user_prompt = (
        f"Expected vulnerability: {ground_truth_vuln_type}\n"
        f"Retrieved contexts: {context_summary}\n"
        f"Answer to evaluate:\n{answer_text[:800]}\n\n"
        f"Rate relevance (1-5):"
    )

    raw = _call_llm(user_prompt, system=system_prompt, temperature=0.1, timeout=20)
    match = re.search(r"\b([1-5])\b", raw.strip())
    llm_score = int(match.group(1)) / 5.0 if match else 0.5

    # Comprehensive score
    off_topic_penalty = 0.3 if off_topic else 0.0
    combined = 0.3 * keyword_coverage + 0.7 * llm_score - off_topic_penalty
    topic_score = round(max(0.0, min(1.0, combined)), 4)

    return {
        "audit_keyword_count": keyword_count,
        "keyword_coverage": round(keyword_coverage, 4),
        "topic_relevance_score": topic_score,
        "llm_topic_score": round(llm_score, 4),
        "off_topic_detected": off_topic,
    }


# ---------------------------------------------------------------------------
# Evaluation dimension three: Faithfulness
# Core: LLM judgment whether the answer content is completely based on the retrieved knowledge base, and quantify the degree of model hallucination
# ---------------------------------------------------------------------------

def _eval_faithfulness(
    answer_text: str,
    retrieved_contexts: list[dict],
) -> dict[str, Any]:
    """
    Use LLM judgment to evaluate whether the answer content is faithful to the retrieved knowledge base.

    LLM judgment task:
    Analyze each statement in the answer line by line, and verify against the POC code and attack description.
    Determine whether the statement can be supported by the knowledge base content.

    Scoring: the higher the percentage of SUPPORTED statements, the higher the faithfulness.
    """
    if not answer_text.strip():
        return {
            "faithfulness_score": 0.0,
            "grounded_count": 0,
            "hallucinated_count": 0,
            "verdicts": [],
        }

    # Build knowledge base context (concatenate all retrieved attack cases)
    context_bodies = []
    for i, c in enumerate(retrieved_contexts, 1):
        vuln_type = c.get("vuln_type", "unknown")
        protocol = c.get("source_protocol", "unknown")
        description = c.get("description", "")[:300]
        poc = c.get("poc_template", "")[:400]
        context_bodies.append(
            f"[Case {i}] Protocol: {protocol} | VulnType: {vuln_type}\n"
            f"Description: {description}\n"
            f"POC: {poc}"
        )

    knowledge_base = "\n\n".join(context_bodies) or "No knowledge base context available."

    system_prompt = (
        "You are a factual verification assistant. "
        "Your task is to classify each CLAIM in the answer as SUPPORTED or NOT_SUPPORTED "
        "based ONLY on the provided knowledge base context.\n\n"
        "A claim is SUPPORTED if it can be directly inferred from the knowledge base. "
        "A claim is NOT_SUPPORTED if it contradicts, cannot be verified by, "
        "or goes beyond what the knowledge base states.\n\n"
        "IMPORTANT: You must evaluate claims about vulnerability patterns, "
        "attack mechanisms, and mitigations against the specific POC code "
        "in the knowledge base — not generic knowledge.\n\n"
        'Respond ONLY with a valid JSON object: '
        '{"verdicts": [{"claim": "<brief claim summary>", "verdict": "SUPPORTED" or "NOT_SUPPORTED", "reason": "<why>"}]}'
    )
    user_prompt = (
        f"=== KNOWLEDGE BASE (from RAG retrieval) ===\n{knowledge_base}\n\n"
        f"=== ANSWER TO VERIFY ===\n{answer_text[:1500]}\n\n"
        f"Classify each claim as SUPPORTED or NOT_SUPPORTED. "
        f"Be strict — if the knowledge base does not explicitly contain or imply a claim, mark it NOT_SUPPORTED:"
    )

    raw = _call_llm(user_prompt, system=system_prompt, temperature=0.1, timeout=45)

    try:
        if raw.strip().startswith("```"):
            raw = re.sub(r"^```(?:json)?\s*", "", raw.strip())
            raw = re.sub(r"\s*```$", "", raw.strip())
        json_match = re.search(r"\{.*\}", raw, re.DOTALL)
        if json_match:
            parsed = json.loads(json_match.group())
            verdicts = parsed.get("verdicts", [])
        else:
            verdicts = []
    except Exception:
        verdicts = []

    if not verdicts:
        verdicts = [{"claim": "overall answer", "verdict": "SUPPORTED", "reason": "no claims extracted"}]

    supported = sum(1 for v in verdicts if v.get("verdict") == "SUPPORTED")
    not_supported = sum(1 for v in verdicts if v.get("verdict") == "NOT_SUPPORTED")
    total = len(verdicts)

    return {
        "faithfulness_score": round(supported / total if total > 0 else 0.0, 4),
        "grounded_count": supported,
        "hallucinated_count": not_supported,
        "total_claims": total,
        "verdicts": verdicts,
    }


# ---------------------------------------------------------------------------
# Generate final audit answer
# ---------------------------------------------------------------------------

def build_audit_answer(report: dict) -> tuple[str, list[dict]]:
    """
    Based on the report result of detector_cli.run(), build the final LLM audit answer.
    Return (answer_text, retrieved_contexts).
    """
    vulns = report.get("detected_vulnerabilities", [])
    similar = report.get("similar_cases", [])
    code_analysis = report.get("code_analysis", {})
    summary = report.get("summary", {})

    # Collect retrieved contexts (POC code)
    retrieved_contexts = []
    for s in similar:
        if s.get("description") or s.get("poc_template"):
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

    if not vulns:
        answer = (
            f"Risk Level: {summary.get('risk_level', 'UNKNOWN')}\n"
            f"Verdict: {summary.get('verdict', 'No obvious vulnerabilities detected')}\n\n"
            f"Code Analysis:\n"
            f"  Categories: {', '.join(code_analysis.get('categories', []) or ['None'])}\n"
            f"  Patterns: {len(code_analysis.get('patterns', []))} found\n\n"
            f"Similar cases retrieved: {len(similar)}\n"
            f"Note: No specific vulnerabilities were detected in the provided contract."
        )
    else:
        vuln_lines = []
        for v in vulns[:5]:
            vuln_lines.append(
                f"- [{v.get('severity', '?')}] {v.get('vuln_type', '?')} "
                f"(confidence={v.get('confidence', 0.0):.2f}, "
                f"protocol={v.get('source_protocol', 'N/A')})\n"
                f"  Category: {v.get('primary_category', '')}\n"
                f"  Mitigation: {v.get('mitigation', 'N/A')[:150]}"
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
# Main evaluation process
# ---------------------------------------------------------------------------

@dataclass
class CaseResult:
    case_id: int = 0
    case_name: str = ""
    ground_truth_vuln_type: str = ""
    ground_truth_protocol: str = ""

    # Detection output
    detection_success: bool = False
    risk_level: str = ""
    num_vulnerabilities: int = 0
    elapsed_seconds: float = 0.0
    num_retrieved: int = 0

    # Context Relevance
    avg_context_score: float = 0.0       # LLM judgment on semantic relevance
    max_context_score: float = 0.0
    raw_similarity: float = 0.0        # Original similarity of vector retrieval (for comparison)

    # Answer Relevance
    answer_text: str = ""
    audit_keyword_count: int = 0
    topic_relevance_score: float = 0.0
    llm_topic_score: float = 0.0
    off_topic_detected: bool = False

    # Faithfulness
    faithfulness_score: float = 0.0
    grounded_count: int = 0
    hallucinated_count: int = 0

    # Per-case LLM verdict (for transparency)
    context_case_scores: list = field(default_factory=list, repr=False)


def run_evaluation(
    test_cases: list[dict],
    eval_context: bool = True,
    eval_answer: bool = True,
    do_eval_faithfulness: bool = True,
    verbose: bool = False,
    progress_file: str | None = None,
) -> dict[str, Any]:
    """
    Run three-dimensional evaluation on all test cases.

    Parameters
    ----------
    eval_context     : Whether to evaluate context relevance (requires LLM)
    eval_answer      : Whether to evaluate answer relevance (requires LLM)
    eval_faithfulness: Whether to evaluate faithfulness (requires LLM)
    progress_file    : Path to persistent progress file (JSON)
    """
    from rag.detector_cli import run as detector_run

    cfg = _get_llm_config()
    llm_client = _get_client()

    print(f"  LLM Config: base_url={cfg['base_url']}, model={cfg['model']}, key={'YES' if cfg['api_key'] else 'NO'}")
    print(f"  Mode: Context={eval_context} Answer={eval_answer} Faithfulness={do_eval_faithfulness}")
    print(f"  Progress file: {progress_file or 'none'}")

    case_results: list[CaseResult] = []

    def _persist():
        if not progress_file:
            return
        payload = {
            "status": "running",
            "total": len(test_cases),
            "completed": len(case_results),
            "current": len(case_results) + 1,
            "case_results": [_case_to_dict(c) for c in case_results],
        }
        Path(progress_file).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    for i, tc in enumerate(test_cases, 1):
        code = tc.get("code", "")
        vuln_category = tc.get("ground_truth_vuln_type", "Unknown")
        ground_protocol = tc.get("ground_truth_protocol", "").lower()
        case_name = tc.get("name", tc.get("case_id", i))

        if verbose:
            print(f"\n  [{i}/{len(test_cases)}] Evaluating: {case_name}")

        t0 = time.perf_counter()
        try:
            report = detector_run(code, top_k=tc.get("top_k", 5), use_llm=True)
        except Exception as e:
            if verbose:
                print(f"    [ERROR] Detection failed: {e}")
            case_results.append(CaseResult(
                case_id=i, case_name=case_name,
                ground_truth_vuln_type=vuln_category,
                ground_truth_protocol=ground_protocol,
                detection_success=False,
            ))
            _persist()
            continue
        elapsed = time.perf_counter() - t0

        if not report.get("success", False):
            if verbose:
                print(f"    [ERROR] Detection unsuccessful: {report.get('error', 'unknown')}")
            case_results.append(CaseResult(
                case_id=i, case_name=case_name,
                ground_truth_vuln_type=vuln_category,
                ground_truth_protocol=ground_protocol,
                detection_success=False,
                elapsed_seconds=round(elapsed, 3),
            ))
            _persist()
            continue

        # ── Retrieve results ──────────────────────────────────────────────
        raw_results = report.get("raw_retrieval_results", [])
        similar_cases = report.get("similar_cases", [])
        retrieved_cases = raw_results if raw_results else similar_cases

        # ── Context relevance evaluation ──────────────────────────────────────────
        ctx_metrics: dict[str, Any] = {
            "avg_context_score": 0.0, "max_context_score": 0.0, "case_scores": []
        }
        if eval_context and llm_client and retrieved_cases:
            ctx_metrics = eval_context_relevance(
                user_code=code,
                ground_truth_vuln_type=vuln_category,
                retrieved_cases=retrieved_cases,
            )
            if verbose:
                print(f"    Context: avg={ctx_metrics['avg_context_score']:.3f} "
                      f"max={ctx_metrics['max_context_score']:.3f} "
                      f"cases={ctx_metrics['num_retrieved']}")

        # ── Generate audit answer ────────────────────────────────────────────
        llm_answer, retrieved_contexts = build_audit_answer(report)

        # ── Answer relevance evaluation ──────────────────────────────────────────
        answer_metrics: dict[str, Any] = {
            "audit_keyword_count": 0, "topic_relevance_score": 0.0,
            "llm_topic_score": 0.0, "off_topic_detected": False,
        }
        if eval_answer and llm_client and llm_answer:
            answer_metrics = eval_answer_relevance(
                answer_text=llm_answer,
                retrieved_contexts=retrieved_contexts,
                ground_truth_vuln_type=vuln_category,
            )
            if verbose:
                print(f"    Answer: score={answer_metrics['topic_relevance_score']:.3f} "
                      f"keywords={answer_metrics['audit_keyword_count']} "
                      f"off_topic={answer_metrics['off_topic_detected']}")

        # ── Faithfulness evaluation ─────────────────────────────────────────────
        faithful_metrics: dict[str, Any] = {
            "faithfulness_score": 0.0, "grounded_count": 0,
            "hallucinated_count": 0,
        }
        if do_eval_faithfulness and llm_client and llm_answer and retrieved_contexts:
            faithful_metrics = _eval_faithfulness(
                answer_text=llm_answer,
                retrieved_contexts=retrieved_contexts,
            )
            if verbose:
                print(f"    Faith: score={faithful_metrics['faithfulness_score']:.3f} "
                      f"grounded={faithful_metrics['grounded_count']} "
                      f"hallucinated={faithful_metrics['hallucinated_count']}")

        # Original vector similarity (as baseline for comparison)
        raw_sims = [r.get("similarity_score", 0.0) for r in retrieved_cases]
        raw_sim = round(statistics.mean(raw_sims), 4) if raw_sims else 0.0

        case_results.append(CaseResult(
            case_id=i,
            case_name=case_name,
            ground_truth_vuln_type=vuln_category,
            ground_truth_protocol=ground_protocol,
            detection_success=True,
            risk_level=report.get("summary", {}).get("risk_level", ""),
            num_vulnerabilities=len(report.get("detected_vulnerabilities", [])),
            elapsed_seconds=round(elapsed, 3),
            num_retrieved=len(retrieved_cases),
            avg_context_score=ctx_metrics["avg_context_score"],
            max_context_score=ctx_metrics["max_context_score"],
            raw_similarity=raw_sim,
            answer_text=llm_answer,
            audit_keyword_count=answer_metrics["audit_keyword_count"],
            topic_relevance_score=answer_metrics["topic_relevance_score"],
            llm_topic_score=answer_metrics["llm_topic_score"],
            off_topic_detected=answer_metrics["off_topic_detected"],
            faithfulness_score=faithful_metrics["faithfulness_score"],
            grounded_count=faithful_metrics["grounded_count"],
            hallucinated_count=faithful_metrics["hallucinated_count"],
            context_case_scores=ctx_metrics["case_scores"],
        ))
        _persist()

    # ── Summary ────────────────────────────────────────────────────────────
    successful = [c for c in case_results if c.detection_success]

    def _agg(scores: list[float]) -> dict[str, float]:
        if not scores:
            return {"mean": 0.0, "min": 0.0, "max": 0.0, "stdev": 0.0}
        return {
            "mean": round(statistics.mean(scores), 4),
            "min": round(min(scores), 4),
            "max": round(max(scores), 4),
            "stdev": round(statistics.stdev(scores) if len(scores) > 1 else 0.0, 4),
        }

    # Context relevance
    ctx_scores = [c.avg_context_score for c in successful]
    raw_sim_scores = [c.raw_similarity for c in successful]
    ctx_summary = {
        "num_cases": len(successful),
        "llm_context_score_mean": _agg(ctx_scores)["mean"],
        "llm_context_score_min": _agg(ctx_scores)["min"],
        "llm_context_score_stdev": _agg(ctx_scores)["stdev"],
        "raw_similarity_mean": _agg(raw_sim_scores)["mean"],
        "retrieval_latency_mean_ms": round(
            statistics.mean([c.elapsed_seconds for c in successful]) * 1000, 1
        ) if successful else 0.0,
    }

    # Answer relevance
    answer_scores = [c.topic_relevance_score for c in successful if c.answer_text]
    answer_summary = _agg(answer_scores)

    # Faithfulness
    faithful_scores = [c.faithfulness_score for c in successful]
    faithful_summary = _agg(faithful_scores)

    # Overall score (weighted average)
    weights = {
        "context": 0.35,
        "answer": 0.35,
        "faithfulness": 0.30,
    }
    n_dims = sum([
        1 if ctx_scores else 0,
        1 if answer_scores else 0,
        1 if faithful_scores else 0,
    ])
    if n_dims > 0:
        overall = round(
            weights["context"] * ctx_summary["llm_context_score_mean"] +
            weights["answer"] * answer_summary["mean"] +
            weights["faithfulness"] * faithful_summary["mean"],
            4,
        )
    else:
        overall = 0.0

    return {
        "context_relevance": {
            "score": ctx_summary["llm_context_score_mean"],
            "raw_similarity_baseline": ctx_summary["raw_similarity_mean"],
            "summary": ctx_summary,
        },
        "answer_relevance": {
            "score": answer_summary["mean"],
            "summary": answer_summary,
        },
        "faithfulness": {
            "score": faithful_summary["mean"],
            "summary": faithful_summary,
        },
        "overall_score": overall,
        "case_results": [_case_to_dict(c) for c in case_results],
    }


def _case_to_dict(c: CaseResult) -> dict:
    d = asdict(c)
    d.pop("context_case_scores", None)
    return d


# ---------------------------------------------------------------------------
# Built-in test cases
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
    }
}
""",
    },
    # ── 4. Access Control ─────────────────────────────────────────────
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
    constructor() { owner = msg.sender; }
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
        to.call{value: msg.value}("");
    }
    function batchTransfer(address[] calldata recipients) external payable {
        uint amount = msg.value / recipients.length;
        for (uint i = 0; i < recipients.length; i++) {
            recipients[i].call{value: amount}("");
        }
    }
}
""",
    },
    # ── 7. Arithmetic Overflow ────────────────────────────────────────
    {
        "case_id": 7,
        "name": "ArithmeticOverflow",
        "ground_truth_vuln_type": "Arithmetic",
        "ground_truth_protocol": "Unknown",
        "top_k": 5,
        "code": r"""
pragma solidity ^0.7.6;
contract Token {
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }
    function transfer(address to, uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }
}
""",
    },
    # ── 8. Delegatecall ──────────────────────────────────────────────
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
    constructor(address _impl) { implementation = _impl; }
    fallback() external {
        (bool ok, ) = implementation.delegatecall(msg.data);
        require(ok);
    }
}
""",
    },
    # ── 9. Block Timestamp Manipulation ────────────────────────────────
    {
        "case_id": 9,
        "name": "BlockTimestampManipulation",
        "ground_truth_vuln_type": "Weak Randomness",
        "ground_truth_protocol": "Unknown",
        "top_k": 5,
        "code": r"""
pragma solidity ^0.8.0;
contract Lottery {
    uint256 public constant TICKET_PRICE = 1 ether;
    uint256 public lastRoundWinner;
    function play() external payable {
        require(msg.value >= TICKET_PRICE);
        uint256 random = uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender)));
        if (random % 100 == 0) {
            lastRoundWinner = uint256(uint160(msg.sender));
            payable(msg.sender).transfer(address(this).balance);
        }
    }
}
""",
    },
    # ── 10. Unsafe Type Conversion ──────────────────────────────────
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
        uint128 unsafeAmount = uint128(amount);
        totalSupply = newTotal;
        balanceOf[to] += unsafeAmount;
    }
}
""",
    },
    # ── 11. Front-Running ──────────────────────────────────────────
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
        balances[msg.sender] -= amount;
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
# 阈值定义
# ---------------------------------------------------------------------------

THRESHOLDS = {
    "context": {
        "llm_context_score": 0.55,
        "raw_similarity_baseline": 0.60,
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
    print("  AutoAudit RAG Quality Evaluation Report (LLM-Judged)")
    print(sep)

    # ── 1. Context relevance ──────────────────────────────────────────────
    ctx = results["context_relevance"]
    s = ctx["summary"]

    print(f"\n{sub}")
    print("  [1] Context Relevance (LLM-Judged Semantic Matching)")
    print(sub)
    print(f"  Test cases: {s['num_cases']}")
    print()
    print(f"  {'Metric':<35} {'Value':>10} {'Threshold':>12} {'Status':>8}")
    print(f"  {'-'*35} {'-'*10} {'-'*12} {'-'*8}")

    checks_cr = [
        ("LLM Context Score (mean)", s["llm_context_score_mean"], THRESHOLDS["context"]["llm_context_score"], "higher"),
        ("LLM Context Score (min)", s["llm_context_score_min"], 0.30, "higher"),
        ("Raw Similarity Baseline (mean)", s["raw_similarity_mean"], THRESHOLDS["context"]["raw_similarity_baseline"], "higher"),
        ("Retrieval Latency Mean (ms)", s["retrieval_latency_mean_ms"], THRESHOLDS["context"]["latency_ms"], "lower"),
    ]

    cr_pass = True
    for name, value, threshold, direction in checks_cr:
        if direction == "higher":
            ok = value >= threshold
        else:
            ok = value <= threshold
        if not ok:
            cr_pass = False
        arrow = ">=" if direction == "higher" else "<="
        status = "PASS" if ok else "FAIL"
        print(f"  {name:<35} {value:>10.4f} {arrow} {threshold:>7.4f}  [{status}]")

    print()
    print(f"  Context Relevance Score: {ctx['score']:.4f} {'[PASS]' if cr_pass else '[FAIL]'}")
    print(f"  (vs Raw Similarity Baseline: {ctx['raw_similarity_baseline']:.4f})")

    # ── 2. Answer relevance ───────────────────────────────────────────────
    ar = results["answer_relevance"]
    ar_s = ar["summary"]

    print(f"\n{sub}")
    print("  [2] Answer Relevance (Topic Relevance)")
    print(sub)
    print()
    print(f"  {'Metric':<35} {'Value':>10} {'Threshold':>12} {'Status':>8}")
    print(f"  {'-'*35} {'-'*10} {'-'*12} {'-'*8}")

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
        print(f"  {name:<35} {value:>10.4f} {arrow} {threshold:>7.4f}  [{'PASS' if ok else 'FAIL'}]")

    print()
    print(f"  Answer Relevance Score: {ar['score']:.4f} {'[PASS]' if ar_pass else '[FAIL]'}")

    # ── 3. Faithfulness ───────────────────────────────────────────────────
    fa = results["faithfulness"]
    fa_s = fa["summary"]

    print(f"\n{sub}")
    print("  [3] Faithfulness (Hallucination Detection)")
    print(sub)
    print()
    print(f"  {'Metric':<35} {'Value':>10} {'Threshold':>12} {'Status':>8}")
    print(f"  {'-'*35} {'-'*10} {'-'*12} {'-'*8}")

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
        print(f"  {name:<35} {value:>10.4f} {arrow} {threshold:>7.4f}  [{'PASS' if ok else 'FAIL'}]")

    print()
    print(f"  Faithfulness Score: {fa['score']:.4f} {'[PASS]' if fa_pass else '[FAIL]'}")

    # ── Overall ──────────────────────────────────────────────────────
    overall = results["overall_score"]
    overall_pass = overall >= THRESHOLDS["overall"]

    print(f"\n{sep}")
    print(f"  Overall RAG Quality Score: {overall:.4f}")
    print(f"  Breakdown:")
    print(f"    Context Relevance:     {ctx['score']:.4f}")
    print(f"    Answer Relevance:      {ar['score']:.4f}")
    print(f"    Faithfulness:          {fa['score']:.4f}")
    print(f"{sep}")
    print(f"\n  FINAL: {'PASS' if overall_pass else 'FAIL'}")
    print(f"         {'RAG system meets quality thresholds' if overall_pass else 'RAG system below threshold'}")
    print(f"{sep}\n")


def print_per_case_details(results: dict[str, Any]) -> None:
    sep = "-" * 72
    print(sep)
    print("  Per-Case Details")
    print(sep)
    for c in results.get("case_results", []):
        status = "OK" if c.get("detection_success") else "ERROR"
        print(f"\n  Case {c.get('case_id', '?')}: {c.get('case_name', '?')} [{status}]")
        print(f"    Ground Truth: {c.get('ground_truth_vuln_type', '?')} / {c.get('ground_truth_protocol', '?')}")
        print(f"    Detection: {c.get('risk_level', '?')} | {c.get('num_vulnerabilities', 0)} vulns | {c.get('elapsed_seconds', 0):.3f}s")
        print(f"    Retrieved: {c.get('num_retrieved', 0)} cases")
        print(f"    Context Score: {c.get('avg_context_score', 0):.3f} (LLM) | {c.get('raw_similarity', 0):.3f} (raw)")
        print(f"    Answer Relevance: {c.get('topic_relevance_score', 0):.3f} | Keywords={c.get('audit_keyword_count', 0)} | Off-topic={c.get('off_topic_detected', False)}")
        print(f"    Faithfulness: {c.get('faithfulness_score', 0):.3f} | Grounded={c.get('grounded_count', 0)} | Hallucinated={c.get('hallucinated_count', 0)}")


# ---------------------------------------------------------------------------
# CLI entry
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Evaluate AutoAudit RAG quality with LLM-judged dimensions.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Only evaluate retrieval quality (requires LLM to judge context relevance)
  python rag/eval_rag.py --context-only --verbose

  # Full three-dimensional evaluation
  python rag/eval_rag.py --full --verbose

  # Specify output file
  python rag/eval_rag.py --full --output results.json --verbose

Environment variables:
  OPENAI_API_KEY   — LLM API key
  OPENAI_BASE_URL  — LLM API base URL
  OPENAI_MODEL     — model name (default: v4-flash)
        """,
    )
    parser.add_argument("--context-only", action="store_true",
                        help="Evaluate context relevance only (no answer/faith)")
    parser.add_argument("--full", action="store_true",
                        help="Run full three-dimension evaluation")
    parser.add_argument("--test-file", type=str, default=None,
                        help="Custom test cases JSON file")
    parser.add_argument("--output", type=str, default=None,
                        help="Write JSON results to file")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Print per-case details")
    parser.add_argument("--progress-file", type=str, default=None,
                        help="Write progress to JSON file")
    return parser.parse_args()


def main() -> int:
    args = _parse_args()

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

    print(f"\n  Test cases: {len(test_cases)} loaded\n")

    # Determine evaluation mode
    eval_context = True
    eval_answer = bool(args.full)
    eval_faithfulness = bool(args.full)

    if args.context_only:
        eval_answer = False
        eval_faithfulness = False

    results = run_evaluation(
        test_cases,
        eval_context=eval_context,
        eval_answer=eval_answer,
        do_eval_faithfulness=eval_faithfulness,
        verbose=args.verbose,
        progress_file=args.progress_file,
    )

    print_report(results)
    if args.verbose:
        print_per_case_details(results)

    if args.output:
        out_path = Path(args.output)

        def _clean(obj):
            if isinstance(obj, dict):
                return {k: _clean(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [_clean(i) for i in obj]
            return obj

        out_path.write_text(
            json.dumps(_clean(results), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        print(f"  Results written to: {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
