"""
eval/pipeline/llm_judge.py — LLM-based semantic vulnerability type matching.

Instead of string matching vuln type labels, this module sends the detected
type + analysis + ground truth to an LLM judge that determines whether the
detection is semantically correct.

Pattern based on rag/eval_rag.py's LLM-judge context relevance evaluation.
Fallback: uses the alias table from rag/llm_classifier_eval.py.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Path setup
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from .schemas import LLMJudgeResult

# ---------------------------------------------------------------------------
# Alias table (fallback — from rag/llm_classifier_eval.py)
# ---------------------------------------------------------------------------

_TYPE_ALIAS: dict[str, str] = {
    "swc 103 access control": "Access-Control",
    "swc 103": "Access-Control",
    "access control": "Access-Control",
    "lack of access control": "Access-Control",
    "incorrect access control": "Access-Control",
    "lack of permission check": "Access-Control",
    "lack of permission control": "Access-Control",
    "insufficient permission check": "Access-Control",
    "bad access control": "Access-Control",
    "accesscontrol": "Access-Control",
    "swc 107 reentrancy": "Reentrancy",
    "swc 107": "Reentrancy",
    "reentrancy": "Reentrancy",
    "oracle manipulation": "Oracle-Manipulation",
    "price manipulation": "Oracle-Manipulation",
    "oracle bad price": "Oracle-Manipulation",
    "bad oracle": "Oracle-Manipulation",
    "faulty oracle": "Oracle-Manipulation",
    "price out of date": "Oracle-Manipulation",
    "flashloan attack": "Flash-Loan-Attack",
    "flash loan attack": "Flash-Loan-Attack",
    "flashloan": "Flash-Loan-Attack",
    "flash loan": "Flash-Loan-Attack",
    "flashloans attack": "Flash-Loan-Attack",
    "sandwich attack": "Sandwich-Attack",
    "arbitrary call": "Arbitrary-Call",
    "arbitrary external call": "Arbitrary-Call",
    "arbitrary external call vulnerability": "Arbitrary-Call",
    "arbitrary call vulnerability": "Arbitrary-Call",
    "arbitrary call error": "Arbitrary-Call",
    "unverified external call": "Arbitrary-Call",
    "unchecked external calls": "Arbitrary-Call",
    "incorrect input validation": "Input-Validation",
    "insufficient validation": "Input-Validation",
    "no input validation": "Input-Validation",
    "lack of validation": "Input-Validation",
    "rug pull": "Rug-Pull",
    "overflow": "Arithmetic",
    "underflow": "Arithmetic",
    "integer overflow": "Arithmetic",
    "integer underflow": "Arithmetic",
    "integer truncation": "Arithmetic",
    "unsafe math": "Arithmetic",
    "precision loss": "Arithmetic",
    "div precision loss": "Arithmetic",
    "precision truncation": "Arithmetic",
    "loss of precision": "Arithmetic",
    "incorrect calculation": "Incorrect-Calculation",
    "incorrect calculation via cached data": "Incorrect-Calculation",
    "incorrect reward calculation": "Incorrect-Calculation",
    "reward calculation error": "Incorrect-Calculation",
    "miscalculation": "Incorrect-Calculation",
    "wrong price calculation": "Incorrect-Calculation",
    "delegatecall vulnerability": "Delegatecall-Vulnerability",
    "storage collision": "Storage-Collision",
    "storage slot1 collision": "Storage-Collision",
    "donation attack": "Donation-Attack",
    "reflection token": "Reflection-Token",
    "bad reflection": "Reflection-Token",
    "arbitrage": "Sandwich-Attack",
    "weak rng": "Weak-Randomness",
    "predicting random numbers": "Weak-Randomness",
    "weak random mint": "Weak-Randomness",
    "pair manipulation": "Oracle-Manipulation",
    "pool manipulation": "Oracle-Manipulation",
    "price caching design defect": "Oracle-Manipulation",
    "flashloan manipulate price": "Oracle-Manipulation",
    "manipulation of prices using flashloan": "Oracle-Manipulation",
    "manipulating price": "Oracle-Manipulation",
    "overpriced asset in oracle": "Oracle-Manipulation",
    # Additional mappings
    "dos": "DOS-Attack",
    "denial of service": "DOS-Attack",
    "dos attack": "DOS-Attack",
    "frontrunning": "Front-Running",
    "front running": "Front-Running",
    "signature replay": "Signature-Vulnerability",
    "signature malleability": "Signature-Vulnerability",
    "invalid signature": "Signature-Vulnerability",
    "permit replay": "Permit-Vulnerability",
    "business logic flaw": "Logic-Flaw",
    "business logic": "Logic-Flaw",
    "logic flaw": "Logic-Flaw",
    "logic error": "Logic-Flaw",
    "incorrect logic check": "Logic-Flaw",
    "bridge exploit": "Bridge",
    "bridge": "Bridge",
    "no slippage protection": "Not-Slippage-Protection",
    "slippage": "Not-Slippage-Protection",
    "lack slippage protection": "Not-Slippage-Protection",
    "selfdestruct": "Self-Destruct",
    "self destruct": "Self-Destruct",
    "suicide": "Self-Destruct",
    "unprotected selfdestruct": "Self-Destruct",
    "nft": "NFT-Vulnerability",
    "nft vulnerability": "NFT-Vulnerability",
    "erc721": "NFT-Vulnerability",
    "encoding": "Encoding",
    "abi encoding": "Encoding",
    "encodepacked": "Encoding",
    "hash collision": "Encoding",
    "uninitialized proxy": "Uninitialized-State-Variables",
    "uninitialized state": "Uninitialized-State-Variables",
    "proxy uninitialized": "Uninitialized-State-Variables",
    "initialize": "Initialization",
    "unprotected initializer": "Initialization",
    "initialization vulnerability": "Initialization",
    "unchecked return": "Unchecked-Return-Value",
    "unchecked return value": "Unchecked-Return-Value",
    "unchecked call": "Unchecked-Return-Value",
    "unchecked low level call": "Unchecked-Return-Value",
    "insolvency": "Bypassed-Insolvency-Check",
    "bypassed insolvency": "Bypassed-Insolvency-Check",
    "insolvency check": "Bypassed-Insolvency-Check",
    "transient storage": "Transient-Storage-Misuse",
    "tload": "Transient-Storage-Misuse",
    "tstore": "Transient-Storage-Misuse",
    "iscontract bypass": "Bypass-Iscontract",
    "bypass iscontract": "Bypass-Iscontract",
    "codesize check": "Bypass-Iscontract",
    "none": "None",
    "unknown": "None",
    "no vulnerability": "None",
    "safe": "None",
}

# ---------------------------------------------------------------------------
# LLM Judge prompt
# ---------------------------------------------------------------------------

_JUDGE_SYSTEM_PROMPT = """You are a smart contract security expert acting as an EVALUATION JUDGE.

Your task is to compare a detected vulnerability type against the ground truth
to determine if they refer to the SAME or SEMANTICALLY EQUIVALENT vulnerability.

## Judgment Rules

1. **exact_match** — Identical type name or well-known exact alias
   (e.g., "Reentrancy" ≈ "Reentrancy Attack", "Access-Control" ≈ "Missing Access Control")
   → match=true, confidence ≥ 0.90

2. **semantic_match** — Different names describing the SAME exploit mechanism
   (e.g., "Oracle-Manipulation" ≈ "Price-Oracle-Failure" ≈ "Stale-Price-Oracle",
    or "Front-Running" ≈ "Sandwich-Attack" when both refer to mempool manipulation)
   → match=true, confidence ≥ 0.80

3. **partial_match** — Related but distinct subcategories of the same vulnerability family
   (e.g., "Access-Control" vs "tx.origin-auth" — tx.origin IS an access control issue,
    or "Reentrancy" vs "Cross-Function-Reentrancy")
   → match=true, confidence 0.50-0.79

4. **no_match** — Fundamentally different vulnerability classes or no relation
   (e.g., "Reentrancy" vs "Weak-Randomness", "Arithmetic" vs "Access-Control")
   → match=false, confidence ≥ 0.80

## Important Notes
- Consider the vulnerability MECHANISM, not just the label string
- "Access-Control" is a broad category encompassing tx.origin, missing owner check, etc.
- "Oracle-Manipulation" encompasses flashloan-based price manipulation, TWAP, staleness
- "Logic-Flaw" and "Incorrect-Calculation" are distinct: Logic-Flaw = design error,
  Incorrect-Calculation = math/formula error
- When the detected type is more specific than the ground truth category, judge
  as semantic_match (e.g., detected="tx.origin-auth", gt="Access-Control")

Respond ONLY with a JSON object (no markdown, no extra text):
{
  "verdict": "exact_match|semantic_match|partial_match|no_match",
  "confidence": 0.0-1.0,
  "reasoning": "brief 1-3 sentence explanation of why this verdict was chosen"
}"""

# ---------------------------------------------------------------------------
# LLM Judge report-level prompt (for judging full audit reports)
# ---------------------------------------------------------------------------

_JUDGE_REPORT_SYSTEM_PROMPT = """你是一个智能合约安全专家，担任评估裁判。

你的任务是审查一份审计报告，判断审计系统是否成功识别了 ground truth 中描述的漏洞。

你将收到：
1. 审计报告摘要（从审计系统输出中提取）
2. Ground Truth 漏洞类型（合约中实际存在的漏洞）
3. 合约源代码（可选，用于上下文参考）

## 评判规则

**exact_match（精确匹配）** — 审计系统明确指出了完全相同的漏洞类型。
  例：审计发现 "Reentrancy"，GT 是 "Reentrancy"
  → match=true，confidence ≥ 0.90

**semantic_match（语义匹配）** — 审计系统用不同术语描述了相同的漏洞机制。
  例：审计发现 "CEI violation in withdraw()"，GT 是 "Reentrancy"
  例：审计发现 "缺少 access control on admin function"，GT 是 "Access-Control"
  → match=true，confidence ≥ 0.80

**partial_match（部分匹配）** — 审计系统发现了相关但不同的漏洞。
  例：审计发现 "Oracle-Manipulation"，GT 是 "Flash-Loan-Attack"（都涉及价格操纵）
  例：审计发现了正确的漏洞类别但具体实例不同
  → match=true，confidence 0.50-0.79

**no_match（不匹配）** — 审计系统发现了完全不相关的漏洞，或者什么都没发现。
  例：审计发现 "Weak-Randomness"，GT 是 "Reentrancy"
  例：审计报告为空、出错、或说"未发现漏洞"，但 ground truth 中确实存在漏洞
  → match=false，confidence ≥ 0.80

**not_confirmed（未确认）** — 审计系统标记了某个发现但随后撤回了它：
  沙箱验证失败（sandbox_error）、标记为 low_confidence / rejected、或明确拒绝
  → match=false，confidence ≥ 0.80

## 特殊情况
- 如果 ground truth 是 "None" / "safe" / "no vulnerability"：
  审计系统只有在正确报告"无漏洞"时才匹配
- 如果审计系统发现了**多个**漏洞类型：
  只要**有一个**与 ground truth 匹配，就算 match=true
- 沙箱成功（sandbox_success=true）是强有力的匹配信号
- 关注漏洞**机制**本身，而不仅仅是标签名称

请只回复一个 JSON 对象（不需要 markdown，不需要额外文本）：
{
  "verdict": "exact_match|semantic_match|partial_match|no_match|not_confirmed",
  "confidence": 0.0-1.0,
  "reasoning": "用 1-3 句话解释为什么做出此判断"
}"""


def _build_judge_user_prompt(
    detected_type: str,
    detection_analysis: str,
    ground_truth_type: str,
    contract_code: str = "",
) -> str:
    """Build the user prompt for LLM judge."""
    code_section = ""
    if contract_code:
        # Truncate code for the prompt
        code_short = contract_code[:1500]
        if len(contract_code) > 1500:
            code_short += "\n... (truncated)"
        code_section = f"\n### Contract Code (for context)\n```solidity\n{code_short}\n```\n"

    analysis_section = ""
    if detection_analysis:
        analysis_short = detection_analysis[:1000]
        analysis_section = f"\n### Detection Analysis\n{analysis_short}\n"

    return f"""## Detected Vulnerability
Type: {detected_type}
{analysis_section}
{code_section}
## Ground Truth (Correct Answer)
Type: {ground_truth_type}

## Task
Compare the detected vulnerability type with the ground truth and provide your judgment.
Is the detection semantically correct?"""


# ---------------------------------------------------------------------------
# Report summary extraction (for judge_audit_report)
# ---------------------------------------------------------------------------


def _extract_report_summary(
    final_report: dict[str, Any],
    raw_response: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Extract structured summary from audit report for LLM prompt.

    Returns (primary_type, summary_text) where primary_type is the best-guess
    vulnerability type extracted from the report.

    Checks fields that the current vuln_type_detected parser MISSES:
    finding titles, rationales, and active_finding fields.
    """
    parts: list[str] = []
    primary_type = ""

    if not final_report or not isinstance(final_report, dict):
        return ("unknown", "(审计报告为空)")

    # 1. vuln_hypothesis (high signal — LLM-generated hypothesis)
    hypothesis = str(final_report.get("vuln_hypothesis", ""))[:500]
    if hypothesis.strip():
        parts.append(f"## 漏洞假设\n{hypothesis}")

    # 2. active_finding (high signal — currently verified finding)
    active = final_report.get("active_finding")
    if isinstance(active, dict):
        title = str(active.get("title", "") or "")
        vuln_type = str(active.get("vuln_type", "") or "")
        desc = str(active.get("description", "") or "")[:300]
        strategy = str(active.get("verification_strategy", "") or "")
        if title or vuln_type:
            parts.append(
                f"## 活跃发现\n"
                f"- 标题: {title}\n"
                f"- 类型: {vuln_type}\n"
                f"- 验证策略: {strategy}\n"
                f"- 描述: {desc}"
            )
            if vuln_type and vuln_type.lower() not in ("unknown", "none", ""):
                primary_type = primary_type or vuln_type

    # 3. candidate_findings (medium signal)
    candidates = final_report.get("candidate_findings") or []
    if isinstance(candidates, list) and candidates:
        lines = ["## 候选发现"]
        for i, c in enumerate(candidates[:5]):
            if not isinstance(c, dict):
                continue
            title = str(c.get("title", "") or "")
            vuln_type = str(c.get("vuln_type", "") or "")
            severity = str(c.get("severity", "") or "")
            summary = str(c.get("summary", "") or c.get("description", "") or "")[:200]
            lines.append(f"{i+1}. [{severity}] {title}")
            if vuln_type:
                lines.append(f"   类型: {vuln_type}")
            if summary:
                lines.append(f"   摘要: {summary}")
            if vuln_type and vuln_type.lower() not in ("unknown", "none", ""):
                primary_type = primary_type or vuln_type
        parts.append("\n".join(lines))

    # 4. finding_results (high signal — verified findings)
    findings = final_report.get("finding_results") or []
    if isinstance(findings, list) and findings:
        lines = ["## 已验证发现"]
        for i, f in enumerate(findings[:5]):
            if not isinstance(f, dict):
                continue
            title = str(f.get("title", "") or "")
            vuln_type = str(f.get("vuln_type", "") or "")
            severity = str(f.get("severity", "") or "")
            status = str(f.get("verification_status", "") or f.get("final_status", "") or "")
            finding_id = str(f.get("finding_id", "") or "")
            lines.append(f"{i+1}. [{severity}] {title}")
            if vuln_type:
                lines.append(f"   类型: {vuln_type}")
            if status:
                lines.append(f"   验证状态: {status}")
            if finding_id:
                lines.append(f"   ID: {finding_id}")
            if vuln_type and vuln_type.lower() not in ("unknown", "none", ""):
                primary_type = primary_type or vuln_type
        parts.append("\n".join(lines))

    # 5. blocking_findings from gate_summary (highest signal)
    blocking: list[dict] = []
    if isinstance(raw_response, dict):
        gate = raw_response.get("gate_summary") or {}
        blocking = gate.get("blocking_findings") or []
    # Also check if blocking_findings is embedded directly in final_report
    if not blocking:
        blocking = final_report.get("blocking_findings") or []
    if isinstance(blocking, list) and blocking:
        lines = ["## 阻塞性发现 (Gate)"]
        for i, b in enumerate(blocking[:5]):
            if not isinstance(b, dict):
                continue
            title = str(b.get("title", "") or "")
            rationale = str(b.get("rationale", "") or "")[:300]
            severity = str(b.get("severity", "") or "")
            lines.append(f"{i+1}. [{severity}] {title}")
            if rationale:
                lines.append(f"   理由: {rationale}")
        parts.append("\n".join(lines))

    # 6. Sandbox status
    sb_success = final_report.get("sandbox_success")
    sb_error = str(final_report.get("sandbox_error_type", "") or "")
    if sb_success is not None or sb_error:
        parts.append(f"## 沙箱状态\n成功: {sb_success}, 错误类型: {sb_error or '无'}")

    # 7. Overall verification status
    verif = str(final_report.get("verification_status", "") or "")
    if verif:
        parts.append(f"## 整体验证状态\n{verif}")

    # 8. poc_status
    poc_status = str(final_report.get("poc_status", "") or "")
    poc_error = str(final_report.get("poc_error", "") or "")
    if poc_status or poc_error:
        parts.append(f"## PoC 状态\n状态: {poc_status or 'N/A'}, 错误: {poc_error[:200] if poc_error else '无'}")

    summary = "\n\n".join(parts) if parts else "(审计报告未包含任何发现)"
    # Truncate to ~2500 chars
    if len(summary) > 2500:
        summary = summary[:2500] + "\n...(已截断)"

    if not primary_type:
        primary_type = "unknown"

    return (primary_type, summary)


def _build_audit_report_user_prompt(
    report_summary: str,
    ground_truth_type: str,
    contract_code: str = "",
) -> str:
    """Build the user prompt for LLM audit report judge."""
    code_section = ""
    if contract_code:
        code_short = contract_code[:1200]
        if len(contract_code) > 1200:
            code_short += "\n... (已截断)"
        code_section = f"\n### 合约代码（上下文参考）\n```solidity\n{code_short}\n```\n"

    return f"""## 审计报告摘要
{report_summary}
{code_section}
## Ground Truth（正确漏洞）
类型: {ground_truth_type}

## 任务
根据以上审计报告，审计系统是否成功识别了 ground truth 中描述的漏洞？"""


# ---------------------------------------------------------------------------
# LLM client helpers
# ---------------------------------------------------------------------------


def _get_llm_config() -> dict[str, str]:
    """Resolve LLM config from environment variables."""
    api_key = ""
    for k in ("DEEPSEEK_API_KEY", "OPENAI_API_KEY", "AUTOAUDIT_LLM_API_KEY"):
        v = os.environ.get(k, "").strip()
        if v:
            api_key = v
            break

    base_url = os.environ.get("OPENAI_BASE_URL", "").strip() or \
               os.environ.get("DEEPSEEK_API_BASE", "").strip() or \
               "https://api.deepseek.com/v1"

    model = os.environ.get("AUDITOR_MODEL", "").strip() or \
            os.environ.get("OPENAI_MODEL", "").strip() or \
            "deepseek-v4-pro"

    return {"api_key": api_key, "base_url": base_url, "model": model}


class LLMJudge:
    """LLM-based semantic vulnerability type matcher.

    Usage:
        judge = LLMJudge(model="deepseek-v4-pro", base_url="...", api_key="...")
        result = judge.judge(
            detected_type="Reentrancy",
            detection_analysis="Found CEI violation pattern in withdraw()...",
            ground_truth_type="Reentrancy",
            contract_code="pragma solidity ^0.8.0; ...",
        )
        print(result.match)       # True
        print(result.confidence)  # 0.95
    """

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        use_fallback: bool = True,
    ) -> None:
        cfg = _get_llm_config()
        self._api_key = api_key or cfg["api_key"]
        self._base_url = base_url or cfg["base_url"]
        self._model = model or cfg["model"]
        self._use_fallback = use_fallback
        self._client: Any = None

    # ------------------------------------------------------------------
    # LLM client (lazy init)
    # ------------------------------------------------------------------
    def _get_client(self) -> Any | None:
        if self._client is not None:
            return self._client
        if not self._api_key:
            return None
        try:
            from openai import OpenAI
            self._client = OpenAI(api_key=self._api_key, base_url=self._base_url)
            return self._client
        except Exception:
            return None

    # ------------------------------------------------------------------
    # Core: judge a single detection
    # ------------------------------------------------------------------
    def judge(
        self,
        detected_type: str,
        detection_analysis: str,
        ground_truth_type: str,
        contract_code: str = "",
        case_id: int = -1,
    ) -> LLMJudgeResult:
        """Compare detected vs ground truth using LLM semantic matching.

        Falls back to alias-based matching if LLM is unavailable.
        """
        result = LLMJudgeResult(
            case_id=case_id,
            judge_model=self._model,
            detected_type=detected_type,
            ground_truth_type=ground_truth_type,
        )

        # Skip if nothing detected
        if not detected_type or detected_type.lower() in ("none", "unknown", ""):
            result.match = (ground_truth_type.lower() in ("none", "unknown", ""))
            result.verdict = "no_match" if not result.match else "exact_match"
            result.confidence = 0.5
            result.reasoning = "No type detected"
            return result

        t0 = time.perf_counter()

        # Try LLM judge first
        client = self._get_client()
        if client is not None:
            try:
                user_prompt = _build_judge_user_prompt(
                    detected_type, detection_analysis, ground_truth_type, contract_code
                )
                resp = client.chat.completions.create(
                    model=self._model,
                    messages=[
                        {"role": "system", "content": _JUDGE_SYSTEM_PROMPT},
                        {"role": "user", "content": user_prompt},
                    ],
                    temperature=0.0,
                    max_tokens=512,
                    timeout=60,
                )
                raw = (resp.choices[0].message.content or "").strip()

                # Track token usage
                if hasattr(resp, "usage") and resp.usage:
                    result.token_usage = {
                        "input": resp.usage.prompt_tokens or 0,
                        "output": resp.usage.completion_tokens or 0,
                    }

                # Parse JSON from response
                parsed = self._parse_judge_response(raw)
                if parsed:
                    result.verdict = parsed.get("verdict", "no_match")
                    result.confidence = float(parsed.get("confidence", 0.0))
                    result.reasoning = parsed.get("reasoning", raw)[:500]
                    result.match = result.verdict != "no_match"
                    result.latency_s = time.perf_counter() - t0
                    return result
            except Exception as e:
                # LLM judge failed — fall through to fallback
                pass

        # Fallback: alias-based matching
        if self._use_fallback:
            result = self._fallback_match(
                detected_type, ground_truth_type, case_id
            )
            result.latency_s = time.perf_counter() - t0
            result.error = "LLM judge unavailable, using alias fallback"

        result.latency_s = time.perf_counter() - t0
        return result

    # ------------------------------------------------------------------
    # Judge multiple cases in batch
    # ------------------------------------------------------------------
    def judge_batch(
        self,
        cases: list[dict],
    ) -> list[LLMJudgeResult]:
        """Judge multiple cases sequentially."""
        results: list[LLMJudgeResult] = []
        total = len(cases)
        for i, case in enumerate(cases):
            print(f"  [Judge {i+1}/{total}] case {case.get('case_id', i)} ...", end=" ", flush=True)
            r = self.judge(
                detected_type=str(case.get("detected_type", "")),
                detection_analysis=str(case.get("detection_analysis", "")),
                ground_truth_type=str(case.get("ground_truth_type", case.get("ground_truth", ""))),
                contract_code=str(case.get("code", "")),
                case_id=int(case.get("case_id", i)),
            )
            results.append(r)
            verdict_icon = {"exact_match": "[PASS]", "semantic_match": "[SEMI]", "partial_match": "[PART]", "no_match": "[FAIL]"}
            print(f"{verdict_icon.get(r.verdict, '[??]')} {r.verdict} (conf={r.confidence:.2f})")
        return results

    # ------------------------------------------------------------------
    # Judge full audit report against ground truth
    # ------------------------------------------------------------------
    def judge_audit_report(
        self,
        final_report: dict[str, Any],
        ground_truth_type: str,
        contract_code: str = "",
        raw_response: dict[str, Any] | None = None,
        case_id: int = -1,
    ) -> LLMJudgeResult:
        """Judge whether an audit report successfully identified the ground truth.

        Unlike :meth:`judge` which compares two simple type labels, this method
        takes the **full audit report** (as returned by the AutoAudit backend's
        report_node) and asks an LLM to holistically determine whether the
        auditor found the correct vulnerability.

        Falls back to heuristic matching (checking finding titles, rationales,
        and hypothesis text) when the LLM is unavailable.

        Args:
            final_report: Full audit report dict from the backend.
            ground_truth_type: Expected vulnerability type from the test dataset.
            contract_code: Original contract source for context (optional).
            raw_response: Raw API response containing gate_summary.blocking_findings.
            case_id: Case identifier for result tracking.

        Returns:
            LLMJudgeResult with match, verdict, confidence, and reasoning.
        """
        # Extract summary and primary type from the report
        primary_type, report_summary = _extract_report_summary(
            final_report, raw_response
        )

        result = LLMJudgeResult(
            case_id=case_id,
            judge_model=self._model,
            detected_type=primary_type,
            ground_truth_type=ground_truth_type,
        )

        gt_is_safe = ground_truth_type.lower() in ("none", "unknown", "", "safe", "no vulnerability")

        # ── Edge case: empty report ──────────────────────────────────
        if not final_report or not isinstance(final_report, dict):
            if gt_is_safe:
                result.match = True
                result.verdict = "exact_match"
                result.confidence = 0.90
                result.reasoning = "审计报告为空，且 ground truth 表明合约安全 → 正确"
            else:
                result.match = False
                result.verdict = "no_match"
                result.confidence = 0.95
                result.reasoning = f"审计报告为空，但 ground truth 表明存在漏洞 '{ground_truth_type}' → 漏报"
            return result

        # ── Edge case: no findings in report ─────────────────────────
        has_findings = bool(
            (final_report.get("candidate_findings") or
             final_report.get("finding_results") or
             final_report.get("blocking_findings"))
        )
        if not has_findings:
            if gt_is_safe:
                result.match = True
                result.verdict = "exact_match"
                result.confidence = 0.95
                result.reasoning = "审计未发现漏洞，且 ground truth 表明合约安全 → 正确（TN）"
            else:
                result.match = False
                result.verdict = "no_match"
                result.confidence = 0.90
                result.reasoning = f"审计未发现任何漏洞，但 ground truth 表明存在 '{ground_truth_type}' → 漏报"
            return result

        # ── Edge case: safe ground truth but audit has findings ──────
        if gt_is_safe:
            # Audit reported findings on a safe contract — need LLM to judge
            # whether findings are false alarms or legitimate
            result.match = False
            result.verdict = "no_match"
            result.confidence = 0.70
            result.reasoning = "Ground truth 表明合约安全，但审计报告包含发现 → 疑似误报"

        t0 = time.perf_counter()

        # ── Try LLM judge ────────────────────────────────────────────
        client = self._get_client()
        if client is not None:
            try:
                user_prompt = _build_audit_report_user_prompt(
                    report_summary, ground_truth_type, contract_code
                )
                resp = client.chat.completions.create(
                    model=self._model,
                    messages=[
                        {"role": "system", "content": _JUDGE_REPORT_SYSTEM_PROMPT},
                        {"role": "user", "content": user_prompt},
                    ],
                    temperature=0.0,
                    max_tokens=512,
                    timeout=60,
                )
                raw = (resp.choices[0].message.content or "").strip()

                # Track token usage
                if hasattr(resp, "usage") and resp.usage:
                    result.token_usage = {
                        "input": resp.usage.prompt_tokens or 0,
                        "output": resp.usage.completion_tokens or 0,
                    }

                # Parse JSON from response
                parsed = self._parse_judge_response(raw)
                if parsed:
                    result.verdict = parsed.get("verdict", "no_match")
                    result.confidence = float(parsed.get("confidence", 0.0))
                    result.reasoning = parsed.get("reasoning", raw)[:500]
                    result.match = result.verdict not in ("no_match", "not_confirmed")
                    result.latency_s = time.perf_counter() - t0
                    return result
            except Exception:
                # LLM judge failed — fall through to heuristic fallback
                pass

        # ── Fallback: heuristic matching on report text ──────────────
        if self._use_fallback:
            fb = self._heuristic_match_from_report(
                final_report, ground_truth_type, case_id
            )
            result.verdict = fb.verdict
            result.confidence = fb.confidence
            result.reasoning = fb.reasoning
            result.match = fb.match
            result.error = "LLM judge unavailable, using heuristic report fallback"

        result.latency_s = time.perf_counter() - t0
        return result

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _parse_judge_response(self, raw: str) -> dict | None:
        """Parse JSON from LLM judge response. Handles markdown fences."""
        # Strip code fences
        cleaned = re.sub(r"^```(?:json)?\s*", "", raw.strip())
        cleaned = re.sub(r"\s*```$", "", cleaned.strip())

        # Find JSON object
        for match in re.finditer(r"\{[\s\S]*?\}", cleaned):
            try:
                parsed = json.loads(match.group())
                if "verdict" in parsed:
                    return parsed
            except json.JSONDecodeError:
                continue

        # Try parsing the whole thing as JSON
        try:
            parsed = json.loads(cleaned)
            if "verdict" in parsed:
                return parsed
        except json.JSONDecodeError:
            pass

        return None

    def _fallback_match(
        self, detected_type: str, ground_truth_type: str, case_id: int
    ) -> LLMJudgeResult:
        """Fallback: use alias table for string-based matching."""
        dt_norm = self._normalize_type(detected_type)
        gt_norm = self._normalize_type(ground_truth_type)

        result = LLMJudgeResult(
            case_id=case_id,
            judge_model="fallback_alias",
            detected_type=detected_type,
            ground_truth_type=ground_truth_type,
        )

        if dt_norm == gt_norm:
            result.match = True
            result.verdict = "exact_match"
            result.confidence = 0.95
            result.reasoning = f"Alias normalization: '{detected_type}' → '{dt_norm}' == '{gt_norm}'"
        elif dt_norm and gt_norm and (dt_norm in gt_norm or gt_norm in dt_norm):
            result.match = True
            result.verdict = "semantic_match"
            result.confidence = 0.80
            result.reasoning = f"Substring match: '{dt_norm}' ⊆ '{gt_norm}'"
        elif self._is_related_category(dt_norm, gt_norm):
            result.match = True
            result.verdict = "partial_match"
            result.confidence = 0.60
            result.reasoning = f"Related categories: '{dt_norm}' ≈ '{gt_norm}'"
        else:
            result.match = False
            result.verdict = "no_match"
            result.confidence = 0.85
            result.reasoning = f"No relation: '{dt_norm}' ≠ '{gt_norm}'"

        result.error = "LLM judge unavailable, using alias fallback"
        return result

    def _normalize_type(self, t: str) -> str:
        """Normalize a vulnerability type string using the alias table."""
        t = t.strip().lower().replace("-", " ").replace("_", " ")
        # Collapse multiple spaces
        t = re.sub(r"\s+", " ", t)
        if t in _TYPE_ALIAS:
            return _TYPE_ALIAS[t]
        for key, val in _TYPE_ALIAS.items():
            if key in t:
                # Only accept substring match if the alias key constitutes
                # a significant portion of the type string (>= 50%).
                # This prevents short keys like "flashloan" from matching
                # long descriptive strings like "Flashloan attack and smart
                # contract vulnerability" as an exact alias.
                if len(key) >= len(t) * 0.5:
                    return val
            elif t in key:
                # Type is a substring of the alias key — always accept
                # (e.g. "reentrancy" in "swc 107 reentrancy")
                return val
        # Return title-cased original
        return t.title()

    @staticmethod
    def _is_related_category(dt: str, gt: str) -> bool:
        """Check if two types belong to related categories."""
        related_groups: list[set[str]] = [
            {"Access-Control", "Initialization", "Rug-Pull", "Unprotected-Function"},
            {"Reentrancy", "Front-Running", "Sandwich-Attack"},
            {"Oracle-Manipulation", "Flash-Loan-Attack", "Not-Slippage-Protection"},
            {"Arithmetic", "Precision-Loss", "Incorrect-Calculation"},
            {"Logic-Flaw", "Incorrect-Calculation", "Incorrect-Reward-Calculation"},
            {"DOS-Attack", "Signature-Vulnerability"},
            {"Delegatecall-Vulnerability", "Storage-Collision"},
            {"Weak-Randomness", "Front-Running"},
            {"Bridge", "Signature-Vulnerability"},
            {"NFT-Vulnerability", "Encoding"},
            {"Permit-Vulnerability", "Signature-Vulnerability"},
            {"Self-Destruct", "Access-Control"},
        ]
        for group in related_groups:
            if dt in group and gt in group:
                return True
        return False

    def _heuristic_match_from_report(
        self,
        final_report: dict[str, Any],
        ground_truth_type: str,
        case_id: int,
    ) -> LLMJudgeResult:
        """Heuristic fallback: match ground truth against audit report text.

        KEY IMPROVEMENT over the existing vuln_type_detected parser:
        This checks **title** and **rationale** fields in findings,
        which the current parser completely ignores.

        Strategy:
        1. Collect all text from finding titles, rationales, descriptions, hypothesis
        2. Search for ground truth type aliases in the collected text
        3. Fall back to related-category matching
        """
        # Collect high-signal text from the report
        text_parts: list[str] = []

        # Highest signal: finding titles and blocking_findings rationales
        for key in ("candidate_findings", "finding_results"):
            for item in (final_report.get(key) or []):
                if isinstance(item, dict):
                    text_parts.append(str(item.get("title", "")))
                    text_parts.append(str(item.get("vuln_type", "")))
                    text_parts.append(str(item.get("description", ""))[:300])

        # blocking_findings (title + rationale)
        blocking = final_report.get("blocking_findings") or []
        for item in (blocking if isinstance(blocking, list) else []):
            if isinstance(item, dict):
                text_parts.append(str(item.get("title", "")))
                text_parts.append(str(item.get("rationale", "")))

        # active_finding
        active = final_report.get("active_finding")
        if isinstance(active, dict):
            text_parts.append(str(active.get("title", "")))
            text_parts.append(str(active.get("description", ""))[:300])
            text_parts.append(str(active.get("vuln_type", "")))

        # vuln_hypothesis
        text_parts.append(str(final_report.get("vuln_hypothesis", "")))

        combined = " ".join(text_parts).lower()

        # Normalize ground truth
        gt_norm = self._normalize_type(ground_truth_type)

        result = LLMJudgeResult(
            case_id=case_id,
            judge_model="heuristic_report",
            detected_type="(from report text)",
            ground_truth_type=ground_truth_type,
        )

        # 1. Direct alias lookup: for each alias key that maps to gt_norm,
        #    check if that key appears in the report text
        gt_canonical_lower = gt_norm.lower()
        for alias_key, canonical in _TYPE_ALIAS.items():
            if canonical.lower() == gt_canonical_lower:
                if alias_key in combined:
                    result.match = True
                    result.verdict = "semantic_match"
                    result.confidence = 0.78
                    result.reasoning = (
                        f"启发式匹配: 在审计报告的标题/理由中找到关键词 "
                        f"'{alias_key}'，匹配 ground truth '{ground_truth_type}'"
                    )
                    return result

        # 2. Broader keyword search: check if ground truth type appears directly
        gt_lower = ground_truth_type.lower().replace("-", " ").replace("_", " ")
        if gt_lower in combined or ground_truth_type.lower() in combined:
            result.match = True
            result.verdict = "semantic_match"
            result.confidence = 0.72
            result.reasoning = (
                f"启发式匹配: 在审计报告文本中直接找到 "
                f"'{ground_truth_type}' 关键词"
            )
            return result

        # 3. Try related-category check using keywords found in text
        # Extract any known vulnerability type keywords from the report
        found_canonical: set[str] = set()
        for alias_key, canonical in _TYPE_ALIAS.items():
            if alias_key in combined:
                found_canonical.add(canonical)

        if found_canonical:
            for fc in found_canonical:
                if self._is_related_category(fc, gt_norm):
                    result.match = True
                    result.verdict = "partial_match"
                    result.confidence = 0.55
                    result.reasoning = (
                        f"启发式匹配: 在报告中找到相关类别 '{fc}'，"
                        f"与 ground truth '{ground_truth_type}' 属于同一漏洞家族"
                    )
                    return result

        # 4. Check if sandbox found exploit evidence
        if final_report.get("sandbox_success") is True:
            result.match = True
            result.verdict = "partial_match"
            result.confidence = 0.50
            result.reasoning = (
                "沙箱执行成功（产生漏洞利用证据），"
                "但未能从报告文本中匹配具体漏洞类型"
            )
            return result

        # No match
        result.match = False
        result.verdict = "no_match"
        result.confidence = 0.65
        result.reasoning = (
            f"启发式匹配失败: 在审计报告中未找到与 "
            f"'{ground_truth_type}' 相关的关键词"
        )
        return result


# ---------------------------------------------------------------------------
# Module-level self-test
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("=" * 72)
    print("  LLMJudge Self-Test")
    print("=" * 72)

    judge = LLMJudge(use_fallback=True)

    test_cases = [
        ("Reentrancy", "Reentrancy", True),
        ("Access-Control", "tx.origin auth", True),
        ("Oracle-Manipulation", "Price Oracle Manipulation", True),
        ("Arithmetic", "Integer Overflow", True),
        ("Reentrancy", "Weak-Randomness", False),
        ("Logic-Flaw", "Incorrect-Calculation", True),   # related
        ("None", "None", True),
    ]

    for detected, gt, expected_match in test_cases:
        result = judge.judge(
            detected_type=detected,
            detection_analysis=f"Detected {detected} pattern in contract code.",
            ground_truth_type=gt,
            case_id=0,
        )
        status = "[PASS]" if result.match == expected_match else "[FAIL]"
        print(f"  {status} detected='{detected}' gt='{gt}' → "
              f"match={result.match} verdict={result.verdict} conf={result.confidence:.2f}")
        if result.error:
            print(f"     (fallback: {result.error})")
        if result.reasoning:
            print(f"     reason: {result.reasoning[:120]}")

    # ── judge_audit_report self-test ─────────────────────────────────
    print("\n  --- judge_audit_report (heuristic fallback) ---")
    mock_report = {
        "vuln_hypothesis": "CEI violation in withdraw() allows reentrancy.",
        "candidate_findings": [
            {"title": "Reentrancy in withdraw", "severity": "high", "vuln_type": "reentrancy"}
        ],
        "finding_results": [
            {"title": "CEI Reentrancy", "severity": "high", "verification_status": "verified", "vuln_type": "Reentrancy"}
        ],
        "blocking_findings": [
            {"title": "Reentrancy in EtherStore withdraw function", "rationale": "reentrancy", "severity": "high"}
        ],
        "sandbox_success": True,
    }
    rt = judge.judge_audit_report(mock_report, "Reentrancy", case_id=999)
    verdict_ok = rt.match and rt.verdict in ("exact_match", "semantic_match")
    print(f"  {'[PASS]' if verdict_ok else '[FAIL]'} Reentrancy report vs Reentrancy GT -> "
          f"match={rt.match} verdict={rt.verdict} conf={rt.confidence:.2f}")

    rt2 = judge.judge_audit_report(mock_report, "Access-Control", case_id=999)
    # Should NOT match: report is about reentrancy, GT is Access-Control
    # (Heuristic fallback may give low-confidence partial due to sandbox success)
    ok2 = rt2.verdict in ("no_match", "partial_match")
    print(f"  {'[PASS]' if ok2 else '[FAIL]'} Reentrancy report vs Access-Control GT -> "
          f"match={rt2.match} verdict={rt2.verdict} conf={rt2.confidence:.2f}")

    rt3 = judge.judge_audit_report({}, "None", case_id=999)
    print(f"  {'[PASS]' if rt3.match else '[FAIL]'} Empty report vs None GT -> "
          f"match={rt3.match} verdict={rt3.verdict}")

    rt4 = judge.judge_audit_report({}, "Reentrancy", case_id=999)
    print(f"  {'[PASS]' if not rt4.match else '[FAIL]'} Empty report vs Reentrancy GT -> "
          f"match={rt4.match} verdict={rt4.verdict}")
