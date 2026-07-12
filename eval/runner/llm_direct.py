"""
Direct LLM API caller for cross-model evaluation.

Bypasses the AutoAudit backend to call LLM provider APIs directly,
enabling true apples-to-apples comparison across different models.

Supported providers:
    - OpenAI-compatible API (DeepSeek, Kimi, GLM, Qwen, etc.)
    - Anthropic (Claude models) — via Messages API
    - Google (Gemini models) — via generateContent API
"""

from __future__ import annotations

import json
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_EVAL_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_EVAL_DIR))

from eval.metrics.cross_model import ModelConfig, _estimate_tokens


# ============================================================================
# Direct LLM result (mirrors AuditResult for compatibility)
# ============================================================================

@dataclass
class DirectAuditResult:
    """Result from a direct LLM API call, compatible with AuditResult interface."""

    contract_id: str
    model_id: str = ""
    provider: str = ""
    status: str = "unknown"
    mode: str = "direct"
    final_report: dict[str, Any] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    error: str = ""
    latency_s: float = 0.0
    raw_response: dict[str, Any] = field(default_factory=dict)
    tokens_in: int = 0
    tokens_out: int = 0

    @property
    def success(self) -> bool:
        return self.status == "succeeded"

    @property
    def sandbox_ran(self) -> bool:
        return False

    @property
    def sandbox_passed(self) -> bool:
        return False

    @property
    def vuln_type_detected(self) -> list[str]:
        """Extract detected vulnerability types from LLM response.

        Priority order:
        1. Top-level ``vuln_type`` field
        2. ``vulnerabilities`` / ``finding_results`` / ``candidate_findings`` arrays
           (each item's ``vuln_type`` field)
        3. Keyword matching against summary / hypothesis / vulnerability descriptions
        """
        report = self.final_report

        # 1. Try structured vuln_type label from LLM output
        vuln_type_raw = str(report.get("vuln_type", "")).strip()
        if vuln_type_raw and vuln_type_raw.lower() != "unknown":
            label = re.sub(r'^SWC-\d+-?', '', vuln_type_raw, flags=re.IGNORECASE)
            label = label.strip().replace(" ", "_").replace("-", "_").lower()
            if label and len(label) < 50:
                return [label]

        # 2. Collect vuln_type from vulnerabilities / finding_results / candidate_findings
        types: list[str] = []
        seen: set[str] = set()
        for arr_key in ("vulnerabilities", "finding_results", "candidate_findings",
                        "code_review_results"):
            for f in report.get(arr_key, []) or []:
                if not isinstance(f, dict):
                    continue
                ft = str(f.get("vuln_type", "")).strip()
                if not ft or ft.lower() == "unknown":
                    continue
                label = ft.lower().replace(" ", "_").replace("-", "_").replace("/", "_")
                if label and label not in seen:
                    types.append(label)
                    seen.add(label)

        if types:
            return types

        # 3. Keyword matching on analysis / summary / hypothesis / vulnerability descriptions
        analysis = str(report.get("analysis", ""))
        analysis_summary = str(report.get("analysis_summary", ""))
        vuln_hypothesis = str(report.get("vuln_hypothesis", ""))
        # Also scrape description fields from vulnerability items
        desc_parts: list[str] = []
        for arr_key in ("vulnerabilities", "finding_results", "candidate_findings"):
            for f in report.get(arr_key, []) or []:
                if isinstance(f, dict):
                    desc_parts.append(str(f.get("description", "")))
                    desc_parts.append(str(f.get("suggested_fix", "")))
        combined = (
            analysis + " " + analysis_summary + " " + vuln_hypothesis + " " +
            " ".join(desc_parts)
        ).lower()

        keyword_map = {
            "reentrancy": ["reentrancy", "reentrant", "re-entrancy"],
            "flashloan": ["flashloan", "flash loan", "flash-loan"],
            "oracle_manipulation": ["oracle manip", "price manip", "price oracle"],
            "access_control": ["access control", "onlyowner", "permission"],
            "arithmetic": ["overflow", "underflow", "integer over", "unchecked arith"],
            "delegatecall": ["delegatecall", "delegate call"],
            "weak_randomness": ["random", "block.timestamp", "blockhash"],
            "selfdestruct": ["selfdestruct", "self destruct", "suicide"],
            "tx_origin_auth": ["tx.origin"],
            "denial_of_service": ["denial of service", "dos"],
            "front_running": ["front.run", "sandwich"],
            "time_manipulation": ["time manip", "timestamp depend"],
            "unchecked_low_level_calls": ["unchecked.*call", "low.level.call", "call.value"],
            "short_addresses": ["short address"],
        }
        for vuln_type, keywords in keyword_map.items():
            for kw in keywords:
                if re.search(kw, combined, re.IGNORECASE):
                    if vuln_type not in seen:
                        types.append(vuln_type)
                        seen.add(vuln_type)
                    break

        return types or ["unknown"]

    @property
    def risk_level(self) -> str:
        report = self.final_report
        raw = str(report.get("severity", report.get("risk_level", ""))).lower()
        if raw in ("critical", "high", "medium", "low"):
            return raw
        text = json.dumps(report).lower()
        if "critical" in text:
            return "critical"
        if any(w in text for w in ("reentrancy", "oracle", "flashloan", "exploit", "high")):
            return "high"
        if any(w in text for w in ("suspicious", "warning", "medium")):
            return "medium"
        return "low"

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "model_id": self.model_id,
            "status": self.status,
            "mode": self.mode,
            "final_report": self.final_report,
            "error": self.error,
            "latency_s": self.latency_s,
            "risk_level": self.risk_level,
            "vuln_type_detected": self.vuln_type_detected,
            "tokens_in": self.tokens_in,
            "tokens_out": self.tokens_out,
        }


# ============================================================================
# Audit prompt template
# ============================================================================

AUDIT_SYSTEM_PROMPT = """You are an expert smart contract security auditor. Analyze the provided Solidity contract for vulnerabilities.

For each vulnerability found, specify:
1. The vulnerability type (e.g. reentrancy, access_control, arithmetic, delegatecall, weak_randomness, oracle_manipulation, flashloan, selfdestruct, denial_of_service, front_running, time_manipulation, unchecked_low_level_calls, short_addresses, tx_origin_auth)
2. The severity level (critical, high, medium, or low)
3. The relevant line numbers
4. A brief description of the issue
5. A suggested fix

If the contract appears safe, explicitly state that no vulnerabilities were found.

Respond in JSON format:
{
  "vulnerabilities": [
    {
      "vuln_type": "reentrancy",
      "severity": "high",
      "line_start": 15,
      "line_end": 20,
      "description": "...",
      "suggested_fix": "..."
    }
  ],
  "risk_level": "high",
  "analysis_summary": "..."
}"""


def build_audit_prompt(source_code: str, solidity_version: str = "") -> str:
    """Build the audit prompt for a single contract."""
    parts = [
        "Please audit the following Solidity smart contract for security vulnerabilities.",
    ]
    if solidity_version:
        parts.append(f"\nSolidity version: {solidity_version}")
    parts.append(f"\n```solidity\n{source_code}\n```")
    parts.append("\nProvide your analysis in JSON format as specified.")
    return "\n".join(parts)


# ============================================================================
# Direct LLM callers per provider
# ============================================================================

def _call_openai_compatible(
    model_cfg: ModelConfig,
    system_prompt: str,
    user_message: str,
    api_key: str,
) -> tuple[str, int, int]:
    """Call any OpenAI-compatible API (DeepSeek, Kimi, GLM, Qwen, etc.)."""
    base_url = model_cfg.provider_base_url or "https://api.deepseek.com/v1"
    url = f"{base_url.rstrip('/')}/chat/completions"

    body = {
        "model": model_cfg.model_id,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_message},
        ],
        "temperature": model_cfg.temperature,
        "max_tokens": model_cfg.max_tokens,
    }
    data = json.dumps(body).encode("utf-8")

    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Authorization", f"Bearer {api_key}")
    req.add_header("Content-Type", "application/json")

    with urllib.request.urlopen(req, timeout=model_cfg.timeout_s) as r:
        raw = json.loads(r.read())

    content = raw["choices"][0]["message"]["content"]
    tokens_in = raw.get("usage", {}).get("prompt_tokens", _estimate_tokens(user_message))
    tokens_out = raw.get("usage", {}).get("completion_tokens", _estimate_tokens(content))

    return content, tokens_in, tokens_out


def _call_anthropic(
    model_cfg: ModelConfig,
    system_prompt: str,
    user_message: str,
    api_key: str,
) -> tuple[str, int, int]:
    """Call Anthropic Messages API for Claude models."""
    url = "https://api.anthropic.com/v1/messages"

    body = {
        "model": model_cfg.model_id,
        "max_tokens": model_cfg.max_tokens,
        "temperature": model_cfg.temperature,
        "system": system_prompt,
        "messages": [
            {"role": "user", "content": user_message},
        ],
    }
    data = json.dumps(body).encode("utf-8")

    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("x-api-key", api_key)
    req.add_header("anthropic-version", "2023-06-01")
    req.add_header("Content-Type", "application/json")

    with urllib.request.urlopen(req, timeout=model_cfg.timeout_s) as r:
        raw = json.loads(r.read())

    content = raw["content"][0]["text"]
    tokens_in = raw.get("usage", {}).get("input_tokens", _estimate_tokens(user_message))
    tokens_out = raw.get("usage", {}).get("output_tokens", _estimate_tokens(content))

    return content, tokens_in, tokens_out


def _call_google(
    model_cfg: ModelConfig,
    system_prompt: str,
    user_message: str,
    api_key: str,
) -> tuple[str, int, int]:
    """Call Google Gemini API."""
    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{model_cfg.model_id}:generateContent?key={api_key}"
    )

    combined = f"{system_prompt}\n\n{user_message}"
    body = {
        "contents": [{"parts": [{"text": combined}]}],
        "generationConfig": {
            "temperature": model_cfg.temperature,
            "maxOutputTokens": model_cfg.max_tokens,
        },
    }
    data = json.dumps(body).encode("utf-8")

    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")

    with urllib.request.urlopen(req, timeout=model_cfg.timeout_s) as r:
        raw = json.loads(r.read())

    content = raw["candidates"][0]["content"]["parts"][0]["text"]
    tokens_in = _estimate_tokens(combined)
    tokens_out = _estimate_tokens(content)

    return content, tokens_in, tokens_out


# ============================================================================
# JSON extraction
# ============================================================================

def _extract_json(text: str) -> dict:
    """Extract JSON from LLM response, handling markdown fences and truncation."""
    # Try direct parse
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError):
        pass

    # Try markdown code fences
    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)```", text)
    if fence_match:
        try:
            return json.loads(fence_match.group(1))
        except (json.JSONDecodeError, ValueError):
            pass

    # Try to find JSON object boundaries
    for start, end in [("{", "}"), ("[", "]")]:
        start_idx = text.find(start)
        if start_idx < 0:
            continue
        depth = 0
        end_idx = start_idx
        for i, ch in enumerate(text[start_idx:], start_idx):
            if ch == start:
                depth += 1
            elif ch == end:
                depth -= 1
                if depth == 0:
                    end_idx = i + 1
                    break
        if end_idx > start_idx:
            try:
                return json.loads(text[start_idx:end_idx])
            except (json.JSONDecodeError, ValueError):
                continue

    # Fallback: return empty dict
    return {}


# ============================================================================
# Main direct audit function
# ============================================================================

def _resolve_api_key(model_cfg: ModelConfig) -> str:
    """Resolve API key from environment or config."""
    import os

    env_map = {
        "anthropic": ["ANTHROPIC_API_KEY", "CLAUDE_API_KEY"],
        "openai": ["OPENAI_API_KEY"],
        "deepseek": ["DEEPSEEK_API_KEY", "AUTOAUDIT_DEFAULT_DEEPSEEK_API_KEY"],
        "google": ["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        "kimi": ["KIMI_API_KEY", "MOONSHOT_API_KEY", "SILICONFLOW_API_KEY"],
        "glm": ["GLM_API_KEY", "ZHIPU_API_KEY", "SILICONFLOW_API_KEY"],
        "qwen": ["QWEN_API_KEY", "DASHSCOPE_API_KEY", "SILICONFLOW_API_KEY"],
        "siliconflow": ["SILICONFLOW_API_KEY"],
    }

    candidates = env_map.get(model_cfg.provider, [])
    # Always check a generic key and SiliconFlow key as fallback
    candidates.append("SILICONFLOW_API_KEY")
    candidates.append("AUTOAUDIT_LLM_API_KEY")

    for name in candidates:
        value = os.environ.get(name, "").strip()
        if value:
            return value

    if model_cfg.api_key_env:
        value = os.environ.get(model_cfg.api_key_env, "").strip()
        if value:
            return value

    raise RuntimeError(
        f"No API key found for provider '{model_cfg.provider}' "
        f"(model: {model_cfg.model_id}). "
        f"Set one of: {', '.join(candidates)}"
    )


def direct_audit_one(
    source_code: str,
    contract_id: str,
    model_cfg: ModelConfig,
    solidity_version: str = "",
) -> DirectAuditResult:
    """Run a single direct LLM audit on a contract.

    Calls the LLM provider API directly (bypassing AutoAudit backend)
    and returns a structured result compatible with the eval pipeline.
    """
    result = DirectAuditResult(
        contract_id=contract_id,
        model_id=model_cfg.model_id,
        provider=model_cfg.provider,
    )

    if not source_code.strip():
        result.status = "skipped"
        result.error = "empty source code"
        return result

    try:
        api_key = _resolve_api_key(model_cfg)
    except RuntimeError as e:
        result.status = "error"
        result.error = str(e)
        return result

    user_message = build_audit_prompt(source_code, solidity_version)

    t_start = time.perf_counter()

    try:
        if model_cfg.provider == "anthropic":
            content, tokens_in, tokens_out = _call_anthropic(
                model_cfg, AUDIT_SYSTEM_PROMPT, user_message, api_key
            )
        elif model_cfg.provider == "google":
            content, tokens_in, tokens_out = _call_google(
                model_cfg, AUDIT_SYSTEM_PROMPT, user_message, api_key
            )
        else:
            # Default: OpenAI-compatible (DeepSeek, Kimi, GLM, Qwen, etc.)
            content, tokens_in, tokens_out = _call_openai_compatible(
                model_cfg, AUDIT_SYSTEM_PROMPT, user_message, api_key
            )

        result.status = "succeeded"
        result.tokens_in = tokens_in
        result.tokens_out = tokens_out
        result.latency_s = time.perf_counter() - t_start

        parsed = _extract_json(content)
        result.final_report = parsed if parsed else {
            "raw_response": content,
            "analysis": content[:1000],
        }

    except urllib.error.HTTPError as e:
        result.status = "error"
        try:
            detail = e.read().decode()[:500]
        except Exception:
            detail = str(e)
        result.error = f"HTTP {e.code}: {detail}"
        result.latency_s = time.perf_counter() - t_start

    except Exception as exc:
        result.status = "error"
        result.error = f"{exc.__class__.__name__}: {exc}"
        result.latency_s = time.perf_counter() - t_start

    return result


def direct_audit_batch(
    contracts: list[Any],  # list[ContractGroundTruth]
    model_cfg: ModelConfig,
    concurrency: int = 2,
) -> list[DirectAuditResult]:
    """Run direct audits on a batch of contracts for a single model."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    results: dict[str, DirectAuditResult] = {}
    total = len(contracts)

    def _audit(gt):
        return direct_audit_one(
            gt.source_code,
            gt.contract_id,
            model_cfg,
            gt.solidity_version,
        )

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        future_to_id = {pool.submit(_audit, gt): gt.contract_id for gt in contracts}
        done = 0
        for future in as_completed(future_to_id):
            cid = future_to_id[future]
            try:
                res = future.result()
            except Exception as exc:
                res = DirectAuditResult(
                    contract_id=cid,
                    model_id=model_cfg.model_id,
                    status="error",
                    error=str(exc),
                )
            results[cid] = res
            done += 1
            print(f"  [{done}/{total}] {cid} -> {res.status} "
                  f"({res.latency_s:.1f}s)" + (
                  f" [!] {res.error[:120]}" if res.error else ""))

    return [results[gt.contract_id] for gt in contracts]
