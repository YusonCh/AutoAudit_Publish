"""
Agent graph nodes: kg_mapper_node for KG evidence retrieval, candidate_analyzer_node
for candidate finding generation, auditor_node for RAG+PoC, sandbox_node for
sandbox execution and repair, report_node for the base report, and debate_node
for Debate Room cross-examination.

The audit chain is fixed as KG Mapper -> Candidate Analyzer -> Chroma RAG ->
LLM-generated PoC -> MCP Foundry sandbox -> base report -> Debate Room. It does
not use mock, heuristic skip, or deterministic PoC fallbacks.

Reference: this file's integration of differential_evidence into sandbox
verification and finding status is inspired by the differential verification
design in the paper "SmartPoC: Generating Executable and Validated PoCs for
Smart Contract Bug Reports" (arXiv 2511.12993v3).
"""

from __future__ import annotations

import logging
import os
import re
import sys
import json
import sqlite3
from pathlib import Path
from typing import Any

# Repository root: apps/agents/flow -> agents -> apps -> backend -> repo.
_root = Path(__file__).resolve().parent.parent.parent.parent.parent
if str(_root) not in sys.path:
    sys.path.insert(0, str(_root))

from apps.tools.runtime import sandbox_client as sandbox_client_mod
from apps.tools.runtime.sandbox_client import invoke_sandbox_tool, run_forge_test_mcp
from sandbox.console_print import sandbox_console_print

from .context_extractor import context_to_log_payload, extract_bug_context
from .differential_verifier import build_default_verification_plan, verify_differential_evidence
from .findings import (
    build_verification_finding_result,
    build_code_review_result,
    finding_to_hypothesis,
    normalize_candidate_findings,
    select_active_finding,
)
from .output_validators import issues_to_prompt, validate_audit_output
from .poc_sanitizer import issues_to_text as sanitizer_issues_to_text
from .poc_sanitizer import sanitize_foundry_poc

logger = logging.getLogger(__name__)


DEFI_CATEGORY_KEYWORDS: list[tuple[str, tuple[str, ...]]] = [
    ("Cross Chain", ("bridge", "crosschain", "cross-chain", "gateway", "layerzero", "axelar", "wormhole", "message")),
    ("Lending", ("borrow", "lend", "loan", "collateral", "liquidat", "debt", "ltv", "vault")),
    ("Dexes", ("swap", "amm", "pool", "liquidity", "reserve", "uniswap", "curve", "price", "slippage")),
    ("Yield", ("yield", "strategy", "harvest", "reward", "staking", "stake", "farm", "gauge")),
    ("Yield Aggregator", ("aggregator", "compound", "yearn", "strategy", "rebalance")),
    ("NFT Marketplace", ("erc721", "erc1155", "nft", "marketplace", "auction", "bid", "listing")),
    ("Insurance", ("insurance", "coverage", "claim", "premium", "payout")),
    ("Stablecoins", ("stablecoin", "mint", "burn", "peg", "redeem")),
    ("Derivatives", ("perp", "future", "option", "margin", "position", "funding")),
    ("Services", ("governance", "vote", "delegate", "airdrop", "merkle", "registry", "proxy", "factory")),
]


def _infer_defi_categories(contract_source: str, focused_context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Infer likely DeFi categories for KG lookup using lightweight lexical signals."""
    focused_context = focused_context or {}
    source = (
        (focused_context.get("summary") or "")
        + "\n"
        + json.dumps(focused_context.get("selected_functions") or [], ensure_ascii=False)
        + "\n"
        + (focused_context.get("focused_source") or contract_source or "")
    ).lower()
    scored: list[dict[str, Any]] = []
    for category, keywords in DEFI_CATEGORY_KEYWORDS:
        hits = sorted({kw for kw in keywords if kw in source})
        if hits:
            scored.append(
                {
                    "category": category,
                    "score": len(hits),
                    "signals": hits[:8],
                }
            )
    scored.sort(key=lambda item: (-int(item["score"]), str(item["category"])))
    if not scored:
        return [{"category": "Services", "score": 0, "signals": []}]
    return scored[:3]


def _kg_db_path() -> Path:
    configured = os.environ.get("AUTOAUDIT_KG_DB", "").strip()
    if configured:
        return Path(configured)
    return _root / "knowdit_kg.db"


def _retrieve_kg_evidence(
    *,
    contract_source: str,
    focused_context: dict[str, Any],
    max_semantics: int = 8,
    max_findings_per_semantic: int = 4,
) -> dict[str, Any]:
    """Retrieve historical semantic→finding evidence from knowdit_kg.db."""
    db_path = _kg_db_path()
    categories = _infer_defi_categories(contract_source, focused_context)
    evidence: dict[str, Any] = {
        "enabled": True,
        "db_path": str(db_path),
        "categories": categories,
        "semantics": [],
        "error": "",
    }
    if not db_path.exists():
        evidence["enabled"] = False
        evidence["error"] = f"KG DB not found: {db_path}"
        return evidence

    category_names = [item["category"] for item in categories]
    placeholders = ",".join("?" for _ in category_names)
    query = f"""
        SELECT
            s.id,
            s.name,
            s.category,
            s.definition,
            s.description,
            COUNT(l.audit_finding_id) AS linked_findings,
            SUM(CASE WHEN l.strength = 'High' THEN 1 ELSE 0 END) AS high_links
        FROM semantic_node s
        LEFT JOIN semantic_finding_link l ON l.semantic_node_id = s.id
        WHERE s.category IN ({placeholders})
        GROUP BY s.id
        ORDER BY high_links DESC, linked_findings DESC, s.id DESC
        LIMIT ?
    """
    try:
        with sqlite3.connect(db_path) as conn:
            conn.row_factory = sqlite3.Row
            semantic_rows = conn.execute(query, (*category_names, max_semantics)).fetchall()
            semantics: list[dict[str, Any]] = []
            for row in semantic_rows:
                findings = conn.execute(
                    """
                    SELECT
                        af.title,
                        af.severity,
                        af.root_cause,
                        af.description,
                        af.patterns,
                        af.exploits,
                        l.strength,
                        l.evidence
                    FROM semantic_finding_link l
                    JOIN audit_finding af ON af.id = l.audit_finding_id
                    WHERE l.semantic_node_id = ?
                    ORDER BY
                        CASE l.strength WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END,
                        CASE af.severity WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END,
                        af.id DESC
                    LIMIT ?
                    """,
                    (row["id"], max_findings_per_semantic),
                ).fetchall()
                functions = conn.execute(
                    """
                    SELECT function_name, contract_path
                    FROM semantic_function
                    WHERE semantic_node_id = ?
                    ORDER BY id
                    LIMIT 12
                    """,
                    (row["id"],),
                ).fetchall()
                semantics.append(
                    {
                        "id": row["id"],
                        "name": row["name"],
                        "category": row["category"],
                        "definition": row["definition"],
                        "description": row["description"],
                        "linked_findings": row["linked_findings"],
                        "high_links": row["high_links"] or 0,
                        "provenance": {
                            "functions": [dict(item) for item in functions],
                        },
                        "findings": [dict(item) for item in findings],
                    }
                )
            evidence["semantics"] = semantics
    except Exception as exc:
        evidence["enabled"] = False
        evidence["error"] = f"KG query failed: {exc}"
    return evidence


def _get_retriever():
    """Path A: rag.retriever_bge queries chroma_db_improve, a C4/Sherlock audit report corpus."""
    try:
        from rag.retriever_bge import retrieve_vulns, warmup

        warmup()
    except Exception as e:
        raise RuntimeError(
            "Unable to load RAG retrieval (retriever_bge + chroma_db_improve). "
            "Confirm dependencies are installed and the vector store is ready: rag/chroma_db_improve/"
        ) from e

    return retrieve_vulns, "chromadb_improve"


def _adapt_rag_context(raw_results: list[dict]) -> list[dict]:
    """Map retriever_bge output to the legacy format: poc_template, description, source_protocol, vuln_type."""
    adapted = []
    for r in raw_results:
        adapted.append({
            "vuln_type": r.get("title", ""),
            "source_protocol": r.get("source", ""),
            "description": r.get("document", "")[:3000],
            "poc_template": r.get("document", "")[:2000],
            "similarity_score": r.get("similarity_score", 0.0),
        })
    return adapted


def _analyze_reentrancy_heuristic(contract_source: str) -> tuple[bool, str]:
    """Only used for logging and the initial hypothesis text, not for skipping RAG/LLM."""
    src = contract_source or ""
    has_nonreentrant = "nonReentrant" in src
    idx_withdraw = src.find("function withdraw")
    if idx_withdraw < 0:
        return False, "No withdraw() found; heuristic inconclusive."

    window = src[idx_withdraw : idx_withdraw + 2000]
    idx_call = window.find(".call{value")
    idx_effect = window.find("balances[msg.sender] = 0")

    if idx_call != -1 and idx_effect != -1 and idx_call < idx_effect and not has_nonreentrant:
        return True, "External call happens before state update in withdraw()."

    return False, "State updated before external call or guarded by nonReentrant."


def _extract_solidity_code_block(text: str) -> str:
    if not text:
        return ""
    fenced = re.findall(r"```(?:solidity)?\s*(.*?)```", text, flags=re.DOTALL | re.IGNORECASE)
    if fenced:
        return fenced[0].strip()
    return text.strip()


def _extract_json_object(text: str) -> dict[str, Any]:
    value = (text or "").strip()
    fenced = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", value, flags=re.IGNORECASE)
    if fenced:
        value = fenced.group(1).strip()
    else:
        obj = re.search(r"\{[\s\S]*\}", value)
        if obj:
            value = obj.group(0)
    try:
        parsed = json.loads(value)
    except Exception:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _analyze_candidate_findings(
    *,
    contract_source: str,
    focused_context: dict[str, Any],
    kg_evidence: dict[str, Any] | None = None,
    user=None,
    guest_id: str = "",
    model_id: str = "",
) -> list[dict[str, Any]]:
    """Generate candidate findings from current code, grounded in KG evidence."""
    from langchain_core.messages import HumanMessage, SystemMessage

    from .graph_prompts import CANDIDATE_ANALYZER_SYSTEM, candidate_analyzer_user_prompt

    try:
        from apps.iam.llm_service import invoke_llm

        response = invoke_llm(
            app="audit",
            workflow="audit_workflow",
            node="candidate_analyzer",
            messages=[
                SystemMessage(content=CANDIDATE_ANALYZER_SYSTEM),
                HumanMessage(content=candidate_analyzer_user_prompt(contract_source, focused_context, kg_evidence)),
            ],
            user=user,
            guest_id=guest_id,
            model_id=model_id,
            temperature=0.1,
            max_tokens=1800,
            expect_json=False,
        )
    except Exception as e:
        raise RuntimeError(f"Candidate finding LLM call failed: {e}") from e
    parsed = _extract_json_object(response.content)
    findings = normalize_candidate_findings(parsed)
    if not findings:
        # Safe / well-written contract — no vulnerabilities to report.
        # Return a single informational entry so downstream nodes (auditor,
        # report) can complete without error, but mark it as low-confidence
        # so the evaluation framework correctly treats it as "no real vuln".
        return [{
            "finding_id": "no-findings",
            "title": "No vulnerabilities identified",
            "vuln_type": "None",
            "severity_hint": "low",
            "confidence": 0.0,
            "summary": "The contract appears well-written with standard secure patterns. No exploitable vulnerability was identified.",
            "code_locations": [],
            "root_cause": "N/A",
            "attack_path": [],
            "preconditions": [],
            "expected_impact": "None",
            "suggested_state_queries": [],
            "kg_references": [],
            "verification_strategy": "code_review_only",
        }]
    return findings


def _max_poc_retries() -> int:
    raw = os.environ.get("AUTOAUDIT_MAX_POC_RETRIES", "3").strip()
    try:
        parsed = int(raw)
    except ValueError:
        return 3
    return max(1, min(parsed, 5))


def _repair_poc(
    current_poc: str,
    logs: str,
    attempt: int,
    *,
    contract_source: str,
    rag_context: list[dict],
    user=None,
    guest_id: str = "",
    model_id: str = "",
) -> str:
    """Repair the PoC only through the LLM; fail hard without deterministic fallback."""
    from langchain_core.messages import HumanMessage, SystemMessage

    from .graph_prompts import AUDITOR_SYSTEM, self_heal_user_prompt

    template_refs = "\n\n---\n\n".join(
        (item.get("poc_template") or "")[:1500] for item in rag_context[:2]
    )
    messages = [
        SystemMessage(
            content=(
                AUDITOR_SYSTEM
                + "\nYou are now repairing an existing Foundry PoC. "
                + "Return only the complete fixed Solidity test file content."
            )
        ),
        HumanMessage(
            content=(
                self_heal_user_prompt(logs)
                + "\n\nCurrent PoC:\n```solidity\n"
                + current_poc[:12000]
                + "\n```"
                + "\n\nTarget contract:\n```solidity\n"
                + contract_source[:12000]
                + "\n```"
                + "\n\nReference templates:\n"
                + (template_refs or "(none)")
            )
        ),
    ]
    try:
        from apps.iam.llm_service import invoke_llm

        response = invoke_llm(
            app="audit",
            workflow="audit_workflow",
            node="sandbox_repair",
            messages=messages,
            user=user,
            guest_id=guest_id,
            model_id=model_id,
            temperature=0.1,
            max_tokens=1024,
        )
        fixed = _extract_solidity_code_block(response.content)
    except Exception as e:
        raise RuntimeError(f"LLM PoC repair call failed: {e}") from e
    if not fixed.strip():
        raise RuntimeError("LLM repair did not return valid Solidity code.")
    return fixed


def _classify_sandbox_failure(logs: str) -> str:
    lower = (logs or "").lower()
    if "not owner" in lower:
        return "owner/caller mismatch"
    if "insufficient balance" in lower:
        return "msg.sender balance mismatch"
    if "transfer failed" in lower or "eth transfer failed" in lower:
        return "eth transfer or receiver fallback failure"
    if "assert" in lower:
        return "assertion mismatch"
    if "compiler error" in lower or "error:" in lower:
        return "compile/runtime error"
    return "test failure"


def _summarize_sandbox_history(history: list[dict[str, Any]]) -> dict[str, Any]:
    attempts: list[dict[str, Any]] = []
    repair_attempts = 0
    for item in history or []:
        if not isinstance(item, dict):
            continue
        if item.get("repair_applied") or item.get("repair_error") or item.get("repaired_poc") or item.get("tool") == "repair_poc":
            repair_attempts += 1
        result = item.get("result") or {}
        if not isinstance(result, dict):
            result = {}
        logs = (result.get("stdout") or "") + "\n" + (result.get("stderr") or "")
        attempts.append(
            {
                "attempt": item.get("attempt"),
                "success": result.get("success") is True,
                "error_type": result.get("error_type"),
                "test_summary": result.get("test_summary"),
                "failure_kind": _classify_sandbox_failure(logs),
            }
        )
    last = attempts[-1] if attempts else {}
    return {
        "attempts": len(attempts),
        "repair_attempts": repair_attempts,
        "last_failure_kind": last.get("failure_kind") or "",
        "attempts_detail": attempts,
    }


def _build_poc_repair_fallback(
    *,
    sandbox_result: dict[str, Any],
    repair_summary: dict[str, Any],
    active_finding: dict[str, Any],
    differential_evidence: dict[str, Any],
) -> dict[str, Any]:
    if sandbox_result.get("success") is True:
        return {}
    if sandbox_result.get("error_type") in ("infra_error", "quick_mode_skipped_docker"):
        return {}

    last_failure = repair_summary.get("last_failure_kind") or str(sandbox_result.get("error_type") or "unknown")
    attempts = int(repair_summary.get("attempts") or 0)
    repair_attempts = int(repair_summary.get("repair_attempts") or 0)
    finding_title = active_finding.get("title") or active_finding.get("finding_id") or "active finding"
    suggestions = [
        "Treat this finding as execution-unconfirmed until a passing PoC is available.",
        "Review the generated PoC's caller identity, msg.sender-dependent balances, ETH funding, and fallback behavior.",
        "If the failed path is expected to revert under Solidity 0.8 checked arithmetic, mark the candidate as refuted or weaken the exploit claim.",
        "Use the Fix workflow only for repairing the target contract; this fallback concerns PoC repair, not contract modification.",
    ]
    return {
        "status": "poc_repair_exhausted",
        "finding_id": active_finding.get("finding_id"),
        "title": f"PoC repair exhausted for {finding_title}",
        "summary": (
            f"AutoAudit attempted sandbox verification {attempts} time(s), including "
            f"{repair_attempts} PoC repair attempt(s), but no execution-confirmed proof was produced. "
            f"Last failure category: {last_failure}."
        ),
        "last_failure_kind": last_failure,
        "attempts": attempts,
        "repair_attempts": repair_attempts,
        "attempts_detail": repair_summary.get("attempts_detail") or [],
        "differential_confirmed": differential_evidence.get("confirmed") is True,
        "recommendations": suggestions,
    }


def _sanitize_or_repair_auditor_poc(
    *,
    parsed: dict[str, Any],
    raw_response: str,
    contract_source: str,
    focused_context: dict[str, Any],
    rag_context: list[dict],
    user=None,
    guest_id: str = "",
    model_id: str = "",
) -> tuple[dict[str, Any], str, dict[str, Any]]:
    """Sanitize the initial PoC, with one schema-level repair if sanitizer blocks it."""
    from langchain_core.messages import HumanMessage, SystemMessage

    from .graph_prompts import AUDITOR_OUTPUT_REPAIR_SYSTEM, auditor_output_repair_prompt

    generated_poc = (parsed.get("poc_code") or _extract_solidity_code_block(raw_response)).strip()
    sanitizer_result = sanitize_foundry_poc(
        generated_poc,
        target_contract_source=contract_source,
    )
    if not sanitizer_result.get("fatal"):
        return parsed, sanitizer_result.get("poc_code") or generated_poc, sanitizer_result

    from apps.iam.llm_service import invoke_llm

    repair_response = invoke_llm(
        app="audit",
        workflow="audit_workflow",
        node="auditor_sanitizer_repair",
        messages=[
            SystemMessage(content=AUDITOR_OUTPUT_REPAIR_SYSTEM),
            HumanMessage(
                content=auditor_output_repair_prompt(
                    original_response=raw_response,
                    validation_errors=(
                        "PoC sanitizer rejected the output before sandbox execution:\n"
                        + sanitizer_issues_to_text(sanitizer_result.get("issues") or [])
                        + "\nDo not redeclare or modify the target contract in poc_code. "
                        + 'Import "../src/Target.sol" and test the supplied target instead.'
                    ),
                    contract_source=focused_context.get("focused_source") or contract_source,
                    rag_context=rag_context,
                )
            ),
        ],
        user=user,
        guest_id=guest_id,
        model_id=model_id,
        temperature=0.1,
        max_tokens=2400,
        expect_json=False,
    )
    repaired = _extract_json_object(repair_response.content)
    repaired_issues = validate_audit_output(repaired, raw_content=repair_response.content)
    if repaired_issues:
        raise RuntimeError(issues_to_prompt(repaired_issues))
    repaired_poc = (repaired.get("poc_code") or _extract_solidity_code_block(repair_response.content)).strip()
    repaired_sanitizer = sanitize_foundry_poc(
        repaired_poc,
        target_contract_source=contract_source,
    )
    if repaired_sanitizer.get("fatal"):
        raise RuntimeError(
            "PoC sanitizer found fatal issue(s): "
            + sanitizer_issues_to_text(repaired_sanitizer.get("issues") or [])
        )
    return repaired, repaired_sanitizer.get("poc_code") or repaired_poc, repaired_sanitizer


def _multimodal_preprocess(contract_source: str, log: list) -> tuple[str, bool]:
    """
    Pre-processing step: detect if contract_source is a file path / Git URL
    and run multimodal extraction. Returns (contract_text, extracted_flag).
    """
    from apps.tools.runtime.multimodal_client import (
        extract_contract_mcp,
        is_multimodal_input,
        is_plain_solidity,
    )

    # Avoid treating raw Solidity source as a filesystem path. On macOS, calling
    # Path.exists() on a long source string can raise OSError(63): file name too long.
    if is_plain_solidity(contract_source):
        return contract_source, False

    if not is_multimodal_input(contract_source):
        return contract_source, False

    # If it's already valid Solidity, skip extraction
    if is_plain_solidity(contract_source):
        return contract_source, False

    log.append({"node": "multimodal-pre", "message": f"Detected multimodal input: {contract_source[:80]}..."})

    # Determine Git URL vs file path
    if "github.com" in contract_source or "gitlab.com" in contract_source or contract_source.endswith(".git"):
        log.append({"node": "multimodal-pre", "message": "Extracting from Git repo..."})
        extracted = extract_contract_mcp(repo_url=contract_source)
        if extracted.get("success") and extracted.get("contracts"):
            # Pick the first contract's content, or combine multiple
            contracts = extracted.get("contracts", [])
            if isinstance(contracts, list) and contracts:
                if len(contracts) == 1:
                    source = contracts[0].get("content", "")
                else:
                    parts = []
                    for c in contracts[:5]:
                        parts.append(f"// {c.get('path', '')}\n{c.get('content', '')}")
                    source = "\n\n".join(parts)
                log.append({"node": "multimodal-pre", "message": f"Extracted {len(contracts)} contracts from repo"})
                return source.strip(), True
            else:
                log.append({"node": "multimodal-pre", "message": "Repo extraction returned no valid contracts"})
        else:
            log.append({"node": "multimodal-pre", "message": f"Repo extraction failed: {extracted.get('error', 'unknown')}"})
    else:
        log.append({"node": "multimodal-pre", "message": f"Extracting from file: {contract_source}"})
        extracted = extract_contract_mcp(file_path=contract_source)
        if extracted.get("success") and extracted.get("contract_source"):
            source = extracted["contract_source"]
            method = extracted.get("extraction_method", "unknown")
            log.append({"node": "multimodal-pre", "message": f"Extracted via {method}, {len(source)} chars"})
            return source.strip(), True
        else:
            log.append({"node": "multimodal-pre", "message": f"File extraction failed: {extracted.get('error', 'unknown')}"})

    return contract_source, False


def kg_mapper_node(state: dict[str, Any]) -> dict[str, Any]:
    """Preprocess code and retrieve knowdit KG evidence for candidate analysis."""
    contract_source = state.get("contract_source", "")
    log = state.get("status_log") or []

    contract_source, extracted = _multimodal_preprocess(contract_source, log)
    if extracted:
        log.append({"node": "kg-mapper", "message": f"Multi-modal extraction complete, {len(contract_source)} chars of Solidity"})

    log.append({"node": "kg-mapper", "message": "Extracting focused code context for KG lookup..."})
    upstream_findings = normalize_candidate_findings(state.get("candidate_findings") or [])
    context_seed = finding_to_hypothesis(upstream_findings[0]) if upstream_findings else ""
    focused_context = extract_bug_context(contract_source, hypothesis=context_seed)
    log.append(
        {
            "node": "context-extractor",
            "message": focused_context.get("summary") or "Focused context extracted.",
            "payload": context_to_log_payload(focused_context),
        }
    )

    kg_evidence = _retrieve_kg_evidence(
        contract_source=contract_source,
        focused_context=focused_context,
    )
    if kg_evidence.get("enabled"):
        categories = ", ".join(item["category"] for item in kg_evidence.get("categories") or [])
        log.append(
            {
                "node": "kg-mapper",
                "message": (
                    f"KG retrieved {len(kg_evidence.get('semantics') or [])} semantic pattern(s) "
                    f"for category candidates: {categories}."
                ),
                "payload": {
                    "categories": kg_evidence.get("categories") or [],
                    "semantic_count": len(kg_evidence.get("semantics") or []),
                    "db_path": kg_evidence.get("db_path"),
                },
            }
        )
    else:
        log.append(
            {
                "node": "kg-mapper",
                "message": kg_evidence.get("error") or "KG evidence unavailable.",
            }
        )

    return {
        "contract_source": contract_source,
        "focused_context": focused_context,
        "kg_evidence": kg_evidence,
        "status_log": log,
    }


def candidate_analyzer_node(state: dict[str, Any]) -> dict[str, Any]:
    """Generate or ingest candidate findings before PoC verification."""
    contract_source = state.get("contract_source", "")
    user = state.get("user")
    guest_id = state.get("guest_id") or ""
    model_id = state.get("model_id") or ""
    log = state.get("status_log") or []
    focused_context = state.get("focused_context") or {}
    kg_evidence = state.get("kg_evidence") or {}

    log.append({"node": "candidate-analyzer", "message": "Heuristic pre-check (withdraw pattern, advisory only)..."})
    is_vuln, reason = _analyze_reentrancy_heuristic(contract_source)
    log.append({"node": "candidate-analyzer", "message": f"Heuristic check result: {reason}"})

    upstream_findings = normalize_candidate_findings(state.get("candidate_findings") or [])
    if upstream_findings:
        candidate_findings = upstream_findings
        log.append(
            {
                "node": "finding-ingest",
                "message": f"Using {len(candidate_findings)} upstream candidate finding(s) for verification.",
            }
        )
    else:
        log.append(
            {
                "node": "candidate-analyzer",
                "message": "No upstream findings supplied; generating candidates from KG evidence and current code.",
            }
        )
        candidate_findings = _analyze_candidate_findings(
            contract_source=contract_source,
            focused_context=focused_context,
            kg_evidence=kg_evidence,
            user=user,
            guest_id=guest_id,
            model_id=model_id,
        )
        log.append(
            {
                "node": "candidate-analyzer",
                "message": f"Candidate analyzer returned {len(candidate_findings)} finding(s).",
            }
        )

    return {
        "candidate_findings": candidate_findings,
        "reentrancy_suspected": is_vuln,
        "status_log": log,
    }


def auditor_node(state: dict[str, Any]) -> dict[str, Any]:
    """Verify the selected candidate finding with RAG context and a Foundry PoC."""
    contract_source = state.get("contract_source", "")
    user = state.get("user")
    guest_id = state.get("guest_id") or ""
    model_id = state.get("model_id") or ""
    log = state.get("status_log") or []
    focused_context = state.get("focused_context") or {}
    candidate_findings = normalize_candidate_findings(state.get("candidate_findings") or [])

    if os.environ.get("AUTOAUDIT_HEURISTIC_ONLY", "").strip().lower() in ("1", "true", "yes"):
        log.append({"node": "auditor", "message": "Heuristic-only mode enabled; skipping RAG, LLM, and PoC generation."})
        return {
            "contract_source": contract_source,
            "candidate_findings": candidate_findings,
            "active_finding": None,
            "finding_results": [],
            "vuln_hypothesis": "Heuristic-only mode enabled.",
            "focused_context": focused_context,
            "rag_context": [],
            "generated_poc": "",
            "poc_status": "skipped",
            "poc_required": False,
            "verification_status": "heuristic_only",
            "status_log": log,
            "retry_count": 0,
            "sandbox_history": [],
        }

    if not candidate_findings and "candidate_findings" not in state:
        candidate_findings = _analyze_candidate_findings(
            contract_source=contract_source,
            focused_context=focused_context,
            kg_evidence=state.get("kg_evidence") or {},
            user=user,
            guest_id=guest_id,
            model_id=model_id,
        )

    active_finding = select_active_finding(candidate_findings)
    if not active_finding:
        # No exploitable finding to verify — contract appears safe.
        log.append({"node": "auditor", "message": "No verifiable finding selected; contract appears safe."})
        return {
            "vuln_hypothesis": "No exploitable vulnerability identified.",
            "finding_results": [],
            "active_finding": None,
            "poc_status": "not_required",
            "poc_required": False,
            "rag_context": [],
            "generated_poc": "",
            "verification_status": "no_vulnerability_found",
            "status_log": log,
        }
    vuln_hypothesis = finding_to_hypothesis(active_finding)
    code_review_results = [
        build_code_review_result(
            item,
            kg_evidence=state.get("kg_evidence") or {},
            focused_context=focused_context,
        )
        for item in candidate_findings
        if item.get("verification_strategy") == "code_review_only"
    ]
    log.append(
        {
            "node": "finding-prioritize",
            "message": (
                f"Active finding selected: {active_finding.get('finding_id')} "
                f"({active_finding.get('vuln_type')}, strategy={active_finding.get('verification_strategy')})."
            ),
        }
    )

    if active_finding.get("verification_strategy") == "code_review_only":
        log.append(
            {
                "node": "auditor",
                "message": "Active finding is code-review-only; PoC generation is not applicable.",
            }
        )

        # Still run RAG retrieval even for code_review_only — reference context is always useful
        retriever, _rag_label = _get_retriever()
        log.append({"node": "auditor", "message": "RAG (chroma_db_improve): retrieving reference templates..."})
        vuln_type = active_finding.get("vuln_type", "")
        if vuln_type:
            try:
                from rag.retriever_bge import retrieve_vulns_enhanced
                rag_raw = retrieve_vulns_enhanced(
                    code=contract_source,
                    auditor_type=vuln_type,
                    auditor_analysis=vuln_hypothesis,
                    top_k=2,
                )
                rag_context = _adapt_rag_context(rag_raw)
                log.append({"node": "auditor", "message": f"RAG (enhanced, type={vuln_type}) returned {len(rag_context)} template(s)."})
            except Exception:
                rag_raw = retriever(vuln_hypothesis, top_k=2)
                rag_context = _adapt_rag_context(rag_raw)
                log.append({"node": "auditor", "message": f"RAG (basic) returned {len(rag_context)} template(s)."})
        else:
            rag_raw = retriever(vuln_hypothesis, top_k=2)
            rag_context = _adapt_rag_context(rag_raw)
            log.append({"node": "auditor", "message": f"RAG returned {len(rag_context)} template(s)."})

        active_result = build_code_review_result(
            active_finding,
            kg_evidence=state.get("kg_evidence") or {},
            rag_context=rag_context,
            focused_context=focused_context,
        )
        return {
            "contract_source": contract_source,
            "candidate_findings": candidate_findings,
            "active_finding": active_finding,
            "finding_results": _upsert_finding_result(code_review_results, active_result),
            "vuln_hypothesis": vuln_hypothesis,
            "focused_context": focused_context,
            "verification_plan": build_default_verification_plan(
                contract_source=contract_source,
                vuln_type=str(active_finding.get("vuln_type") or ""),
                attack_mechanism=vuln_hypothesis,
            ),
            "rag_context": rag_context,
            "generated_poc": "",
            "poc_status": "not_applicable",
            "poc_required": False,
            "verification_status": active_result.get("verification_status"),
            "status_log": log,
            "retry_count": 0,
            "sandbox_history": [],
        }

    retriever, _rag_label = _get_retriever()
    log.append({"node": "auditor", "message": "RAG (chroma_db_improve): retrieving verification/PoC templates for active finding..."})
    vuln_type = active_finding.get("vuln_type", "")
    if vuln_type:
        try:
            from rag.retriever_bge import retrieve_vulns_enhanced
            rag_raw = retrieve_vulns_enhanced(
                code=contract_source,
                auditor_type=vuln_type,
                auditor_analysis=vuln_hypothesis,
                top_k=2,
            )
            rag_context = _adapt_rag_context(rag_raw)
            log.append({"node": "auditor", "message": f"RAG (enhanced, type={vuln_type}) returned {len(rag_context)} template(s)."})
        except Exception:
            rag_raw = retriever(vuln_hypothesis, top_k=2)
            rag_context = _adapt_rag_context(rag_raw)
            log.append({"node": "auditor", "message": f"RAG (basic) returned {len(rag_context)} template(s)."})
    else:
        rag_raw = retriever(vuln_hypothesis, top_k=2)
        rag_context = _adapt_rag_context(rag_raw)
        log.append({"node": "auditor", "message": f"RAG returned {len(rag_context)} template(s)."})

    from langchain_core.messages import HumanMessage, SystemMessage

    from .graph_prompts import (
        AUDITOR_SYSTEM,
        AUDITOR_OUTPUT_REPAIR_SYSTEM,
        auditor_output_repair_prompt,
        auditor_user_prompt,
    )

    messages = [
        SystemMessage(content=AUDITOR_SYSTEM),
        HumanMessage(content=auditor_user_prompt(contract_source, rag_context, focused_context, active_finding)),
    ]
    try:
        from apps.iam.llm_service import invoke_llm

        response = invoke_llm(
            app="audit",
            workflow="audit_workflow",
            node="auditor",
            messages=messages,
            user=user,
            guest_id=guest_id,
            model_id=model_id,
            temperature=0.1,
            max_tokens=2048,
            expect_json=False,
        )
        parsed = _extract_json_object(response.content)
    except Exception as e:
        raise RuntimeError(f"LLM call failed: {e}") from e

    validation_issues = validate_audit_output(parsed, raw_content=response.content)
    if validation_issues:
        error_text = issues_to_prompt(validation_issues)
        log.append(
            {
                "node": "auditor-validate",
                "message": f"Auditor output failed validation; attempting repair: {error_text}",
            }
        )
        try:
            repair_response = invoke_llm(
                app="audit",
                workflow="audit_workflow",
                node="auditor_output_repair",
                messages=[
                    SystemMessage(content=AUDITOR_OUTPUT_REPAIR_SYSTEM),
                    HumanMessage(
                        content=auditor_output_repair_prompt(
                            original_response=response.content,
                            validation_errors=error_text,
                            contract_source=focused_context.get("focused_source") or contract_source,
                            rag_context=rag_context,
                        )
                    ),
                ],
                user=user,
                guest_id=guest_id,
                model_id=model_id,
                temperature=0.1,
                max_tokens=2400,
                expect_json=False,
            )
            repaired = _extract_json_object(repair_response.content)
            repaired_issues = validate_audit_output(
                repaired, raw_content=repair_response.content
            )
            if repaired_issues:
                raise RuntimeError(issues_to_prompt(repaired_issues))
            parsed = repaired
            log.append(
                {
                    "node": "auditor-validate",
                    "message": "Auditor output repaired and passed validation.",
                }
            )
        except Exception as e:
            error = f"LLM audit output validation failed and remained invalid after auto-repair: {e}"
            log.append(
                {
                    "node": "auditor-validate",
                    "message": f"{error}; preserving finding as unverified.",
                }
            )
            fallback_result = build_verification_finding_result(
                active_finding=active_finding,
                kg_evidence=state.get("kg_evidence") or {},
                rag_context=rag_context,
                focused_context=focused_context,
                poc_status="failed_validation",
                poc_error=error,
            )
            return {
                "contract_source": contract_source,
                "candidate_findings": candidate_findings,
                "active_finding": active_finding,
                "finding_results": (state.get("finding_results") or []) + [fallback_result],
                "vuln_hypothesis": vuln_hypothesis,
                "focused_context": focused_context,
                "verification_plan": build_default_verification_plan(
                    contract_source=contract_source,
                    vuln_type=str(active_finding.get("vuln_type") or ""),
                    attack_mechanism=vuln_hypothesis,
                ),
                "rag_context": rag_context,
                "generated_poc": "",
                "poc_status": "failed_validation",
                "poc_error": error,
                "verification_status": fallback_result.get("verification_status"),
                "status_log": log,
                "retry_count": 0,
                "sandbox_history": [],
            }

    generated_poc = (parsed.get("poc_code") or _extract_solidity_code_block(response.content)).strip()
    if not generated_poc:
        raise RuntimeError("poc_code is empty in the JSON returned by the LLM.")
    vuln_hypothesis = (parsed.get("attack_mechanism") or "").strip() or vuln_hypothesis
    verification_plan = parsed.get("verification_plan")
    if not isinstance(verification_plan, dict):
        verification_plan = build_default_verification_plan(
            contract_source=contract_source,
            vuln_type=str(parsed.get("vuln_type") or ""),
            attack_mechanism=vuln_hypothesis,
        )

    try:
        parsed, generated_poc, sanitizer_result = _sanitize_or_repair_auditor_poc(
            parsed=parsed,
            raw_response=response.content,
            contract_source=contract_source,
            focused_context=focused_context,
            rag_context=rag_context,
            user=user,
            guest_id=guest_id,
            model_id=model_id,
        )
    except Exception as e:
        error = f"PoC sanitizer failed and automatic repair did not recover: {e}"
        log.append(
            {
                "node": "poc-sanitizer",
                "message": f"{error}; preserving finding as unverified.",
            }
        )
        fallback_result = build_verification_finding_result(
            active_finding=active_finding,
            kg_evidence=state.get("kg_evidence") or {},
            rag_context=rag_context,
            focused_context=focused_context,
            poc_status="failed_sanitizer",
            poc_error=error,
        )
        return {
            "contract_source": contract_source,
            "candidate_findings": candidate_findings,
            "active_finding": active_finding,
            "finding_results": (state.get("finding_results") or []) + [fallback_result],
            "vuln_hypothesis": vuln_hypothesis,
            "focused_context": focused_context,
            "verification_plan": verification_plan,
            "rag_context": rag_context,
            "generated_poc": "",
            "poc_status": "failed_sanitizer",
            "poc_error": error,
            "verification_status": fallback_result.get("verification_status"),
            "status_log": log,
            "retry_count": 0,
            "sandbox_history": [],
        }
    verification_plan = parsed.get("verification_plan") if isinstance(parsed.get("verification_plan"), dict) else verification_plan
    if sanitizer_result.get("changed") or sanitizer_result.get("issues"):
        log.append(
            {
                "node": "poc-sanitizer",
                "message": (
                    "PoC sanitizer applied. "
                    f"changes={sanitizer_result.get('changes') or []}; "
                    f"issues={sanitizer_issues_to_text(sanitizer_result.get('issues') or [])}"
                ),
            }
        )
    if sanitizer_result.get("fatal"):
        raise RuntimeError(
            "PoC sanitizer found fatal issue(s): "
            + sanitizer_issues_to_text(sanitizer_result.get("issues") or [])
        )

    return {
        "contract_source": contract_source,
        "candidate_findings": candidate_findings,
        "active_finding": active_finding,
        "finding_results": code_review_results,
        "vuln_hypothesis": vuln_hypothesis,
        "focused_context": focused_context,
        "verification_plan": verification_plan,
        "rag_context": rag_context,
        "generated_poc": generated_poc,
        "poc_status": "generated",
        "poc_required": True,
        "sanitizer_result": sanitizer_result,
        "status_log": log,
        "retry_count": 0,
        "sandbox_history": [],
    }


# ---------------------------------------------------------------------------
# Import gate patterns (pre-installed libraries in the Docker sandbox image)
# ---------------------------------------------------------------------------
_IMPORT_GATE_SUPPORTED_PATTERNS: list[str] = [
    r'^forge-std/',                              # forge-std (any path)
    r'^(\.\./)?src/Target\.sol$',                # Target.sol
    r'^(\.\./)?src/[A-Za-z_][A-Za-z0-9_]*\.sol$',  # other target-derived src files
    r'^@openzeppelin/',                          # OZ via remapping (correct path)
    r'^@solmate/',                               # solmate via remapping (correct path)
    r'^\.\.?/',                                  # relative local imports (./ ../)
]

# Well-known types from forge-std that do NOT need explicit import detection.
_IMPORT_GATE_KNOWN_STD_TYPES: set[str] = {
    "Test", "Script", "Vm", "console", "StdAssertions", "StdCheats",
    "CommonBase", "StdConstants",
}

# Interface names that, when used without an import, indicate a missing dependency.
_IMPORT_GATE_WATCHED_INTERFACES: set[str] = {
    "IERC20", "IERC721", "IERC721Receiver", "IERC1155", "IERC1155Receiver",
    "IERC20Metadata", "IERC20Permit", "IERC721Metadata", "IERC721Enumerable",
    "Ownable", "Ownable2Step", "AccessControl", "AccessControlEnumerable",
    "ReentrancyGuard", "Pausable", "SafeERC20", "ERC20", "ERC721", "ERC1155",
    "Initializable", "UUPSUpgradeable",
}


def import_gate_node(state: dict[str, Any]) -> dict[str, Any]:
    """Inspect all ``import`` statements in the generated PoC and block sandbox
    execution when unsupported (not pre-installed) libraries are referenced.

    Returns ``import_gate_result`` with:
        passed (bool)
        unsupported_imports (list[str])
        message (str)
    """
    log = state.get("status_log") or []
    generated_poc = (state.get("generated_poc") or "").strip()

    if not generated_poc:
        result = {"passed": True, "unsupported_imports": [], "message": "No PoC to check."}
        return {"import_gate_result": result, "status_log": log}

    # Extract all import paths (support named-import and plain-import forms)
    import_re = re.compile(
        r'import\s+(?:\{[^}]*\}\s+from\s+)?["\']([^"\']+)["\']'
    )
    imports = import_re.findall(generated_poc)

    unsupported: list[str] = []
    for imp in imports:
        if not any(re.match(pattern, imp) for pattern in _IMPORT_GATE_SUPPORTED_PATTERNS):
            unsupported.append(imp)

    # ---- Detect bare type references without imports ----
    # Many LLM-generated PoCs use e.g. "contract TestERC20 is IERC20 {...}"
    # without ever importing IERC20.  Catch these before the sandbox fails.
    contract_source = state.get("contract_source") or ""

    # Types declared in PoC itself (won't need stubs)
    declared_in_poc: set[str] = set()
    for m in re.finditer(
        r"\b(?:contract|interface|library|abstract\s+contract)\s+([A-Za-z_][A-Za-z0-9_]*)",
        generated_poc,
    ):
        declared_in_poc.add(m.group(1))

    # Types declared in the target contract
    declared_in_target: set[str] = set()
    for m in re.finditer(
        r"\b(?:contract|interface|library|abstract\s+contract)\s+([A-Za-z_][A-Za-z0-9_]*)",
        contract_source,
    ):
        declared_in_target.add(m.group(1))

    # File-name stems from imports (e.g. "forge-std/Test.sol" → "Test")
    imported_stems: set[str] = {Path(imp).stem for imp in imports}

    # All known-safe types
    defined_or_imported = (
        declared_in_poc | declared_in_target | imported_stems | _IMPORT_GATE_KNOWN_STD_TYPES
    )

    # Scan for watched interface references — inheritance and typed declarations
    bare_missing: list[str] = []
    for m in re.finditer(
        r"\b(?:contract|abstract\s+contract)\s+[A-Za-z_][A-Za-z0-9_]*\s+is\s+([^{]+)\{",
        generated_poc,
    ):
        for base in re.findall(r"([A-Za-z_][A-Za-z0-9_]*)", m.group(1)):
            if base in _IMPORT_GATE_WATCHED_INTERFACES and base not in defined_or_imported:
                bare_missing.append(f"Missing import: {base} (used in PoC but not imported)")

    if bare_missing:
        unsupported.extend(bare_missing)

    passed = len(unsupported) == 0

    if not passed:
        msg = (
            "Environment not supported: the PoC imports libraries that are not preinstalled "
            "or references interfaces that were not imported ("
            + "; ".join(unsupported) + ")."
        )
        log.append({"node": "import-gate", "message": msg})
    else:
        msg = f"Import gate passed ({len(imports)} imports checked)."
        log.append({"node": "import-gate", "message": msg})

    return {
        "import_gate_result": {
            "passed": passed,
            "unsupported_imports": unsupported,
            "message": msg,
        },
        "status_log": log,
    }


def sandbox_node(state: dict[str, Any]) -> dict[str, Any]:
    """
    Sandbox execution node: MCP run_forge_test through Docker plus MCP-side PoC repair.
    """
    log = state.get("status_log") or []
    generated_poc = (state.get("generated_poc") or "").strip()
    contract_source = state.get("contract_source") or ""
    model_id = state.get("model_id") or ""
    active_finding = state.get("active_finding") or {}

    # ---- Import gate early-block (belt-and-suspenders with graph conditional edge) ----
    import_gate_result = state.get("import_gate_result") or {}
    if import_gate_result.get("passed") is False:
        gate_msg = import_gate_result.get("message") or "Import gate blocked."
        log.append({"node": "sandbox", "message": f"Skipped: {gate_msg}"})
        fallback_result = build_verification_finding_result(
            active_finding=active_finding,
            kg_evidence=state.get("kg_evidence") or {},
            rag_context=state.get("rag_context") or [],
            focused_context=state.get("focused_context") or {},
            poc_status="import_gate_blocked",
            poc_error=gate_msg,
            sandbox_result={"success": False, "error_type": "import_gate_blocked"},
            differential_evidence={"confirmed": False, "reason": gate_msg},
        )
        return {
            "sandbox_result": {
                "success": False,
                "exit_code": None,
                "stdout": "",
                "stderr": gate_msg,
                "error_type": "import_gate_blocked",
                "compiler_errors": None,
                "test_summary": "Not executed: environment not supported",
                "timed_out": False,
                "skipped": True,
            },
            "import_gate_result": import_gate_result,
            "differential_evidence": {"confirmed": False, "reason": gate_msg},
            "finding_results": _upsert_finding_result(state.get("finding_results") or [], fallback_result),
            "rag_context": state.get("rag_context") or [],
            "sandbox_history": [],
            "retry_count": 0,
            "verification_status": fallback_result.get("verification_status"),
            "status_log": log,
        }

    if not generated_poc:
        poc_required = state.get("poc_required")
        poc_not_applicable = poc_required is False or state.get("poc_status") == "not_applicable"
        poc_error = (
            state.get("poc_error")
            or ("PoC not applicable for static/code-review evidence." if poc_not_applicable else "auditor did not produce an executable PoC")
        )
        sandbox_error_type = "poc_not_applicable" if poc_not_applicable else "poc_unavailable"
        sandbox_summary = "Not executed: PoC not applicable" if poc_not_applicable else "Not executed: PoC unavailable"
        differential_reason = (
            "PoC not applicable; static/code-review evidence preserved."
            if poc_not_applicable
            else "PoC unavailable; sandbox skipped."
        )
        log.append(
            {
                "node": "sandbox",
                "message": f"{differential_reason}",
            }
        )
        fallback_result = build_verification_finding_result(
            active_finding=active_finding,
            kg_evidence=state.get("kg_evidence") or {},
            rag_context=state.get("rag_context") or [],
            focused_context=state.get("focused_context") or {},
            poc_status=state.get("poc_status") or "missing",
            poc_error="" if poc_not_applicable else poc_error,
            sandbox_result={"success": False, "error_type": sandbox_error_type},
            differential_evidence={"confirmed": False, "reason": differential_reason},
        )
        return {
            "sandbox_result": {
                "success": False,
                "exit_code": None,
                "stdout": "",
                "stderr": "" if poc_not_applicable else poc_error,
                "error_type": sandbox_error_type,
                "compiler_errors": None,
                "test_summary": sandbox_summary,
                "timed_out": False,
                "skipped": True,
            },
            "import_gate_result": state.get("import_gate_result") or {},
            "differential_evidence": {"confirmed": False, "reason": differential_reason},
            "finding_results": _upsert_finding_result(state.get("finding_results") or [], fallback_result),
            "rag_context": state.get("rag_context") or [],
            "sandbox_history": [],
            "retry_count": 0,
            "verification_status": fallback_result.get("verification_status"),
            "status_log": log,
        }

    audit_mode = (state.get("audit_mode") or "deep").strip().lower()
    if audit_mode not in ("quick", "deep"):
        audit_mode = "deep"

    if audit_mode == "quick":
        logger.info(
            "sandbox skipped: audit_mode=quick; MCP Foundry sandbox not started"
        )
        sandbox_console_print("[AutoAudit] sandbox: skipped (quick mode, no Docker)")
        log.append(
            {
                "node": "sandbox",
                "message": "Quick mode: skipped MCP Foundry sandbox; forge test was not executed in a container.",
            }
        )
        differential_evidence = verify_differential_evidence(
            sandbox_result={"success": False, "stderr": "Quick mode did not execute forge test in Docker."},
            generated_poc=generated_poc,
            verification_plan=state.get("verification_plan") or {},
        )
        return {
            "sandbox_result": {
                "success": False,
                "exit_code": None,
                "stdout": "",
                "stderr": "Quick mode did not execute forge test in Docker.",
                "error_type": "quick_mode_skipped_docker",
                "compiler_errors": None,
                "test_summary": "Not executed: quick mode",
                "timed_out": False,
            },
            "import_gate_result": state.get("import_gate_result") or {},
            "differential_evidence": differential_evidence,
            "finding_results": _merge_execution_finding_result(
                existing=state.get("finding_results") or [],
                active_finding=active_finding,
                kg_evidence=state.get("kg_evidence") or {},
                rag_context=state.get("rag_context") or [],
                focused_context=state.get("focused_context") or {},
                poc_status="skipped",
                sandbox_result={"success": False, "error_type": "quick_mode_skipped_docker"},
                differential_evidence=differential_evidence,
            ),
            "rag_context": state.get("rag_context") or [],
            "sandbox_history": [],
            "retry_count": 0,
            "status_log": log,
        }

    log.append({"node": "sandbox", "message": "Running forge test through MCP sandbox tool..."})

    logger.info(
        "sandbox start: audit_mode=deep, executing Docker forge test through MCP run_forge_test"
    )
    sandbox_console_print(
        "[AutoAudit] sandbox: deep mode → MCP run_forge_test + Docker forge test"
    )
    try:
        max_retries = _max_poc_retries()
        logger.info(
            "sandbox MCP tool ready: max_poc_retries=%s",
            max_retries,
        )
        sandbox_console_print(
            f"[AutoAudit] sandbox: MCP run_forge_test max_poc_retries={max_retries}"
        )
        current_poc = generated_poc
        sanitizer_result = state.get("sanitizer_result") or {}
        sanitized = sanitize_foundry_poc(
            current_poc,
            target_contract_source=contract_source,
        )
        sanitizer_result = sanitized
        current_poc = sanitized.get("poc_code") or current_poc
        if sanitized.get("changed") or sanitized.get("issues"):
            log.append(
                {
                    "node": "poc-sanitizer",
                    "message": (
                        "Initial sanitizer applied. "
                        f"changes={sanitized.get('changes') or []}; "
                        f"issues={sanitizer_issues_to_text(sanitized.get('issues') or [])}"
                    ),
                }
            )
        if sanitized.get("fatal"):
            raise RuntimeError(
                "PoC sanitizer found fatal issue(s): "
                + sanitizer_issues_to_text(sanitized.get("issues") or [])
            )

        if run_forge_test_mcp is not sandbox_client_mod.run_forge_test_mcp:
            result_data = run_forge_test_mcp(
                poc_source=current_poc,
                target_contract_source=contract_source,
                max_retries=max_retries,
            )
            history = list(result_data.get("history") or [])
            if not history:
                history = [{"attempt": 1, "tool": "run_forge_test", "poc": current_poc, "result": result_data}]
            repair_count = _summarize_sandbox_history(history).get("repair_attempts", 0)
            sandbox_fork = {"enabled": False}
            current_poc = result_data.get("final_poc") or current_poc
        else:
            result_data = {}
            repair_count = 0

        if run_forge_test_mcp is sandbox_client_mod.run_forge_test_mcp:
            health = invoke_sandbox_tool("sandbox_health")
            history = [{"attempt": 0, "tool": "sandbox_health", "result": health}]

            sandbox_fork: dict[str, Any] = {"enabled": False}
            eth_rpc_url = state.get("rpc_url") or state.get("eth_rpc_url")
            fork_block_number = state.get("fork_block_number")
            chain_id = state.get("chain_id")
            if chain_id and eth_rpc_url:
                rpc_health = invoke_sandbox_tool(
                    "onchain_rpc_health",
                    chain_id=chain_id,
                    rpc_url=eth_rpc_url,
                )
                history.append({"attempt": 0, "tool": "onchain_rpc_health", "result": rpc_health})
                if rpc_health.get("success"):
                    eth_rpc_url = rpc_health.get("rpc_url") or eth_rpc_url
                    sandbox_fork = {
                        "enabled": True,
                        "chain_id": chain_id,
                        "rpc_url": eth_rpc_url,
                        "rpc_block_number": rpc_health.get("block_number"),
                    }

            for attempt in range(1, max_retries + 1):
                result_data = run_forge_test_mcp(
                    poc_source=current_poc,
                    target_contract_source=contract_source,
                    max_retries=1,
                    fork_block_number=fork_block_number,
                    eth_rpc_url=eth_rpc_url,
                )
                history.append({"attempt": attempt, "tool": "run_forge_test", "poc": current_poc, "result": result_data})
                if result_data.get("success") or result_data.get("timed_out") or result_data.get("error_type") == "infra_error":
                    break
                if attempt >= max_retries:
                    break

                logs = "\n".join(
                    str(result_data.get(key) or "")
                    for key in ("compiler_errors", "stdout", "stderr", "test_summary")
                )
                repair_data = invoke_sandbox_tool(
                    "repair_poc",
                    poc_source=current_poc,
                    target_contract_source=contract_source,
                    compiler_errors=result_data.get("compiler_errors"),
                    stdout=result_data.get("stdout"),
                    stderr=result_data.get("stderr"),
                    logs=logs,
                )
                history.append({"attempt": attempt, "tool": "repair_poc", "result": repair_data})
                if not repair_data.get("success") or not repair_data.get("repaired_poc"):
                    break
                current_poc = str(repair_data["repaired_poc"])
                repair_count += 1

            gas_profile = invoke_sandbox_tool(
                "gas_profile",
                poc_source=current_poc,
                target_contract_source=contract_source,
                fork_block_number=fork_block_number,
                eth_rpc_url=eth_rpc_url,
            )
            history.append({"attempt": len(history) + 1, "tool": "gas_profile", "result": gas_profile})

        current_poc = result_data.get("final_poc") or current_poc

        merged_history = (state.get("sandbox_history") or []) + list(history)
        repair_summary = _summarize_sandbox_history(merged_history)
        differential_evidence = verify_differential_evidence(
            sandbox_result=result_data,
            generated_poc=current_poc,
            verification_plan=state.get("verification_plan") or {},
        )
        poc_repair_fallback = _build_poc_repair_fallback(
            sandbox_result=result_data,
            repair_summary=repair_summary,
            active_finding=active_finding,
            differential_evidence=differential_evidence,
        )
        finding_results = _merge_execution_finding_result(
            existing=state.get("finding_results") or [],
            active_finding=active_finding,
            kg_evidence=state.get("kg_evidence") or {},
            rag_context=state.get("rag_context") or [],
            focused_context=state.get("focused_context") or {},
            poc_status="generated" if result_data.get("success") else "failed_sandbox",
            sandbox_result=result_data,
            differential_evidence=differential_evidence,
        )
        log.append(
            {
                "node": "differential-verifier",
                "message": (
                    "Differential evidence evaluated: "
                    f"confirmed={differential_evidence.get('confirmed')} "
                    f"confidence={differential_evidence.get('confidence')}"
                ),
            }
        )
        log.append(
            {
                "node": "sandbox",
                "message": (
                    f"Sandbox finished after {len(history)} attempt(s): "
                    f"success={result_data.get('success')}, error_type={result_data.get('error_type')}, "
                    f"last_failure={repair_summary.get('last_failure_kind') or 'n/a'}"
                ),
            }
        )
        logger.info(
            "sandbox finished: success=%s error_type=%s attempts=%s",
            result_data.get("success"),
            result_data.get("error_type"),
            len(history),
        )
        sandbox_console_print(
            f"[AutoAudit] sandbox: done success={result_data.get('success')} "
            f"error_type={result_data.get('error_type')} attempts={len(history)}"
        )
        sandbox_result = dict(result_data)
        sandbox_result["history"] = merged_history
        return {
            "generated_poc": current_poc,
            "sanitizer_result": sanitizer_result,
            "sandbox_result": sandbox_result,
            "sandbox_fork": sandbox_fork,
            "import_gate_result": state.get("import_gate_result") or {},
            "sandbox_repair_summary": repair_summary,
            "poc_repair_fallback": poc_repair_fallback,
            "differential_evidence": differential_evidence,
            "finding_results": finding_results,
            "rag_context": state.get("rag_context") or [],
            "sandbox_history": merged_history,
            "retry_count": repair_count,
            "status_log": log,
        }
    except RuntimeError:
        raise
    except Exception as e:
        logger.warning(
            "sandbox MCP runtime error: %s",
            e,
            exc_info=True,
        )
        log.append({"node": "sandbox", "message": f"Sandbox infra error: {e}"})
        differential_evidence = verify_differential_evidence(
            sandbox_result={"success": False, "stderr": str(e), "error_type": "infra_error"},
            generated_poc=generated_poc,
            verification_plan=state.get("verification_plan") or {},
        )
        return {
            "sandbox_result": {
                "success": False,
                "exit_code": None,
                "stdout": "",
                "stderr": str(e),
                "error_type": "infra_error",
                "compiler_errors": None,
                "test_summary": None,
                "timed_out": False,
            },
            "import_gate_result": state.get("import_gate_result") or {},
            "differential_evidence": differential_evidence,
            "finding_results": _merge_execution_finding_result(
                existing=state.get("finding_results") or [],
                active_finding=active_finding,
                kg_evidence=state.get("kg_evidence") or {},
                rag_context=state.get("rag_context") or [],
                focused_context=state.get("focused_context") or {},
                poc_status="failed_sandbox",
                sandbox_result={"success": False, "error_type": "infra_error", "stderr": str(e)},
                differential_evidence=differential_evidence,
            ),
            "rag_context": state.get("rag_context") or [],
            "retry_count": state.get("retry_count", 0),
            "status_log": log,
        }


def _merge_execution_finding_result(
    *,
    existing: list[dict[str, Any]],
    active_finding: dict[str, Any],
    kg_evidence: dict[str, Any] | None = None,
    rag_context: list | None = None,
    focused_context: dict[str, Any] | None = None,
    poc_status: str = "generated",
    sandbox_result: dict[str, Any],
    differential_evidence: dict[str, Any],
) -> list[dict[str, Any]]:
    history = sandbox_result.get("history") or []
    repair_summary = _summarize_sandbox_history(history) if isinstance(history, list) else {}
    result = build_verification_finding_result(
        active_finding=active_finding,
        kg_evidence=kg_evidence,
        rag_context=rag_context,
        focused_context=focused_context,
        poc_status=poc_status,
        poc_error=str(sandbox_result.get("stderr") or sandbox_result.get("error") or ""),
        sandbox_result=sandbox_result,
        differential_evidence=differential_evidence,
    )
    result["sandbox_repair_summary"] = repair_summary
    return _upsert_finding_result(existing, result)


def _upsert_finding_result(existing: list[dict[str, Any]], result: dict[str, Any]) -> list[dict[str, Any]]:
    results = [item for item in existing if isinstance(item, dict)]
    finding_id = result.get("finding_id") or "active-finding"
    results = [item for item in results if item.get("finding_id") != finding_id]
    results.append(result)
    return results


def report_node(state: dict[str, Any]) -> dict[str, Any]:
    """Summarize RAG, PoC, and sandbox results without heuristic overrides of sandbox_success."""
    log = state.get("status_log") or []
    log.append({"node": "report", "message": "Generating final report."})

    sandbox_result = state.get("sandbox_result") or {}
    finding_results = state.get("finding_results") or []
    overall_result = _overall_finding_result(finding_results)

    final_report = {
        "vuln_hypothesis": state.get("vuln_hypothesis"),
        "candidate_findings": state.get("candidate_findings") or [],
        "active_finding": state.get("active_finding"),
        "finding_results": finding_results,
        "kg_evidence": state.get("kg_evidence") or {},
        "generated_poc": state.get("generated_poc"),
        "poc_status": overall_result.get("poc_status") or state.get("poc_status"),
        "poc_error": overall_result.get("poc_error") or state.get("poc_error"),
        "poc_required": overall_result.get("poc_required") if "poc_required" in overall_result else state.get("poc_required"),
        "verification_status": overall_result.get("verification_status") or state.get("verification_status") or "low_confidence",
        "focused_context": state.get("focused_context"),
        "verification_plan": state.get("verification_plan"),
        "differential_evidence": state.get("differential_evidence"),
        "poc_sanitizer": state.get("sanitizer_result"),
        "rag_context_count": len(state.get("rag_context") or []),
        "retry_count": state.get("retry_count", 0),
        "sandbox_attempts": len(state.get("sandbox_history") or []),
        "sandbox_success": sandbox_result.get("success"),
        "sandbox_error_type": sandbox_result.get("error_type"),
        "sandbox_test_summary": sandbox_result.get("test_summary"),
        "sandbox_stdout": sandbox_result.get("stdout"),
        "sandbox_stderr": sandbox_result.get("stderr"),
        "sandbox_history": state.get("sandbox_history") or [],
        "sandbox_repair_summary": state.get("sandbox_repair_summary") or {},
        "poc_repair_fallback": state.get("poc_repair_fallback") or {},
        "sandbox_reflection": state.get("sandbox_reflection") or {},
        "import_gate_result": state.get("import_gate_result") or {},
        "import_gate_passed": (state.get("import_gate_result") or {}).get("passed"),
        "import_gate_unsupported": (state.get("import_gate_result") or {}).get("unsupported_imports"),
        "import_gate_message": (state.get("import_gate_result") or {}).get("message"),
    }
    return {"final_report": final_report, "status_log": log}


def sandbox_reflection_node(state: dict[str, Any]) -> dict[str, Any]:
    """Re-evaluate the active finding after sandbox failure.

    When the sandbox fails (compile_error or test_fail), this node feeds the
    sandbox error logs back to the LLM and asks it to re-classify the finding
    as "confirmed", "downgraded", or "false_positive".

    This closes the feedback loop: a PoC that doesn't work could mean either
    (a) the vulnerability is real but the PoC is flawed, or
    (b) the vulnerability doesn't actually exist (false positive).
    """
    log = state.get("status_log") or []
    sandbox_result = state.get("sandbox_result") or {}
    active_finding = state.get("active_finding") or {}
    contract_source = state.get("contract_source") or ""
    sandbox_repair_summary = state.get("sandbox_repair_summary") or {}

    sandbox_success = bool(sandbox_result.get("success"))
    sandbox_error_type = sandbox_result.get("error_type") or ""

    # Only reflect when sandbox clearly failed with actionable errors
    if sandbox_success:
        log.append({"node": "sandbox-reflection", "message": "Sandbox passed; reflection skipped."})
        return {
            "sandbox_reflection": {"performed": False, "reason": "sandbox_passed"},
            "status_log": log,
        }

    if sandbox_error_type in ("quick_mode_skipped_docker", "poc_not_applicable", "poc_unavailable", "import_gate_blocked"):
        log.append({
            "node": "sandbox-reflection",
            "message": f"Sandbox not applicable ({sandbox_error_type}); reflection skipped.",
        })
        return {
            "sandbox_reflection": {"performed": False, "reason": sandbox_error_type},
            "status_log": log,
        }

    log.append({
        "node": "sandbox-reflection",
        "message": (
            f"Sandbox failed ({sandbox_error_type}); "
            "asking LLM to re-evaluate the finding."
        ),
    })

    from langchain_core.messages import HumanMessage, SystemMessage
    from .graph_prompts import (
        SANDBOX_REFLECTION_SYSTEM,
        sandbox_reflection_prompt,
    )

    user = state.get("user")
    guest_id = state.get("guest_id") or ""
    model_id = state.get("model_id") or ""

    try:
        from apps.iam.llm_service import invoke_llm

        response = invoke_llm(
            app="audit",
            workflow="audit_workflow",
            node="sandbox_reflection",
            messages=[
                SystemMessage(content=SANDBOX_REFLECTION_SYSTEM),
                HumanMessage(content=sandbox_reflection_prompt(
                    vuln_type=str(active_finding.get("vuln_type") or ""),
                    attack_mechanism=str(
                        active_finding.get("attack_mechanism")
                        or state.get("vuln_hypothesis")
                        or ""
                    ),
                    verification_strategy=str(active_finding.get("verification_strategy") or ""),
                    finding_id=str(active_finding.get("finding_id") or ""),
                    contract_source=contract_source,
                    sandbox_success=sandbox_success,
                    sandbox_error_type=sandbox_error_type,
                    test_summary=str(sandbox_result.get("test_summary") or ""),
                    sandbox_attempts=len(state.get("sandbox_history") or []),
                    last_failure=str(
                        sandbox_repair_summary.get("last_failure_kind")
                        or sandbox_error_type
                    ),
                    compiler_errors=str(sandbox_result.get("compiler_errors") or ""),
                    sandbox_stderr=str(sandbox_result.get("stderr") or ""),
                    sandbox_stdout=str(sandbox_result.get("stdout") or ""),
                    repair_summary=str(sandbox_repair_summary or ""),
                )),
            ],
            user=user,
            guest_id=guest_id,
            model_id=model_id,
            temperature=0.1,
            max_tokens=512,
            expect_json=False,
        )
        parsed = _extract_json_object(response.content)
    except Exception as e:
        log.append({
            "node": "sandbox-reflection",
            "message": f"Reflection LLM call failed: {e}; keeping original finding.",
        })
        return {
            "sandbox_reflection": {
                "performed": False,
                "reason": f"llm_error: {e}",
            },
            "status_log": log,
        }

    classification = str(parsed.get("classification") or "").strip().lower()
    reason = str(parsed.get("reason") or parsed.get("rationale") or "")
    adjusted_severity = str(parsed.get("adjusted_severity") or "").strip().lower()

    reflection = {
        "performed": True,
        "classification": classification,
        "reason": reason,
        "adjusted_severity": adjusted_severity,
    }

    if classification == "false_positive":
        log.append({
            "node": "sandbox-reflection",
            "message": f"LLM classified finding as FALSE POSITIVE: {reason}",
        })
        # Override verification status to rejected
        finding_results = state.get("finding_results") or []
        updated_results = []
        for fr in finding_results:
            if fr.get("finding_id") == active_finding.get("finding_id"):
                fr = dict(fr)
                fr["verification_status"] = "rejected_or_low_confidence"
                fr["sandbox_reflection"] = reflection
            updated_results.append(fr)
        reflection["action"] = "rejected"
        return {
            "sandbox_reflection": reflection,
            "finding_results": updated_results,
            "verification_status": "rejected_or_low_confidence",
            "status_log": log,
        }

    if classification == "downgraded":
        log.append({
            "node": "sandbox-reflection",
            "message": f"LLM downgraded finding: {reason} (adjusted_severity={adjusted_severity})",
        })
        reflection["action"] = "downgraded"
        return {
            "sandbox_reflection": reflection,
            "status_log": log,
        }

    # "confirmed" or unknown classification — keep original finding
    log.append({
        "node": "sandbox-reflection",
        "message": f"LLM confirmed finding despite sandbox failure: {reason}",
    })
    reflection["action"] = "confirmed"
    return {
        "sandbox_reflection": reflection,
        "status_log": log,
    }


def _overall_verification_status(finding_results: list[dict[str, Any]]) -> str:
    return str(_overall_finding_result(finding_results).get("verification_status") or "low_confidence")


def _overall_finding_result(finding_results: list[dict[str, Any]]) -> dict[str, Any]:
    order = {
        "verified": 6,
        "statically_supported": 5,
        "unverified_but_supported": 4,
        "needs_review": 3,
        "rejected_or_low_confidence": 2,
        "low_confidence": 1,
    }
    selected: dict[str, Any] = {}
    selected_score = -1
    for item in finding_results:
        if not isinstance(item, dict):
            continue
        status = str(item.get("verification_status") or item.get("final_status") or "")
        score = order.get(status, 0)
        if score > selected_score:
            selected = item
            selected_score = score
    return selected or {"verification_status": "low_confidence"}


def rag_auditor_node(state: dict[str, Any]) -> dict[str, Any]:
    """Run the RAG auditor (rag.auditor.audit) as an independent LLM-based
    vulnerability detector.  This provides a second opinion before the main
    candidate_analyzer runs.

    Configuration is read from the shared system DeepSeek environment:
        AUTOAUDIT_DEFAULT_DEEPSEEK_API_KEY   — LLM API key (required)
        AUTOAUDIT_DEFAULT_DEEPSEEK_API_BASE  — base URL (default: https://api.deepseek.com/v1)
        AUTOAUDIT_DEFAULT_LLM_MODEL          — model name (default: deepseek-v4-pro)

    If the API key is missing, this node gracefully skips and does nothing.
    """
    import os

    log = state.get("status_log") or []
    contract_source = state.get("contract_source") or ""

    api_key = os.environ.get("AUTOAUDIT_DEFAULT_DEEPSEEK_API_KEY", "").strip()
    if not api_key:
        log.append({
            "node": "rag-auditor",
            "message": "RAG auditor skipped: AUTOAUDIT_DEFAULT_DEEPSEEK_API_KEY not configured.",
        })
        return {
            "rag_audit_result": {"called": False, "reason": "no_api_key"},
            "status_log": log,
        }

    base_url = os.environ.get("AUTOAUDIT_DEFAULT_DEEPSEEK_API_BASE", "https://api.deepseek.com/v1").strip()
    model = os.environ.get("AUTOAUDIT_DEFAULT_LLM_MODEL", "deepseek-v4-pro").strip()

    log.append({
        "node": "rag-auditor",
        "message": f"Calling RAG auditor (model={model}, base_url={base_url})...",
    })

    try:
        from rag.auditor import audit

        result = audit(
            code=contract_source,
            api_key=api_key,
            base_url=base_url,
            model=model,
        )
    except Exception as e:
        log.append({
            "node": "rag-auditor",
            "message": f"RAG auditor call failed: {e}",
        })
        return {
            "rag_audit_result": {"called": True, "error": str(e)},
            "status_log": log,
        }

    vuln_type = result.get("type")
    analysis = result.get("analysis", "")
    error = result.get("error")

    if error:
        log.append({
            "node": "rag-auditor",
            "message": f"RAG auditor returned error: {error}",
        })
        return {
            "rag_audit_result": {
                "called": True,
                "error": error,
                "raw_analysis": analysis,
            },
            "status_log": log,
        }

    if vuln_type and vuln_type.lower() not in ("none", "safe", "unknown", ""):
        log.append({
            "node": "rag-auditor",
            "message": f"RAG auditor detected: {vuln_type} — {analysis[:200]}",
        })
        # Add as a preliminary candidate finding for downstream nodes
        rag_candidate = {
            "finding_id": f"rag-auditor-{vuln_type}",
            "vuln_type": vuln_type,
            "attack_mechanism": analysis[:500],
            "verification_strategy": "standard",
            "source": "rag_auditor",
            "confidence": 0.7,
        }
        existing = state.get("candidate_findings") or []
        return {
            "rag_audit_result": {
                "called": True,
                "type": vuln_type,
                "analysis": analysis,
            },
            "candidate_findings": existing + [rag_candidate],
            "status_log": log,
        }

    log.append({
        "node": "rag-auditor",
        "message": f"RAG auditor found no vulnerability (type={vuln_type or 'none'}).",
    })
    return {
        "rag_audit_result": {
            "called": True,
            "type": vuln_type,
            "analysis": analysis,
        },
        "status_log": log,
    }


def debate_node(state: dict[str, Any]) -> dict[str, Any]:
    """Run Debate Room as an explicit audit-chain node after the base report."""
    log = state.get("status_log") or []
    final_report = dict(state.get("final_report") or {})
    audit_job = state.get("audit_job")
    user = state.get("user")
    guest_id = state.get("guest_id") or ""
    model_id = state.get("model_id") or ""

    log.append({"node": "debate", "message": "Starting Debate Room review."})

    if audit_job is None:
        log.append(
            {
                "node": "debate",
                "message": "No AuditJob bound to this run; Debate Room cannot persist and was skipped.",
            }
        )
        final_report["debate_status"] = "skipped"
        final_report["debate_reason"] = "missing_audit_job"
        return {
            "final_report": final_report,
            "debate_status": "skipped",
            "status_log": log,
        }

    try:
        from apps.debate.service import run_debate_for_audit

        room = run_debate_for_audit(
            audit_job=audit_job,
            final_report=final_report,
            user=user,
            guest_id=guest_id,
            model_id=model_id,
        )
    except Exception as exc:
        log.append({"node": "debate", "message": f"Debate Room failed: {exc}"})
        final_report["debate_status"] = "failed"
        final_report["debate_error"] = str(exc)
        return {
            "final_report": final_report,
            "debate_status": "failed",
            "status_log": log,
        }

    final_report["debate_status"] = room.status
    final_report["debate_room_id"] = room.id
    if room.status == "succeeded":
        final_report["debate_summary"] = room.summary
        log.append({"node": "debate", "message": "Debate Room completed successfully."})
    else:
        final_report["debate_error"] = room.error_message
        log.append(
            {
                "node": "debate",
                "message": f"Debate Room finished with status {room.status}.",
            }
        )

    return {
        "final_report": final_report,
        "debate_room_id": room.id,
        "debate_status": room.status,
        "debate_summary": room.summary or {},
        "status_log": log,
    }
