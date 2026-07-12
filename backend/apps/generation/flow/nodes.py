"""
LangGraph contract generation nodes: analysis -> generation -> MCP sandbox validation -> packaging.
"""

from __future__ import annotations

import re

from langchain_core.messages import HumanMessage, SystemMessage
from apps.iam.llm_service import invoke_llm
from apps.tools.runtime.sandbox_client import invoke_sandbox_tool, run_forge_test_mcp
from apps.workflows.patterns import (
    PatternMatcher, PatternMatchResult, PATTERN_MATCH_SYSTEM, pattern_match_user_prompt,
    list_supported_patterns, SUPPORTED_PATTERNS,
)

from .graph_prompts import (
    ANALYZE_SYSTEM,
    GENERATE_DRAFT_SYSTEM,
    GENERATE_SYSTEM,
    SELF_HEAL_SYSTEM,
    VALIDATE_PACKAGE_REPAIR_SYSTEM,
    analyze_user_prompt,
    generate_user_prompt,
    self_heal_user_prompt,
    validate_package_repair_prompt,
)
from .state import GenerationState
from .template_packages import build_template_package


MAX_AUDIT_REPAIR_ROUNDS = 3
MAX_PACKAGE_VALIDATION_REPAIRS = 2


_ALLOWED_CONTRACT_IMPORT_PREFIXES: tuple[str, ...] = ()
_ALLOWED_TEST_IMPORT_PREFIXES = ("forge-std/Test.sol",)
_ALLOWED_DEPLOY_IMPORT_PREFIXES = ("forge-std/Script.sol",)


def _solidity_declared_names(source: str) -> set[str]:
    return set(re.findall(r"\b(?:contract|interface|library)\s+([A-Za-z_][A-Za-z0-9_]*)", source or ""))


def _solidity_import_paths(source: str) -> list[str]:
    return re.findall(r"""import\s+(?:\{[^}]*\}\s+from\s+)?["']([^"']+)["']""", source or "")


def _src_import_target_name(path: str) -> str:
    name = (path or "").rsplit("/", 1)[-1]
    return name[:-4] if name.endswith(".sol") else name


def validate_generated_code_package(
    *,
    contract_code: str,
    test_code: str = "",
    deploy_script: str = "",
) -> list[str]:
    """Deterministically reject generated packages that cannot run in the offline sandbox."""
    issues: list[str] = []
    target_names = _solidity_declared_names(contract_code)

    for path in _solidity_import_paths(contract_code):
        if path.startswith(("http://", "https://", "github.com/", "git@")):
            issues.append(f"contract_code imports remote dependency `{path}`; generated contracts must be self-contained.")
        elif path == "forge-std/ERC20.sol":
            issues.append("contract_code imports `forge-std/ERC20.sol`, but forge-std does not provide ERC20; inline the ERC20 implementation.")
        elif path.startswith(("forge-std/", "@openzeppelin/", "openzeppelin-contracts/")):
            issues.append(f"contract_code imports external business dependency `{path}`; generated contracts must be self-contained.")
        elif path.startswith(("./", "../", "src/")):
            issues.append(f"contract_code imports local dependency `{path}`; generated contracts must be a single self-contained source.")
        elif _ALLOWED_CONTRACT_IMPORT_PREFIXES and not path.startswith(_ALLOWED_CONTRACT_IMPORT_PREFIXES):
            issues.append(f"contract_code imports unsupported dependency `{path}`.")
        else:
            issues.append(f"contract_code imports unsupported dependency `{path}`; generated contracts must be self-contained.")

    for path in _solidity_import_paths(test_code):
        if path in _ALLOWED_TEST_IMPORT_PREFIXES:
            continue
        if path.startswith(("../src/", "src/")):
            target = _src_import_target_name(path)
            if target and target not in target_names:
                issues.append(f"test_code imports `{path}`, but contract_code does not declare `{target}`.")
            continue
        issues.append(f"test_code imports unsupported dependency `{path}`.")

    for path in _solidity_import_paths(deploy_script):
        if path in _ALLOWED_DEPLOY_IMPORT_PREFIXES:
            continue
        if path.startswith(("../src/", "src/")):
            target = _src_import_target_name(path)
            if target and target not in target_names:
                issues.append(f"deploy_script imports `{path}`, but contract_code does not declare `{target}`.")
            continue
        issues.append(f"deploy_script imports unsupported dependency `{path}`.")

    return issues


def pattern_match_node(state: GenerationState) -> dict:
    """Node 0: pattern recognition using rules plus LLM."""
    requirements = state.get("requirements_text", "")
    user = state.get("user")
    guest_id = state.get("guest_id") or ""
    status_log = state.get("status_log", [])
    pattern_id = state.get("pattern_id", "")

    status_log.append({"node": "pattern_match", "message": "Starting pattern recognition..."})

    # 1. If the user explicitly specified an allowlisted pattern_id, trust it directly.
    if pattern_id and pattern_id in SUPPORTED_PATTERNS:
        p = SUPPORTED_PATTERNS[pattern_id]
        status_log.append({
            "node": "pattern_match",
            "message": f"User specified pattern {p.label} (pattern_id={pattern_id}); accepted directly",
        })
        return {
            "pattern_id": pattern_id,
            "pattern_confidence": 1.0,
            "support_status": "supported",
            "status_log": status_log,
        }

    # 2. Rule-based keyword matching.
    rule_result = PatternMatcher.from_description(requirements)
    if rule_result.matched:
        status_log.append({
            "node": "pattern_match",
            "message": f"Rule match: {rule_result.pattern_label} (confidence={rule_result.confidence:.2f})",
        })
        return {
            "pattern_id": rule_result.pattern_id,
            "pattern_confidence": rule_result.confidence,
            "support_status": "supported",
            "status_log": status_log,
        }

    # 3. LLM confirmation.
    messages = [
        SystemMessage(content=PATTERN_MATCH_SYSTEM),
        HumanMessage(content=pattern_match_user_prompt(requirements, pattern_id)),
    ]
    response = invoke_llm(
        app="generation",
        workflow="generation_workflow",
        node="pattern_match",
        messages=messages,
        user=user,
        guest_id=guest_id,
        temperature=0.1,
        max_tokens=600,
        expect_json=True,
    )
    llm_data = response.parsed_json or {}
    llm_match = PatternMatcher.from_llm_response(llm_data)

    # 4. Merge rule and LLM results.
    if llm_match.matched:
        status_log.append({"node": "pattern_match", "message": f"LLM recognized pattern: {llm_match.pattern_label} (confidence={llm_match.confidence:.2f})"})
        return {
            "pattern_id": llm_match.pattern_id,
            "pattern_confidence": llm_match.confidence,
            "support_status": "supported",
            "status_log": status_log,
        }

    # 5. If neither matches, continue in permissive draft mode but mark unsupported.
    refusal = llm_match.reason or rule_result.reason or "The requirement does not match any supported contract pattern."
    status_log.append({
        "node": "pattern_match",
        "message": f"Pattern recognition missed the allowlist; switching to permissive draft generation: {refusal}",
    })
    return {
        "pattern_id": "",
        "pattern_confidence": 0.0,
        "support_status": "unsupported_draft",
        "refusal_reason": refusal,
        "status_log": status_log,
    }


def route_after_pattern_match(state: GenerationState) -> str:
    """Route after pattern recognition."""
    support = state.get("support_status", "")
    if support == "rejected":
        return "refuse"
    return "analyze"


def refuse_node(state: GenerationState) -> dict:
    """Refusal node: record the reason and terminate."""
    status_log = state.get("status_log", [])
    reason = state.get("refusal_reason", "")

    # If no explicit refusal reason exists but audit/repair state is not deliverable, generate detailed guidance.
    if not reason:
        gate_status = state.get("audit_gate_status", "")
        round_no = int(state.get("audit_repair_round") or 0)
        gate_summary = state.get("audit_gate_summary") or {}
        blocking = gate_summary.get("blocking_findings", [])
        if gate_status and gate_status != "passed" and round_no >= MAX_AUDIT_REPAIR_ROUNDS:
            suggestions = ""
            if blocking:
                titles = ", ".join(str(f.get("title", "unnamed issue")) for f in blocking[:3])
                suggestions = f"Blocking issues include: {titles}. "
            reason = (
                f"Audit gate did not pass after {round_no} rounds (current status: {gate_status}); deliverable code cannot be generated within safety constraints. "
                f"{suggestions}"
                "Recommendations: 1. simplify the requirement and ensure it matches a supported pattern; "
                "2. review blocking_findings in audit_gate_summary, fix manually, and resubmit; "
                "3. if the audit report requires architectural changes, split the requirement into smaller supported patterns."
            )
        else:
            reason = "Unsupported pattern. Current support is ERC20, Vault, Staking, Escrow, Timelock, and Role-Based Access. Simplify the requirement or explicitly specify a supported pattern."

    status_log.append({"node": "refuse", "message": f"Generation refused: {reason[:200]}"})
    return {
        "support_status": "rejected",
        "draft_status": "rejected",
        "refusal_reason": reason,
        "status_log": status_log,
    }


def analyze_node(state: GenerationState) -> dict:
    """Node 1: requirements analysis through LLM technical design."""
    requirements = state.get("requirements_text", "")
    user = state.get("user")
    guest_id = state.get("guest_id") or ""
    if not requirements.strip():
        raise RuntimeError("requirements_text is empty")

    status_log = state.get("status_log", [])
    pattern_id = state.get("pattern_id", "")
    output_mode = str(state.get("output_mode") or "draft").strip().lower()
    if pattern_id in SUPPORTED_PATTERNS and output_mode == "patterned":
        status_log.append({
            "node": "analyze",
            "message": "Patterned mode: using system-certified template package and skipping LLM requirement analysis.",
        })
        return {
            "analysis_result": f"System-certified template package for {pattern_id}.",
            "status_log": status_log,
        }

    status_log.append({"node": "analyze", "message": "Starting requirements analysis..."})

    messages = [
        SystemMessage(content=ANALYZE_SYSTEM),
        HumanMessage(content=analyze_user_prompt(requirements)),
    ]
    response = invoke_llm(
        app="generation",
        workflow="generation_workflow",
        node="analyze",
        messages=messages,
        user=user,
        guest_id=guest_id,
        temperature=0.3,
        max_tokens=1200,
    )
    analysis = response.content

    status_log.append({"node": "analyze", "message": "Requirements analysis complete"})

    return {
        "analysis_result": analysis,
        "status_log": status_log,
    }


def generate_node(state: GenerationState) -> dict:
    """Node 2: code generation for contract, tests, and deployment."""
    requirements = state.get("requirements_text", "")
    design = state.get("analysis_result", "")
    user = state.get("user")
    guest_id = state.get("guest_id") or ""
    status_log = state.get("status_log", [])

    pattern_id = state.get("pattern_id", "")
    pattern = SUPPORTED_PATTERNS.get(pattern_id) if pattern_id else None
    output_mode = str(state.get("output_mode") or "draft").strip().lower()

    if pattern and output_mode == "patterned":
        package = build_template_package(pattern_id)
        if not package:
            raise RuntimeError(f"System-certified template package not found: {pattern_id}")
        status_log.append({
            "node": "generate",
            "message": f"Patterned mode: generated system-certified {pattern.label} code package.",
        })
        return {
            "contract_code": package["contract_code"],
            "test_code": package["test_code"],
            "deploy_script": package["deploy_script"],
            "analysis_result": package.get("analysis_result", state.get("analysis_result", "")),
            "status_log": status_log,
        }

    # Build pattern constraints and template sample.
    template_constraint = ""
    template_sample = ""
    if pattern:
        template_constraint = f"\n\nPattern constraints, mandatory:\n{pattern.template_hint}"
        template_sample = pattern.template_sample or ""

    status_log.append({"node": "generate", "message": "Starting contract code generation..."})

    messages = [
        SystemMessage(content=GENERATE_SYSTEM if pattern else GENERATE_DRAFT_SYSTEM),
        HumanMessage(content=generate_user_prompt(design, requirements, template_sample) + template_constraint),
    ]
    response = invoke_llm(
        app="generation",
        workflow="generation_workflow",
        node="generate",
        messages=messages,
        user=user,
        guest_id=guest_id,
        temperature=0.3,
        max_tokens=2200,
        expect_json=True,
    )
    data = response.parsed_json or {}

    contract_code = data.get("contract_code", "")
    test_code = data.get("test_code", "")
    deploy_script = data.get("deploy_script", "")

    if not contract_code.strip():
        raise RuntimeError("LLM did not generate valid contract code")

    status_log.append({
        "node": "generate",
        "message": f"Code generation complete (contract {len(contract_code)} chars, tests {len(test_code)} chars)",
    })

    return {
        "contract_code": contract_code,
        "test_code": test_code,
        "deploy_script": deploy_script,
        "status_log": status_log,
    }


def validate_generated_package_node(state: GenerationState) -> dict:
    """Deterministic package validation before audit/sandbox to block illegal imports from Foundry."""
    contract_code = state.get("contract_code", "")
    test_code = state.get("test_code", "")
    deploy_script = state.get("deploy_script", "")
    status_log = state.get("status_log", [])
    user = state.get("user")
    guest_id = state.get("guest_id") or ""
    pattern_id = state.get("pattern_id", "")
    pattern = SUPPORTED_PATTERNS.get(pattern_id) if pattern_id else None
    template_sample = pattern.template_sample if pattern else ""
    round_no = int(state.get("package_validation_round") or 0)

    issues = validate_generated_code_package(
        contract_code=contract_code,
        test_code=test_code,
        deploy_script=deploy_script,
    )
    if not issues:
        status_log.append({"node": "validate_package", "message": "Generated code package compliance validation passed"})
        return {
            "package_validation_status": "passed",
            "package_validation_issues": [],
            "status_log": status_log,
        }

    status_log.append({
        "node": "validate_package",
        "message": f"Generated code package compliance validation failed: {'; '.join(issues[:3])}",
    })

    if round_no >= MAX_PACKAGE_VALIDATION_REPAIRS:
        reason = (
            "Generated code package failed offline sandbox compliance validation and was kept as a draft requiring review. "
            f"Issues: {'; '.join(issues[:5])}"
        )
        return {
            "package_validation_status": "failed",
            "package_validation_issues": issues,
            "support_status": state.get("support_status") or "unsupported_draft",
            "refusal_reason": reason,
            "status_log": status_log,
        }

    messages = [
        SystemMessage(content=VALIDATE_PACKAGE_REPAIR_SYSTEM),
        HumanMessage(content=validate_package_repair_prompt(
            issues=issues,
            pattern_id=pattern_id,
            template_sample=template_sample,
            contract_code=contract_code,
            test_code=test_code,
            deploy_script=deploy_script,
        )),
    ]
    response = invoke_llm(
        app="generation",
        workflow="generation_workflow",
        node="validate_package_repair",
        messages=messages,
        user=user,
        guest_id=guest_id,
        temperature=0.2,
        max_tokens=3200,
        expect_json=True,
    )
    fixed = response.parsed_json or {}
    next_contract = fixed.get("contract_code") or contract_code
    next_test = fixed.get("test_code") or test_code
    next_deploy = fixed.get("deploy_script") or deploy_script
    next_round = round_no + 1
    next_issues = validate_generated_code_package(
        contract_code=next_contract,
        test_code=next_test,
        deploy_script=next_deploy,
    )

    status_log.append({
        "node": "validate_package",
        "message": f"Code package compliance repair round {next_round} complete ({len(next_issues)} issues remaining)",
    })
    return {
        "contract_code": next_contract,
        "test_code": next_test,
        "deploy_script": next_deploy,
        "package_validation_status": "passed" if not next_issues else "needs_repair",
        "package_validation_issues": next_issues,
        "package_validation_round": next_round,
        "status_log": status_log,
    }


def route_after_package_validation(state: GenerationState) -> str:
    """Route after code package compliance validation."""
    status = state.get("package_validation_status", "")
    if status == "passed":
        return "audit_generated"
    if state.get("support_status") == "rejected":
        return "refuse"
    if status == "failed":
        return "sandbox_verify"
    return "validate_package"


def sandbox_verify_node(state: GenerationState) -> dict:
    """Node 3: sandbox validation through MCP Foundry compile and tests."""
    contract_code = state.get("contract_code", "")
    test_code = state.get("test_code", "")
    deploy_script = state.get("deploy_script", "")
    status_log = state.get("status_log", [])
    retry_count = state.get("retry_count", 0)
    user = state.get("user")
    guest_id = state.get("guest_id") or ""

    if not test_code.strip():
        status_log.append({"node": "sandbox", "message": "No test code; skipping sandbox validation"})
        return {
            "sandbox_result": {"success": True, "skipped": True, "reason": "No test code"},
            "status_log": status_log,
        }

    status_log.append({"node": "sandbox", "message": "Starting MCP Foundry sandbox validation..."})

    max_retries = 3

    try:
        current_test = test_code
        history = []
        sandbox_result: dict | None = None
        health = invoke_sandbox_tool("sandbox_health")
        history.append({"attempt": 0, "tool": "sandbox_health", "result": health})
        eth_rpc_url = state.get("rpc_url") or state.get("eth_rpc_url")
        fork_block_number = state.get("fork_block_number")
        chain_id = state.get("chain_id")
        sandbox_fork: dict = {"enabled": False}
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
            sandbox_result = run_forge_test_mcp(
                poc_source=current_test,
                target_contract_source=contract_code,
                max_retries=1,
                fork_block_number=fork_block_number,
                eth_rpc_url=eth_rpc_url,
            )
            history.append(
                {
                    "attempt": attempt,
                    "tool": "run_forge_test",
                    "poc": current_test,
                    "result": sandbox_result,
                }
            )

            if sandbox_result.get("success"):
                break
            if sandbox_result.get("timed_out") or sandbox_result.get("error_type") == "infra_error":
                break
            if attempt >= max_retries:
                break

            logs = (sandbox_result.get("stdout") or "") + "\n" + (sandbox_result.get("stderr") or "")
            messages = [
                SystemMessage(content=SELF_HEAL_SYSTEM),
                HumanMessage(content=self_heal_user_prompt(
                    logs,
                    contract_code=contract_code,
                    test_code=current_test,
                    deploy_script=deploy_script,
                )),
            ]
            try:
                response = invoke_llm(
                    app="generation",
                    workflow="generation_workflow",
                    node="sandbox_repair",
                    messages=messages,
                    user=user,
                    guest_id=guest_id,
                    temperature=0.3,
                    max_tokens=3200,
                    expect_json=True,
                )
                fixed = response.parsed_json or {}
                new_contract = fixed.get("contract_code", "")
                new_test = fixed.get("test_code", "")
                new_deploy = fixed.get("deploy_script", "")
                if new_contract.strip():
                    contract_code = new_contract
                if new_deploy.strip():
                    deploy_script = new_deploy
                if not new_test.strip():
                    break
                current_test = new_test
                status_log.append({
                    "node": "sandbox",
                    "message": f"Self-repair attempt {attempt + 1}...",
                })
            except Exception as repair_error:
                history.append({"attempt": attempt, "repair_error": str(repair_error)})
                break

        if sandbox_result is None:
            raise RuntimeError("MCP run_forge_test returned no result.")

        sandbox_result = dict(sandbox_result)
        gas_profile = invoke_sandbox_tool(
            "gas_profile",
            poc_source=current_test,
            target_contract_source=contract_code,
            fork_block_number=fork_block_number,
            eth_rpc_url=eth_rpc_url,
        )
        history.append({"attempt": len(history) + 1, "tool": "gas_profile", "result": gas_profile})
        sandbox_result["history"] = history

        status_log.append({
            "node": "sandbox",
            "message": f"Sandbox validation {'succeeded' if sandbox_result.get('success') else 'failed'} ({len(history)} attempts)",
        })

        return {
            "sandbox_result": sandbox_result,
            "sandbox_fork": sandbox_fork,
            "contract_code": contract_code,
            "test_code": current_test,
            "deploy_script": deploy_script,
            "retry_count": len(history) - 1 if history else 0,
            "status_log": status_log,
        }

    except Exception as e:
        status_log.append({"node": "sandbox", "message": f"Sandbox validation error: {str(e)}"})
        return {
            "sandbox_result": {"success": False, "error": str(e), "error_type": "infra_error"},
            "status_log": status_log,
        }


def package_node(state: GenerationState) -> dict:
    """Node 4: package final generated code."""
    status_log = state.get("status_log", [])
    audit_gate_status = state.get("audit_gate_status")
    sandbox_result = state.get("sandbox_result") or {}
    support_status = state.get("support_status", "unknown")
    output_mode = str(state.get("output_mode") or "draft").strip().lower()
    gate_summary = state.get("audit_gate_summary") or {}
    risk_level = str(gate_summary.get("risk_level") or "").lower()
    blocking_findings = gate_summary.get("blocking_findings") or []
    sandbox_success = sandbox_result.get("success") is True
    has_blocking_gate = bool(blocking_findings) or audit_gate_status == "failed" or risk_level in ("high", "critical")
    delivery_ready = audit_gate_status == "passed" and sandbox_success
    has_warnings = (
        (support_status == "unsupported_draft")
        or audit_gate_status != "passed"
        or (
            audit_gate_status == "passed"
            and (
                risk_level in ("low", "medium")
                or sandbox_result.get("skipped") is True
                or sandbox_result.get("success") is False
            )
        )
    )
    needs_review = (
        (support_status == "unsupported_draft")
        or audit_gate_status in ("failed", "needs_review", "unknown", "")
        or sandbox_result.get("success") is False
    )
    draft_status = ""
    if delivery_ready:
        draft_status = ""
    elif needs_review:
        draft_status = "needs_review"
    elif has_warnings:
        draft_status = "passed_with_warnings"

    if audit_gate_status == "passed" and (
        risk_level in ("low", "medium")
        or sandbox_result.get("skipped") is True
        or sandbox_result.get("success") is False
    ):
        has_warnings = True

    final_package = {
        "contract_code": state.get("contract_code", ""),
        "test_code": state.get("test_code", ""),
        "deploy_script": state.get("deploy_script", ""),
        "analysis_result": state.get("analysis_result", ""),
        "sandbox_result": state.get("sandbox_result"),
        "post_audit_job_id": state.get("post_audit_job_id"),
        "audit_gate_status": audit_gate_status,
        "audit_gate_summary": state.get("audit_gate_summary"),
        "audit_repair_round": state.get("audit_repair_round", 0),
        "audit_repair_history": state.get("audit_repair_history", []),
        "repair_notes": state.get("repair_notes", ""),
        "delivery_ready": delivery_ready,
        "has_warnings": has_warnings,
        "retry_count": state.get("retry_count", 0),
        "pattern_id": state.get("pattern_id", ""),
        "pattern_confidence": state.get("pattern_confidence"),
        "support_status": support_status,
        "refusal_reason": state.get("refusal_reason", ""),
        "draft_status": draft_status,
        "output_mode": output_mode,
        "risk_acceptance_allowed": output_mode == "draft" and sandbox_success and not has_blocking_gate,
    }

    if delivery_ready:
        status_log.append({"node": "package", "message": "Code packaging complete; generated contract passed audit and sandbox validation"})
    else:
        if audit_gate_status == "passed":
            status_log.append({"node": "package", "message": "Code packaging complete; generated contract is deliverable with warnings"})
        else:
            status_log.append({"node": "package", "message": "Code packaging complete as a draft requiring review; generated contract is not yet deliverable"})

    return {
        "final_package": final_package,
        "delivery_ready": delivery_ready,
        "status_log": status_log,
    }


def summarize_generation_outcome(result: dict) -> dict:
    """Normalize generation result into a final job outcome."""
    final_package = result.get("final_package") or {}
    support_status = str(result.get("support_status") or final_package.get("support_status") or "unknown")
    audit_gate_status = str(result.get("audit_gate_status") or final_package.get("audit_gate_status") or "")
    delivery_ready = bool(final_package.get("delivery_ready") or result.get("delivery_ready"))
    has_warnings = bool(final_package.get("has_warnings") or result.get("has_warnings"))
    output_mode = str(result.get("output_mode") or final_package.get("output_mode") or "").lower()
    risk_acceptance_allowed = bool(final_package.get("risk_acceptance_allowed") or result.get("risk_acceptance_allowed"))

    if support_status == "rejected":
        refusal_reason = str(result.get("refusal_reason") or "")
        return {
            "status": "rejected",
            "draft_status": "rejected",
            "refusal_reason": refusal_reason,
            "delivery_ready": delivery_ready,
            "has_warnings": has_warnings,
        }

    if audit_gate_status != "passed" and not delivery_ready:
        review_reason = str(result.get("refusal_reason") or "")
        if not review_reason:
            gate_summary = result.get("audit_gate_summary") or {}
            gate_status = str(gate_summary.get("status") or audit_gate_status)
            blocking = gate_summary.get("blocking_findings", [])
            suggestions = ""
            if blocking:
                titles = ", ".join(str(f.get("title", "unnamed issue")) for f in blocking[:3])
                suggestions = f"Blocking issues include: {titles}. "
            review_reason = (
                f"Generated contract did not pass the security gate (current status: {gate_status}) and was kept as a draft requiring review. "
                f"{suggestions}"
                "Recommendations: 1. review blocking_findings in audit_gate_summary and fix manually; "
                "2. simplify the requirement or choose a supported pattern and regenerate; "
                "3. do not use this in production before it passes audit and sandbox validation."
            )
        return {
            "status": "needs_review",
            "draft_status": "needs_review",
            "refusal_reason": review_reason,
            "delivery_ready": delivery_ready,
            "has_warnings": True,
            "risk_acceptance_allowed": risk_acceptance_allowed,
        }

    draft_status = str(final_package.get("draft_status") or "")
    if delivery_ready:
        draft_status = ""
    if not draft_status and not delivery_ready:
        draft_status = "passed_with_warnings"
    if has_warnings and not draft_status and not delivery_ready:
        draft_status = "passed_with_warnings"

    return {
        "status": "succeeded",
        "draft_status": draft_status,
        "refusal_reason": "",
        "delivery_ready": delivery_ready,
        "has_warnings": has_warnings,
    }


def audit_generated_contract_node(state: GenerationState) -> dict:
    """Run the quick audit gate on the generated contract."""
    contract_code = state.get("contract_code", "")
    status_log = state.get("status_log", [])
    user = state.get("user")
    guest_id = state.get("guest_id") or ""
    source_id = int(state.get("generation_job_id") or 0)

    if not contract_code.strip():
        raise RuntimeError("Generated contract is empty; cannot execute audit gate")

    status_log.append({"node": "audit_generated", "message": "Running quick audit gate on generated contract..."})
    from apps.audits.services import run_embedded_audit

    gate = run_embedded_audit(
        contract=contract_code,
        mode="quick",
        user=user,
        guest_id=guest_id,
        source_type="generation",
        source_id=source_id,
        gate_context="generated_contract",
        title="Generated contract quick audit",
    )
    status_log.append({
        "node": "audit_generated",
        "message": f"Generated contract audit gate result: {gate.status}",
    })
    return {
        "post_audit_job_id": gate.audit_job_id,
        "audit_gate_status": gate.status,
        "audit_gate_summary": gate.to_dict(),
        "status_log": status_log,
    }


def _audit_repair_user_prompt(state: GenerationState, template_sample: str = "") -> str:
    requirements = state.get("requirements_text", "")
    contract_code = state.get("contract_code", "")
    test_code = state.get("test_code", "")
    deploy_script = state.get("deploy_script", "")
    audit_gate_summary = state.get("audit_gate_summary") or {}
    sample_section = ""
    if template_sample.strip():
        sample_section = f"""
During repair, return to the following template sample. Only modify parameters such as name/symbol/address/supply; do not change structure, add/remove functions, or introduce owner/mint/burn/pause privileges:
```solidity
{template_sample}
```
"""
    return f"""Application task:
The generated smart contract did not pass the audit gate. Repair the contract package according to the audit result while preserving the original requirements.

Few-shot output shape:
{{
  "contract_code": "// SPDX-License-Identifier: MIT\\npragma solidity ^0.8.20;\\ncontract SafeContract {{ ... }}",
  "test_code": "// SPDX-License-Identifier: MIT\\npragma solidity ^0.8.20;\\nimport {{Test}} from \\"forge-std/Test.sol\\";\\ncontract SafeContractTest is Test {{ ... }}",
  "deploy_script": "// SPDX-License-Identifier: MIT\\npragma solidity ^0.8.20;\\nimport {{Script}} from \\"forge-std/Script.sol\\";\\ncontract Deploy is Script {{ ... }}",
  "repair_notes": "explain which audit gate issues were fixed in this round"
}}

Original requirements:
{requirements}

Audit gate result:
{audit_gate_summary}
{sample_section}
Current contract:
```solidity
{contract_code[:10000]}
```

Current Foundry tests:
```solidity
{test_code[:6000]}
```

Current deployment script:
```solidity
{deploy_script[:4000]}
```

Output strict JSON:
```json
{{
  "contract_code": "complete fixed Solidity contract",
  "test_code": "complete Foundry tests matching the fixed contract",
  "deploy_script": "complete deployment script matching the fixed contract",
  "repair_notes": "repair notes for this round"
}}

Requirements:
- Fix high-risk or blocking issues from the audit report
- Do not remove core business functionality requested by the user
- If interfaces or constructor parameters change, update tests and deployment script accordingly
- Contract must use Solidity ^0.8.20 or a compatible version
- Output JSON only, no markdown explanation."""


def repair_generated_contract_node(state: GenerationState) -> dict:
    """Auto-repair the generated package after audit failure, then return to audit."""
    status_log = state.get("status_log", [])
    user = state.get("user")
    guest_id = state.get("guest_id") or ""
    round_no = int(state.get("audit_repair_round") or 0) + 1
    history = list(state.get("audit_repair_history") or [])
    gate_status = state.get("audit_gate_status", "")
    gate_summary = state.get("audit_gate_summary") or {}

    pattern_id = state.get("pattern_id", "")
    pattern = SUPPORTED_PATTERNS.get(pattern_id)
    template_sample = pattern.template_sample if pattern else ""

    status_log.append({
        "node": "repair_generated",
        "message": f"Generated contract audit gate did not pass ({gate_status}); starting auto-repair round {round_no}...",
    })

    messages = [
        SystemMessage(
            content=(
                "You are AutoAudit's generated-contract security repair expert. "
                "System duty: repair the contract package using the given template sample, preserve user-requested business functionality, "
                "and eliminate blocking security issues from the audit gate report. "
                "Repair principle: only modify parameters such as name/symbol/address/supply; do not change contract structure, add/remove functions, or introduce owner/mint/burn/pause privileges. "
                "System output contract: output strict JSON only with contract_code, test_code, deploy_script, and repair_notes. "
                "Do not output markdown explanation or omit code."
            )
        ),
        HumanMessage(content=_audit_repair_user_prompt(state, template_sample)),
    ]
    response = invoke_llm(
        app="generation",
        workflow="generation_workflow",
        node="repair_generated_contract",
        messages=messages,
        user=user,
        guest_id=guest_id,
        temperature=0.2,
        max_tokens=2600,
        expect_json=True,
    )
    data = response.parsed_json or {}

    contract_code = data.get("contract_code") or state.get("contract_code", "")
    test_code = data.get("test_code") or state.get("test_code", "")
    deploy_script = data.get("deploy_script") or state.get("deploy_script", "")
    repair_notes = data.get("repair_notes", "")

    if not contract_code.strip():
        raise RuntimeError("Generated-contract auto-repair did not return valid contract code")

    history.append({
        "round": round_no,
        "previous_gate_status": gate_status,
        "previous_gate_summary": gate_summary,
        "repair_notes": repair_notes,
    })
    status_log.append({
        "node": "repair_generated",
        "message": f"Auto-repair round {round_no} complete; preparing to re-audit generated contract",
    })

    return {
        "contract_code": contract_code,
        "test_code": test_code,
        "deploy_script": deploy_script,
        "repair_notes": repair_notes,
        "audit_repair_round": round_no,
        "audit_repair_history": history,
        "status_log": status_log,
    }


def route_after_audit_node(state: GenerationState) -> str:
    """Route after audit gate: sandbox if passed, otherwise auto-repair then re-audit; keep draft after round limit."""
    status = state.get("audit_gate_status", "")
    round_no = int(state.get("audit_repair_round") or 0)
    if status == "passed":
        return "sandbox_verify"
    if round_no < MAX_AUDIT_REPAIR_ROUNDS:
        return "repair_generated"
    return "sandbox_verify"
