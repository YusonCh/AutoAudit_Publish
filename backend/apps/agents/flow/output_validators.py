from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ValidationIssue:
    code: str
    message: str

    def to_text(self) -> str:
        return f"{self.code}: {self.message}"


def validate_audit_output(parsed: dict[str, Any], *, raw_content: str = "") -> list[ValidationIssue]:
    """Validate the auditor JSON before it enters the sandbox node."""
    issues: list[ValidationIssue] = []

    if not parsed:
        issues.append(
            ValidationIssue(
                "missing_json_object",
                "The auditor response must be a valid JSON object, not plain text or markdown.",
            )
        )

    vuln_type = str(parsed.get("vuln_type") or "").strip()
    attack_mechanism = str(parsed.get("attack_mechanism") or "").strip()
    verification_plan = parsed.get("verification_plan")
    poc_code = str(parsed.get("poc_code") or "").strip()

    if not vuln_type:
        issues.append(ValidationIssue("missing_vuln_type", "Field vuln_type is required."))
    if not attack_mechanism:
        issues.append(
            ValidationIssue("missing_attack_mechanism", "Field attack_mechanism is required.")
        )
    elif len(attack_mechanism) < 40:
        issues.append(
            ValidationIssue(
                "attack_mechanism_too_short",
                "attack_mechanism should explain the vulnerability and exploit path in 2-4 sentences.",
            )
        )
    if not isinstance(verification_plan, dict):
        issues.append(
            ValidationIssue(
                "missing_verification_plan",
                "Field verification_plan is required and should describe target_action, pre_state_queries, post_state_queries, and expected_delta.",
            )
        )
    else:
        if not str(verification_plan.get("target_action") or "").strip():
            issues.append(
                ValidationIssue(
                    "missing_target_action",
                    "verification_plan.target_action should name the exploit-triggering function/action.",
                )
            )
        if not str(verification_plan.get("expected_delta") or "").strip():
            issues.append(
                ValidationIssue(
                    "missing_expected_delta",
                    "verification_plan.expected_delta should describe the state change that proves exploitability.",
                )
            )
        if not str(verification_plan.get("success_oracle") or "").strip():
            issues.append(
                ValidationIssue(
                    "missing_success_oracle",
                    "verification_plan.success_oracle should describe the assertion that proves the candidate finding.",
                )
            )

    if not poc_code:
        issues.append(ValidationIssue("missing_poc_code", "Field poc_code is required."))
        return issues

    issues.extend(validate_foundry_poc(poc_code))
    return issues


def validate_foundry_poc(poc_code: str) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []
    code = poc_code or ""
    compact = re.sub(r"\s+", "", code)

    if len(code.strip()) < 220:
        issues.append(
            ValidationIssue(
                "poc_too_short",
                "poc_code is too short to be a complete executable Foundry test.",
            )
        )
    if "// SPDX-License-Identifier:" not in code:
        issues.append(
            ValidationIssue("missing_spdx", "poc_code should include an SPDX license header.")
        )
    if not re.search(r"pragma\s+solidity\s+[\^>=<0-9.]+", code):
        issues.append(
            ValidationIssue("missing_pragma", "poc_code must include a Solidity pragma.")
        )
    if "forge-std/Test.sol" not in code:
        issues.append(
            ValidationIssue(
                "missing_foundry_import",
                'poc_code must import "forge-std/Test.sol".',
            )
        )
    if not re.search(r"\bis\s+Test\b", code):
        issues.append(
            ValidationIssue("missing_test_inheritance", "The test contract should inherit Test.")
        )
    if not re.search(r"\bfunction\s+setUp\s*\(", code):
        issues.append(
            ValidationIssue("missing_setup", "poc_code must include a setUp() function.")
        )
    if not re.search(r"\bfunction\s+test\w*\s*\(", code):
        issues.append(
            ValidationIssue(
                "missing_test_function",
                "poc_code must include at least one Foundry test function named test*.",
            )
        )

    meaningful_assertions = (
        "assertEq(",
        "assertGt(",
        "assertGe(",
        "assertLt(",
        "assertLe(",
        "assertNotEq(",
    )
    has_meaningful_assertion = any(token in code for token in meaningful_assertions)
    if "assertTrue(true)" in compact or ("assertTrue(" in code and not has_meaningful_assertion):
        issues.append(
            ValidationIssue(
                "stub_assertion",
                "Do not use assertTrue(true) or only a generic assertTrue; compare concrete before/after state.",
            )
        )
    if not has_meaningful_assertion:
        issues.append(
            ValidationIssue(
                "missing_meaningful_assertion",
                "poc_code must use meaningful assertions such as assertEq/assertGt/assertLt on state or balances.",
            )
        )

    if not re.search(r"\bvm\.(startPrank|prank)\s*\(", code):
        issues.append(
            ValidationIssue(
                "missing_attacker_prank",
                "poc_code should use vm.prank or vm.startPrank to execute from an attacker address.",
            )
        )
    return issues


def issues_to_prompt(issues: list[ValidationIssue]) -> str:
    if not issues:
        return "(none)"
    return "\n".join(f"- {issue.to_text()}" for issue in issues)
