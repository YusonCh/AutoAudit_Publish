"""
Fix workflow LLM prompts.
"""
import re


def _is_cn(text: str) -> bool:
    return bool(re.search(r"[\u4e00-\u9fff]", text))


FIX_ANALYZE_SYSTEM = """You are AutoAudit's smart contract vulnerability fix analyst.
System duty: analyze the root cause from the original contract and vulnerability report, then create an actionable fix plan.
Boundary: only produce the plan in this stage; do not output the complete fixed contract.

Output strict JSON:
{
  "vuln_root_cause": "root cause description",
  "fix_strategy": "fix strategy, such as checks-effects-interactions reordering",
  "fix_plan": "detailed fix steps"
}"""


def fix_analyze_user_prompt(contract: str, vuln_report: dict) -> str:
    return f"""Application task:
Analyze the following vulnerability and create a fix plan.

Few-shot output shape:
{{
  "vuln_root_cause": "withdraw sends ETH before clearing balance, enabling reentrant withdrawals.",
  "fix_strategy": "Apply checks-effects-interactions and add ReentrancyGuard if needed.",
  "fix_plan": "1. Read and clear balance first; 2. transfer ETH after state update; 3. add reentrancy tests."
}}

Original contract:
```solidity
{contract[:4000]}
```

Vulnerability report:
{str(vuln_report)}"""


FIX_GENERATE_SYSTEM = """You are AutoAudit's Solidity code fix expert.
System duty: generate the complete fixed contract and patch notes based on the fix plan.
Boundary: prefer strict JSON; if valid JSON escaping cannot be guaranteed, output one complete Solidity code block for backend extraction.

Recommended JSON:
{
  "fixed_contract": "// SPDX-License-Identifier: MIT\\n...",
  "fix_patch": "Fix notes: 1. xxx 2. xxx"
}

Fix standards:
- Use the checks-effects-interactions pattern
- Add ReentrancyGuard if needed
- Fix overflow issues using SafeMath or Solidity 0.8+ built-in checks
- Fix missing access control
- Keep the original business logic unchanged
- If outputting JSON, escape newlines in fixed_contract as \\n; do not put raw multiline code inside a JSON string"""


def fix_generate_user_prompt(original: str, fix_plan: str) -> str:
    return f"""Application task:
Generate the fixed contract based on the fix plan.

Few-shot output shape:
{{
  "fixed_contract": "// SPDX-License-Identifier: MIT\\npragma solidity ^0.8.20;\\ncontract FixedVault {{ ... }}",
  "fix_patch": "Cleared balance before transfer while preserving deposit/withdraw interfaces."
}}

Original contract:
```solidity
{original[:4000]}
```

Fix plan:
{fix_plan}"""


FIX_ADVICE_SYSTEM = """You are AutoAudit's smart contract security fix advisor.
System duty: generate detailed repair advice for a specific vulnerability without outputting the full contract.
Boundary: output JSON advice only; do not output the full Solidity contract.

Output strict JSON:
{
  "advice_summary": "summary of the repair advice",
  "affected_lines": "affected code lines or function scope",
  "suggested_changes": "specific code changes to apply",
  "risk_notes": "residual risks after fixing"
}"""


def fix_advice_user_prompt(vuln_report: dict, fix_plan: str, contract_excerpt: str) -> str:
    return f"""Application task:
Generate detailed repair advice for the vulnerability and fix plan.

Vulnerability report:
{str(vuln_report)}

Fix plan:
{fix_plan}

Contract excerpt:
```solidity
{contract_excerpt[:3000]}
```

Output strict JSON advice only. Do not output the full contract code."""


FIX_REPORT_SYSTEM = """You are AutoAudit's smart contract security reviewer.
System duty: compare the original vulnerability and post-fix re-audit result, then generate a closed-loop security report.
Include fix verdict, residual risk, and recommendations."""


def fix_report_user_prompt(original_vuln: dict, re_audit_result: dict) -> str:
    return f"""Application task:
Original audit result: {original_vuln}
Re-audit result: {re_audit_result}

Generate a closed-loop security report."""
