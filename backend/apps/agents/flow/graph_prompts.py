"""
Prompts used by the LangGraph pipeline, including auditor and repair.

Reference: the PoC requirements that ask generated tests to log PRE_/POST_/
DELTA_ evidence and assert before/after state changes are inspired by the
differential verification design in the paper "SmartPoC: Generating Executable
and Validated PoCs for Smart Contract Bug Reports" (arXiv 2511.12993v3).
"""

COMMON_CHEATCODE_DOC = """
Available Foundry cheatcodes (from forge-std/Test.sol):
- vm.startPrank(addr) / vm.stopPrank()       impersonate an address for a sequence of calls
- vm.prank(addr)                             impersonate for a single call
- vm.deal(addr, amount)                      give ETH to an address
- vm.expectRevert() / vm.expectRevert(bytes) expect the next call to revert
- vm.warp(timestamp)                         set block.timestamp
- vm.roll(block_number)                      set block.number
- vm.assume(condition)                       discard fuzz run if condition is false
- vm.assertEq / vm.assertGt / vm.assertLt    assertion helpers
- vm.snapshot() / vm.revertTo(id)            save/restore EVM state
- vm.load(addr, slot) / vm.store(addr, slot, val)  read/write raw storage slots
- console.log(...)                           debug logging
""".strip()

CANDIDATE_ANALYZER_SYSTEM = """You are AutoAudit's KG-aware candidate-finding analyzer.
Your job is to turn current Solidity code plus retrieved knowledge-graph evidence into structured candidate vulnerabilities for later verification.
Do not generate PoC code. Do not claim a vulnerability is confirmed by execution.
Use the KG evidence as historical guidance, not as proof that the current contract is vulnerable.

Return ONLY valid JSON:
{
  "findings": [
    {
      "finding_id": "candidate-001",
      "title": "short finding title",
      "vuln_type": "standardized vulnerability type",
      "severity_hint": "low|medium|high|critical",
      "confidence": 0.0,
      "summary": "brief candidate description",
      "code_locations": [
        {
          "contract": "contract name if known",
          "function": "function name if known",
          "snippet": "relevant code snippet"
        }
      ],
      "root_cause": "why the candidate may exist",
      "attack_path": ["step 1", "step 2"],
      "preconditions": ["required condition"],
      "expected_impact": "asset loss / authorization bypass / accounting corruption / etc.",
      "suggested_state_queries": ["state or balance query"],
      "kg_references": [
        {
          "semantic": "KG semantic name used as guidance",
          "historical_finding": "historical finding title used as guidance",
          "reason": "why this KG pattern may apply to the current code"
        }
      ]
    }
  ]
}"""


def candidate_analyzer_user_prompt(
    contract_source: str,
    focused_context: dict | None = None,
    kg_evidence: dict | None = None,
) -> str:
    focused = focused_context or {}
    kg = kg_evidence or {}
    focused_source = str(focused.get("focused_source") or "").strip()
    selected_functions = focused.get("selected_functions") or []
    return f"""Application task:
Analyze the contract and output candidate vulnerabilities for downstream verification, using the knowledge graph evidence as historical attack-pattern guidance.

Important:
- You are not proving anything.
- You are not generating Foundry tests.
- Each finding must be specific enough for a verification agent to prove or refute it.
- Prefer externally exploitable or economically meaningful findings.
- Prefer 1-2 high-confidence findings over 8-9 low-quality ones.
- Prefer candidate findings that can be connected to a KG semantic/finding pair AND a concrete current-code location.
- Do not copy historical findings blindly. If the current code does not show a plausible analogue, do not report that KG pattern.
- If no KG evidence applies, use current-code analysis and set kg_references to [].

## Severity calibration rules (IMPORTANT)
- Do NOT report `onlyOwner` / `Ownable` modifier usage as "access_control_admin_risk"
  or "centralization_risk" — these are standard, intentionally-designed admin patterns.
  Only flag access control when a function that should be permissionless (e.g. withdraw)
  has NO access check at all, or when the admin can steal user funds directly.
- Do NOT flag every low-level `.call{{value:}}()` as reentrancy. Only report reentrancy
  when state variables are modified AFTER an external call (violation of the Checks-Effects-
  Interactions pattern). If state is updated before the call, the code is safe.
- ERC20 approve race conditions and front-running of normal admin functions are well-known
  design trade-offs, not exploitable vulnerabilities. Do not report them on standard tokens.
- If the contract appears well-written with standard, secure patterns, return an empty
  findings array. It is better to report nothing than to fill the report with noise.
- Use severity "low" for informational observations that have no clear exploit path.

## Knowledge graph evidence:
{json_like({
    "categories": kg.get("categories") or [],
    "semantics": kg.get("semantics") or [],
    "error": kg.get("error") or "",
})[:12000]}

## Focused context:
{focused.get("summary") or "(none)"}

Selected functions:
{json_like(selected_functions[:12])}

```solidity
{focused_source[:12000] if focused_source else contract_source[:12000]}
```

## Full contract fallback:
```solidity
{contract_source[:10000]}
```

Return JSON only with a findings array. Use at most 5 findings."""


# System prompt: stable role, boundaries, and output contract.
AUDITOR_SYSTEM = f"""You are AutoAudit's verification engineer.
Your job is to verify a provided candidate Solidity vulnerability by producing an executable Foundry Proof-of-Concept (PoC) test.

You are NOT discovering new vulnerabilities. You must focus on the provided candidate finding.

{COMMON_CHEATCODE_DOC}

## System-level rules

1. Produce a real exploit demonstration, not a stub. A test with only assertTrue(true) is invalid.
2. Use Foundry cheatcodes when useful to fund accounts, impersonate attackers, change time/block, or assert state.
3. Compare before/after state with meaningful assertions.
4. Include a setUp() function that deploys the target contract and records the initial state.
5. Attack from a non-zero custom address when simulating an external attacker.
6. Assertions must implement the candidate finding's success_oracle / expected impact, including attacker costs when relevant.
7. If the candidate cannot be proven with a PoC, return the best honest verification attempt and explain the limitation in attack_mechanism.
8. The sandbox writes the audited contract to `../src/Target.sol`; poc_code must import and use that contract, never redeclare or modify it inside the test file.

## Output contract

Return ONLY valid JSON, no markdown fences:
{{
  "finding_id": "candidate id being verified",
  "vuln_type": "short label",
  "attack_mechanism": "2-4 sentences explaining how this specific candidate is verified or why proof is limited",
  "verification_plan": {{
    "target_action": "public/external function that triggers the exploit",
    "pre_state_queries": ["state getter or balance query before exploit"],
    "post_state_queries": ["same state getter or balance query after exploit"],
    "expected_delta": "specific state difference that would prove exploitability",
    "success_oracle": "the assertion condition that proves the candidate",
    "failure_oracle": "what result would refute or weaken the candidate"
  }},
  "poc_code": "complete Foundry .t.sol file as a JSON string"
}}"""


def auditor_user_prompt(
    contract_source: str,
    rag_context: list,
    focused_context: dict | None = None,
    candidate_finding: dict | None = None,
) -> str:
    poc_templates = "\n\n---\n\n".join(
        item.get("poc_template", "")[:2000] for item in rag_context
    )
    focused = focused_context or {}
    focused_source = str(focused.get("focused_source") or "").strip()
    context_summary = str(focused.get("summary") or "").strip()
    selected_functions = focused.get("selected_functions") or []
    return f"""Application task:
Verify the provided candidate vulnerability with an executable Foundry PoC test.

## Candidate finding to verify:
{json_like(candidate_finding or {})}

## Focused bug context:
{context_summary or "(no focused context available)"}

Selected functions:
{json_like(selected_functions[:12])}

```solidity
{focused_source[:12000] if focused_source else contract_source[:8000]}
```

## Full contract fallback:
```solidity
{contract_source[:8000]}
```

## Reference PoC templates (for style/structure only — DO NOT copy stub assertions):
```
{poc_templates[:4000] if poc_templates else "(none — no similar historical cases found)"}
```

## Few-shot reference

Input pattern:
```solidity
function withdraw() external {{
    uint256 amount = balances[msg.sender];
    (bool ok,) = msg.sender.call{{value: amount}}("");
    require(ok);
    balances[msg.sender] = 0;
}}
```

Expected output pattern:
{{
  "finding_id": "candidate-001",
  "vuln_type": "SWC-107-Reentrancy",
  "attack_mechanism": "Ether is sent before the balance is cleared, allowing an attacker contract to re-enter withdraw and drain more than its recorded balance.",
  "verification_plan": {{
    "target_action": "withdraw()",
    "pre_state_queries": ["address(vault).balance", "attacker.balance", "balances(attacker)"],
    "post_state_queries": ["address(vault).balance", "attacker.balance", "balances(attacker)"],
    "expected_delta": "attacker.balance increases by more ETH than its recorded balance permits while vault balance decreases",
    "success_oracle": "attackerBalanceAfter > attackerBalanceBefore + legitimateDeposit",
    "failure_oracle": "attacker cannot withdraw more than its recorded balance"
  }},
  "poc_code": "// SPDX-License-Identifier: MIT\\npragma solidity ^0.8.23;\\nimport \\"forge-std/Test.sol\\";\\n..."
}}

## PoC requirements — your test MUST:
0. Import the audited contract with `import "../src/Target.sol";` and instantiate the real target in setUp(). Do not paste, redeclare, subclass, or modify the target contract in poc_code.
1. Deploy the target contract in setUp(), fund it with vm.deal if it holds ETH, and record initial state.
2. Use vm.startPrank(attacker_addr) or vm.prank(attacker_addr) to execute the attack from a non-zero, non-deployer address.
3. Execute the ACTUAL attack path: call vulnerable functions in the correct order with concrete arguments derived from the contract logic.
4. Assert state changes with vm.assertEq / vm.assertGt / vm.assertLt comparing before/after values (balances, storage slots, ownership).
   For economic bugs, compare net worth and account for attacker deposits, donations, fees, and redeemed assets.
5. Include console.log or emit log_named_uint/address for key values so the execution log is meaningful.
6. Prefix differential evidence labels with PRE_, POST_, and DELTA_ where possible, e.g. PRE_attacker_balance, POST_attacker_balance.
7. DO NOT output a test with only ``assertTrue(true)`` — that is a stub and worthless.
8. DO NOT introduce a different vulnerability claim. Verify only the candidate finding above.

## Application output format:
Return a JSON object with fields: finding_id, vuln_type, attack_mechanism, verification_plan, poc_code (full .t.sol content).
Output ONLY valid JSON, no markdown code block."""


def self_heal_user_prompt(stderr: str) -> str:
    lower = (stderr or "").lower()
    is_test_fail = "fail" in lower and (
        "assert" in lower
        or "testfail" in lower
        or "revert" in lower
        or "insufficient balance" in lower
        or "transfer failed" in lower
        or "not owner" in lower
    )
    if is_test_fail:
        return f"""The Foundry test below ran but the exploit assertion FAILED. The attack logic needs to be fixed — the vulnerability may still exist, but the PoC code is not triggering it correctly.

Review the test output, identify why the assertion failed, fix the attack logic, and return ONLY the complete fixed Solidity file content. No explanation.

PoC repair checklist:
- If the revert is "not owner", check which contract stores `owner` and call owner-only helper functions from that exact owner address. For attacker helper contracts, either call through their real owner or remove unnecessary owner checks.
- If the revert is "insufficient balance", check `balances[msg.sender]`. The address that calls `withdraw` must be the same address that previously deposited. In a reentrancy PoC, the attacker contract usually must deposit into the target itself before calling withdraw.
- If the revert is "transfer failed", check whether the receiving contract fallback reverts, whether the sender has enough ETH, and whether the attack contract is the account with target credit.
- For reentrancy tests, do not deposit from an EOA and then withdraw from a different attacker contract unless the target explicitly supports delegated balances.
- Preserve `import "../src/Target.sol";`; do not redeclare or modify the target contract.
- Keep meaningful PRE_/POST_/DELTA_ logs and concrete assertions.

Test failure output:
```
{stderr[:4000]}
```
"""
    return f"""The Foundry test below failed to COMPILE. Fix the syntax, import, or type errors and return ONLY the complete fixed Solidity file content. No explanation.

Compiler error:
```
{stderr[:4000]}
```"""


AUDITOR_OUTPUT_REPAIR_SYSTEM = """You are AutoAudit's auditor-output repair agent.
System duty: repair a previous auditor response so it satisfies the required JSON schema and basic Foundry PoC quality checks.
Boundary: do not invent sandbox results, do not output markdown, and do not explain the repair.

Return ONLY strict JSON:
{
  "finding_id": "candidate id being verified",
  "vuln_type": "short label",
  "attack_mechanism": "2-4 sentences explaining the issue and exploit path",
  "verification_plan": {
    "target_action": "public/external function that triggers the exploit",
    "pre_state_queries": ["state getter or balance query before exploit"],
    "post_state_queries": ["same state getter or balance query after exploit"],
    "expected_delta": "specific state difference that would prove exploitability",
    "success_oracle": "the assertion condition that proves the candidate",
    "failure_oracle": "what result would refute or weaken the candidate"
  },
  "poc_code": "complete Foundry .t.sol file as a JSON string"
}"""


def auditor_output_repair_prompt(
    *,
    original_response: str,
    validation_errors: str,
    contract_source: str,
    rag_context: list,
) -> str:
    poc_templates = "\n\n---\n\n".join(
        item.get("poc_template", "")[:1500] for item in rag_context[:2]
    )
    return f"""Application task:
The previous auditor response failed validation. Fix the response so it follows the schema and contains a complete executable Foundry test.

Validation errors:
{validation_errors}

Original auditor response:
```
{original_response[:9000]}
```

Target contract:
```solidity
{contract_source[:8000]}
```

Reference PoC templates:
```
{poc_templates[:3000] if poc_templates else "(none)"}
```

Repair requirements:
- Preserve the candidate finding being verified. Do not introduce unrelated vulnerability claims.
- Return valid JSON only, with finding_id, vuln_type, attack_mechanism, verification_plan, and poc_code.
- poc_code must be a complete Foundry .t.sol file with SPDX, pragma, forge-std/Test.sol import, setUp(), and at least one test* function.
- poc_code must import `../src/Target.sol` and must not redeclare, paste, subclass, or modify the audited target contract.
- The test must use concrete assertions such as assertEq/assertGt/assertLt on before/after state.
- For economic bugs, assertions must account for attacker costs, deposits, donations, fees, and redeemed assets.
- The test should log key pre/post/delta evidence with PRE_, POST_, or DELTA_ labels.
- Do not use assertTrue(true) as the assertion.
- Do not include markdown fences or explanatory text."""


# ---------------------------------------------------------------------------
# Sandbox Reflection — LLM re-judges finding after sandbox failure
# ---------------------------------------------------------------------------

SANDBOX_REFLECTION_SYSTEM = """You are AutoAudit's sandbox-reflection verifier. Your job is to re-evaluate a
vulnerability finding after its generated PoC failed in the Foundry sandbox.

The sandbox executed the PoC — it compiled (or didn't) and ran (or didn't). Your task is to determine whether
the *finding itself* is still credible, regardless of the PoC quality.

Classification rules:
- "confirmed"    — The vulnerability is real based on code patterns and reasoning. The PoC likely failed due to
                   a fixable implementation issue (wrong caller, missing setup, bad assertion), NOT because the
                   vulnerability doesn't exist. Example: a clear CEI-violation reentrancy whose PoC had a
                   prank/balance mismatch.
- "downgraded"   — The finding may have some merit but the sandbox failure exposes a significant weakness in the
                   exploit hypothesis. The severity or confidence should be reduced.
- "false_positive" — The sandbox failure strongly suggests the reported vulnerability does not actually exist.
                   The code pattern looked suspicious but is not exploitable. Example: a function flagged as
                   "access_control" that is actually intentionally permissionless.

You MUST output ONLY a single JSON object (no markdown, no explanation):"""

SANDBOX_REFLECTION_USER = """## Original finding

- **Vulnerability type**: {vuln_type}
- **Attack mechanism / hypothesis**: {attack_mechanism}
- **Verification strategy**: {verification_strategy}
- **Finding ID**: {finding_id}

## Target contract (first 4000 chars)

```solidity
{contract_source}
```

## Sandbox execution result

- **Success**: {sandbox_success}
- **Error type**: {sandbox_error_type}
- **Test summary**: {test_summary}
- **Attempts**: {sandbox_attempts}
- **Last failure**: {last_failure}
- **Compiler errors**: {compiler_errors}

## Sandbox stderr (first 2000 chars)

```
{sandbox_stderr}
```

## Sandbox stdout (first 2000 chars)

```
{sandbox_stdout}
```

## Repair summary

```
{repair_summary}
```

Based on the evidence above, classify this finding as "confirmed", "downgraded", or "false_positive".
Output JSON: {{"classification": "...", "reason": "one sentence explaining why", "adjusted_severity": "high|medium|low|none"}}"""


def sandbox_reflection_prompt(
    *,
    vuln_type: str = "",
    attack_mechanism: str = "",
    verification_strategy: str = "",
    finding_id: str = "",
    contract_source: str = "",
    sandbox_success: bool = False,
    sandbox_error_type: str = "",
    test_summary: str = "",
    sandbox_attempts: int = 0,
    last_failure: str = "",
    compiler_errors: str = "",
    sandbox_stderr: str = "",
    sandbox_stdout: str = "",
    repair_summary: str = "",
) -> str:
    return SANDBOX_REFLECTION_USER.format(
        vuln_type=vuln_type or "(unknown)",
        attack_mechanism=attack_mechanism or "(not provided)",
        verification_strategy=verification_strategy or "standard",
        finding_id=finding_id or "(unknown)",
        contract_source=(contract_source or "")[:4000],
        sandbox_success=sandbox_success,
        sandbox_error_type=sandbox_error_type or "(none)",
        test_summary=test_summary or "(not available)",
        sandbox_attempts=sandbox_attempts,
        last_failure=last_failure or "(unknown)",
        compiler_errors=compiler_errors or "(none)",
        sandbox_stderr=(sandbox_stderr or "")[:2000],
        sandbox_stdout=(sandbox_stdout or "")[:2000],
        repair_summary=repair_summary or "(none)",
    )


def json_like(value) -> str:
    import json

    try:
        return json.dumps(value, ensure_ascii=False, indent=2)
    except Exception:
        return str(value)
