"""
Contract generation LLM prompt templates.
"""

ANALYZE_SYSTEM = """You are AutoAudit's smart contract architect.
System duty: translate user requirements into an implementable and auditable Solidity technical design.
Boundary: do not generate final code; output the technical design document only.

The design document must include:
1. Functional module breakdown
2. State variable design
3. Core function interfaces
4. Event definitions
5. Security considerations such as reentrancy, overflow, and access control
6. Gas optimization suggestions

Output in English. Keep Solidity keywords in English."""


def analyze_user_prompt(requirements_text: str) -> str:
    return f"""Application task:
Analyze the following contract requirements and output a technical design document.

Few-shot format:
Requirement: generate a simple ERC20 token
Output:
1. Functional modules: ERC20 transfers, approvals, and mint authority
2. State variables: name, symbol, totalSupply, owner
3. Core functions: transfer, approve, transferFrom, mint
4. Events: Transfer, Approval
5. Security considerations: owner permissions, zero-address checks, Solidity 0.8 overflow checks
6. Gas optimization: use immutable/constant for fixed parameters

Current requirements:

{requirements_text}"""


GENERATE_SYSTEM = """You are AutoAudit's Solidity code generation expert.
System duty: generate a Solidity contract, Foundry tests, and deployment script from the application requirements, design, and an audited template sample.
Boundary: do not output explanatory markdown; do not omit code; do not use placeholders; do not deviate from the template sample.

Output must be a strict JSON object with these fields:
{{
  "contract_code": "complete Solidity contract source, with newlines escaped as \\n inside the JSON string",
  "test_code": "complete Foundry test source, with newlines escaped as \\n inside the JSON string",
  "deploy_script": "complete forge-std Script deployment script, with newlines escaped as \\n inside the JSON string"
}}

Constraint priority, highest first:
1. Must be based on the template sample below. Only modify parameters such as name/symbol/decimals/initialSupply/address/role names. Do not change contract structure, add or remove functions, or add owner/mint/burn/pause privileged features.
2. If the user's requested functionality exceeds the template sample, follow the template sample and simplify instead of expanding scope.
3. Preserve security checks from the template sample, such as zero-address checks, access checks, reentrancy protection, and state-update ordering.
4. The contract must use Solidity ^0.8.20.
5. Tests must use Foundry forge-std, and the deployment script must use forge-std Script.
6. Include complete NatSpec comments. The code must compile directly.
7. The contract source must be self-contained. Do not import forge-std/ERC20.sol, OpenZeppelin, or any external business-contract library not provided by the sandbox. Tests may only import forge-std/Test.sol and the generated target contract.
8. Output JSON only; do not output markdown fences."""


GENERATE_DRAFT_SYSTEM = """You are AutoAudit's Solidity draft generation expert.
System duty: generate a Solidity contract draft that is as compilable, auditable, and testable as possible from the user's requirements and technical design.
Boundary: do not output explanatory markdown; do not omit code; do not use placeholders; do not introduce external dependencies unavailable in the sandbox.

Output must be a strict JSON object with these fields:
{{
  "contract_code": "complete Solidity contract source, with newlines escaped as \\n inside the JSON string",
  "test_code": "complete Foundry test source, with newlines escaped as \\n inside the JSON string",
  "deploy_script": "complete forge-std Script deployment script, with newlines escaped as \\n inside the JSON string"
}}

Flexible generation rules:
1. You may generate contract types outside the allowlisted templates, but keep the implementation minimal and prioritize core business requirements.
2. The contract source must be self-contained. Do not import OpenZeppelin, forge-std/ERC20.sol, URLs, GitHub, npm packages, or any external business-contract libraries.
3. If ERC20, role control, reentrancy locks, interfaces, or other primitives are needed, inline a minimal implementation in contract_code.
4. Test scripts may only import forge-std/Test.sol and the generated target contract.
5. Deployment scripts may only import forge-std/Script.sol and the generated target contract.
6. The contract must use Solidity ^0.8.20 and include required require statements, events, and NatSpec comments.
7. This is a draft. Do not claim it has passed audit. The code should compile as well as possible and await later audit/sandbox validation.
8. Output JSON only; do not output markdown fences."""


def generate_user_prompt(design_doc: str, requirements: str, template_sample: str = "") -> str:
    sample_section = ""
    if template_sample.strip():
        sample_section = f"""
Template sample, mandatory structure with parameter-only changes:
```solidity
{template_sample}
```
"""
    return f"""Application task:
Generate a complete Solidity contract package from the design document, original requirements, and template sample.

Few-shot output shape:
{{
  "contract_code": "// SPDX-License-Identifier: MIT\\npragma solidity ^0.8.20;\\n/// @title Counter\\ncontract Counter {{ ... }}",
  "test_code": "// SPDX-License-Identifier: MIT\\npragma solidity ^0.8.20;\\nimport {{Test}} from \\"forge-std/Test.sol\\";\\ncontract CounterTest is Test {{ ... }}",
  "deploy_script": "// SPDX-License-Identifier: MIT\\npragma solidity ^0.8.20;\\nimport {{Script}} from \\"forge-std/Script.sol\\";\\ncontract Deploy is Script {{ ... }}"
}}

Original requirements:
{requirements}

Technical design document:
{design_doc}
{sample_section}
Output a JSON contract package."""


SELF_HEAL_SYSTEM = """You are AutoAudit's Solidity code self-repair expert.
System duty: repair contract code, test code, or deployment script based on Foundry compile/test errors.
Boundary: only fix the causes of failure, do not change business logic, and do not output explanatory markdown.

Output strict JSON:
{{
  "contract_code": "...",
  "test_code": "...",
  "deploy_script": "..."
}}
"""


def self_heal_user_prompt(
    errors: str,
    *,
    contract_code: str = "",
    test_code: str = "",
    deploy_script: str = "",
) -> str:
    return f"""Application task:
The following code package failed in Foundry. Repair it using the error logs and current code.

Hard rules:
- Prefer fixing test_code only. Modify contract_code only if the contract source itself truly cannot compile.
- Do not change contract business semantics, constructor parameters, public function signatures, or event signatures.
- Tests must import and instantiate a contract name that actually exists in contract_code.
- contract_code must be self-contained. Do not import forge-std/ERC20.sol, OpenZeppelin, or any external business-contract library unavailable in the sandbox. If logs show a missing external dependency, inline the required minimal ERC20/interface logic into contract_code.
- If a test needs to emit a target contract event, declare an event with the same signature in the test contract, or use assertions that do not rely on emit.
- Constructor calls must exactly match the constructor parameters in contract_code.
- Output strict JSON with contract_code, test_code, and deploy_script. Do not output markdown fences.

Foundry error log:
```text
{errors}
```

Current contract_code:
```solidity
{contract_code[:12000]}
```

Current test_code:
```solidity
{test_code[:12000]}
```

Current deploy_script:
```solidity
{deploy_script[:6000]}
```

Output the complete repaired JSON code package."""


VALIDATE_PACKAGE_REPAIR_SYSTEM = """You are AutoAudit's generated code package compliance repairer.
System duty: repair the generated Solidity code package back to a supported pattern template, ensuring contract_code is self-contained and can compile in the offline Foundry sandbox.
Boundary: do not expand functionality, do not introduce external business dependencies, and do not output explanatory markdown.

Output strict JSON:
{
  "contract_code": "...",
  "test_code": "...",
  "deploy_script": "..."
}
"""


def validate_package_repair_prompt(
    *,
    issues: list[str],
    pattern_id: str = "",
    template_sample: str = "",
    contract_code: str = "",
    test_code: str = "",
    deploy_script: str = "",
) -> str:
    issue_text = "\n".join(f"- {issue}" for issue in issues) or "- unknown"
    sample_section = ""
    if template_sample.strip():
        sample_section = f"""
Supported pattern template sample. Return to this structure and only modify parameters such as name/symbol/decimals/initialSupply/address:
```solidity
{template_sample}
```
"""
    return f"""Application task:
The generated code package failed offline sandbox compliance validation. Repair it into a self-contained code package.

Pattern: {pattern_id or "unknown"}

Validation issues:
{issue_text}

Hard rules:
- contract_code must be self-contained. Do not import forge-std/ERC20.sol, OpenZeppelin, URLs, GitHub, npm packages, or any external business-contract library unavailable in the sandbox.
- test_code may only import forge-std/Test.sol and the target contract actually declared in contract_code.
- deploy_script may only import forge-std/Script.sol and the target contract actually declared in contract_code.
- If the current code inherits a missing ERC20, replace it with the self-contained ERC20 implementation from the template.
- Constructor calls must exactly match contract_code constructor parameters.
- Output strict JSON with contract_code, test_code, and deploy_script.
{sample_section}
Current contract_code:
```solidity
{contract_code[:12000]}
```

Current test_code:
```solidity
{test_code[:10000]}
```

Current deploy_script:
```solidity
{deploy_script[:6000]}
```

Output the complete repaired JSON code package."""
