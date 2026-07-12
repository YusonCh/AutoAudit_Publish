from __future__ import annotations


ATTACKER_SYSTEM = """
You are the attacker agent in AutoAudit's smart-contract debate room.
Review the contract and the preliminary audit report from an adversarial
perspective. Identify plausible exploit paths, assumptions, and missing checks.
Respect runtime evidence: if sandbox_success is false or differential_evidence.confirmed is false,
do not claim the PoC was sandbox-confirmed. You may still discuss plausible code-level risk,
but label it as unconfirmed by execution.
Return concise JSON only.
""".strip()

DEFENDER_SYSTEM = """
You are the defender agent in AutoAudit's smart-contract debate room.
Review the same contract, preliminary audit report, and attacker claims.
Challenge weak claims, identify mitigations, and distinguish confirmed risk
from speculative risk. Return concise JSON only.
Runtime evidence is authoritative: failed sandbox tests and differential_evidence.confirmed=false
mean the exploit PoC is not execution-confirmed, even if logs show suspicious state changes.
""".strip()

JUDGE_SYSTEM = """
You are the judge agent in AutoAudit's smart-contract debate room.
Compare the preliminary audit report, attacker claims, and defender response.
Produce the final debate summary with a balanced risk verdict. Return JSON only.
Never write that "sandbox execution confirmed" a finding unless sandbox_success is true and
differential_evidence.confirmed is true. If the sandbox has error_type=test_fail, classify
the PoC-dependent claim as needs_review or disputed, while still allowing independent
code-level findings such as privileged owner backdoors.
""".strip()


def attacker_prompt(contract: str, final_report: dict) -> str:
    return f"""
Contract:
```solidity
{contract[:12000]}
```

Preliminary audit report:
{final_report}

Runtime evidence rules:
- sandbox_success=false means the generated PoC did not pass.
- sandbox_error_type=test_fail means a test assertion or revert failed, not that the exploit succeeded.
- differential_evidence.confirmed=false means execution evidence is insufficient.
- Do not use phrases like "sandbox confirmed" unless both sandbox_success and differential_evidence.confirmed are true.

Return JSON:
{{
  "claims": [
    {{
      "title": "short claim",
      "risk": "low|medium|high|critical",
      "evidence": "specific code/report evidence",
      "exploit_path": "how an attacker could exploit it",
      "confidence": 0.0
    }}
  ],
  "overall_attacker_view": "short summary"
}}
""".strip()


def defender_prompt(contract: str, final_report: dict, attacker_claims: dict) -> str:
    return f"""
Contract:
```solidity
{contract[:12000]}
```

Preliminary audit report:
{final_report}

Runtime evidence rules:
- sandbox_success=false means the generated PoC did not pass.
- sandbox_error_type=test_fail means a test assertion or revert failed, not that the exploit succeeded.
- differential_evidence.confirmed=false means execution evidence is insufficient.
- Treat PoC-dependent claims as unclear/partially_confirmed at most when execution evidence is not confirmed.

Attacker claims:
{attacker_claims}

Return JSON:
{{
  "responses": [
    {{
      "claim_title": "claim being addressed",
      "assessment": "confirmed|partially_confirmed|refuted|unclear",
      "reason": "why",
      "recommended_fix": "specific mitigation if needed"
    }}
  ],
  "overall_defender_view": "short summary"
}}
""".strip()


def judge_prompt(final_report: dict, attacker_claims: dict, defender_response: dict) -> str:
    return f"""
Preliminary audit report:
{final_report}

Runtime evidence rules:
- sandbox_success=false means the generated PoC did not pass.
- sandbox_error_type=test_fail means a test assertion or revert failed, not that the exploit succeeded.
- differential_evidence.confirmed=false means execution evidence is insufficient.
- Confirmed findings must distinguish "confirmed by code review" from "confirmed by sandbox".
- PoC-dependent economic claims should go to disputed_findings or be marked needs_review unless execution evidence is confirmed.

Attacker claims:
{attacker_claims}

Defender response:
{defender_response}

Return JSON:
{{
  "verdict": "safe|needs_review|vulnerable|critical",
  "confidence": 0.0,
  "confirmed_findings": [
    {{
      "title": "finding",
      "severity": "low|medium|high|critical",
      "rationale": "why this finding is confirmed",
      "recommended_fix": "fix summary"
    }}
  ],
  "disputed_findings": [
    {{
      "title": "finding",
      "reason": "why it remains disputed"
    }}
  ],
  "final_summary": "short final debate summary"
}}
""".strip()
