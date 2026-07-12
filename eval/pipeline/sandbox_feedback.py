"""
eval/pipeline/sandbox_feedback.py — Iterative PoC refinement via sandbox feedback.

When a PoC fails to compile or pass tests, this module sends the error output
back to an LLM for refinement, retrying up to max_retries times. This implements
the "agent" loop described in the design: sandbox verification feedback → LLM
re-evaluation → refined detection.

Inspired by sandbox/runner.py:run_with_repair() and
backend/apps/agents/flow/nodes.py:sandbox_reflection_node.
"""

from __future__ import annotations

import os
import re
import sys
import time
from pathlib import Path
from typing import Any

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))


# ---------------------------------------------------------------------------
# LLM repair prompt
# ---------------------------------------------------------------------------

_POC_REPAIR_SYSTEM = """You are a Solidity Foundry testing expert. Your task is to fix
a failing PoC (Proof of Concept) test file so it compiles and successfully
demonstrates the vulnerability.

Common issues to fix:
1. Import paths — use relative imports like `import "../src/Target.sol";`
2. Solidity version — match the pragma to the target contract
3. Function signatures — ensure calls match the actual contract interface
4. Constructor arguments — pass correct parameters
5. Assertion logic — ensure the exploit actually demonstrates state change
6. Missing interfaces — add IERC20, IERC721 stub interfaces if needed
7. forge-std — import using `import "forge-std/Test.sol";`

Return ONLY the fixed Solidity test code in a ```solidity code block. Do not
include explanations."""

_POC_REPAIR_USER = """The following Foundry PoC test FAILED.

## Target Contract
```solidity
{target_code}
```

## Current PoC (failing)
```solidity
{poc_code}
```

## Error Output (stderr):
```
{stderr}
```

## Standard Output (stdout):
```
{stdout}
```

## Vulnerability Type
{vuln_type}

Fix the PoC to correctly demonstrate this vulnerability. Return ONLY the fixed
Solidity code in a ```solidity code block. Do not include any explanation."""


_REFLECTION_SYSTEM = """You are a smart contract security expert. A vulnerability
detection was made but the PoC sandbox execution FAILED. Your task is to re-evaluate
whether the detected vulnerability type is still valid.

Consider:
1. Does the contract actually have this vulnerability even if the PoC failed?
2. Was the vulnerability type misidentified?
3. Should the confidence be adjusted based on the sandbox result?

Respond ONLY with a JSON object:
{
  "re_evaluated_type": "string (the vulnerability type, or None if false positive)",
  "confidence_adjustment": "confirmed|downgraded|false_positive",
  "reasoning": "brief explanation"
}"""

_REFLECTION_USER = """## Original Detection
Type: {detected_type}
Confidence: {confidence:.2f}

## Contract Code
```solidity
{code}
```

## Sandbox Result
- Compile success: {compile_success}
- Test passed: {test_passed}
- Error: {error_summary}

Re-evaluate whether the vulnerability type `{detected_type}` is correct."""


# ---------------------------------------------------------------------------
# SandboxFeedbackLoop
# ---------------------------------------------------------------------------


class SandboxFeedbackLoop:
    """Iterative PoC refinement loop using sandbox error feedback.

    Usage:
        loop = SandboxFeedbackLoop(model="deepseek-v4-pro")
        result = loop.run_with_feedback(
            source_code="pragma solidity ...",
            detected_type="Reentrancy",
            initial_poc="// SPDX ...",
            target_code="pragma solidity ...",
        )
    """

    def __init__(
        self,
        model: str = "deepseek-v4-pro",
        api_key: str | None = None,
        base_url: str | None = None,
        max_retries: int = 3,
    ) -> None:
        self.model = model
        self.api_key = api_key
        self.base_url = base_url
        self.max_retries = max_retries
        self._client: Any = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def run_with_feedback(
        self,
        source_code: str,
        detected_type: str,
        detection_confidence: float = 0.5,
        initial_poc: str = "",
        execute_fn: callable | None = None,
    ) -> dict[str, Any]:
        """Run PoC with iterative refinement.

        Args:
            source_code: The target contract source
            detected_type: Detected vulnerability type
            detection_confidence: Initial confidence in the detection
            initial_poc: Initial PoC code (can be empty)
            execute_fn: Function that takes (code, poc) → {compile_success, test_passed, stdout, stderr}
                        If None, returns without sandbox execution

        Returns:
            dict with keys:
                final_verdict: "sandbox_verified" | "sandbox_failed" | "false_positive" | "downgraded"
                iterations: number of iterations used
                sandbox_results: list of per-iteration results
                refined_poc: final PoC code
                re_evaluated_type: updated vulnerability type (after reflection)
                confidence_adjustment: "confirmed" | "downgraded" | "false_positive"
                reflection_reasoning: LLM's reasoning for re-evaluation
        """
        result: dict[str, Any] = {
            "final_verdict": "not_executed",
            "iterations": 0,
            "sandbox_results": [],
            "refined_poc": initial_poc,
            "re_evaluated_type": detected_type,
            "confidence_adjustment": "confirmed",
            "reflection_reasoning": "",
        }

        if not execute_fn or not initial_poc:
            # Skip sandbox — reflect based on code alone
            reflection = self._reflect_on_code(source_code, detected_type, detection_confidence)
            result["final_verdict"] = reflection.get("confidence_adjustment", "confirmed")
            result["re_evaluated_type"] = reflection.get("re_evaluated_type", detected_type)
            result["reflection_reasoning"] = reflection.get("reasoning", "")
            result["confidence_adjustment"] = reflection.get("confidence_adjustment", "confirmed")
            return result

        # Iterative refinement loop
        current_poc = initial_poc
        for iteration in range(self.max_retries):
            result["iterations"] = iteration + 1

            # Execute PoC
            sb_result = execute_fn(source_code, current_poc)
            result["sandbox_results"].append(sb_result)

            if sb_result.get("test_passed"):
                result["final_verdict"] = "sandbox_verified"
                result["refined_poc"] = current_poc
                result["re_evaluated_type"] = detected_type
                result["confidence_adjustment"] = "confirmed"
                return result

            # On last iteration, reflect instead of repair
            if iteration >= self.max_retries - 1:
                reflection = self._reflect_on_sandbox_failure(
                    source_code, detected_type, detection_confidence, sb_result
                )
                result["final_verdict"] = "sandbox_failed"
                result["refined_poc"] = current_poc
                result["re_evaluated_type"] = reflection.get("re_evaluated_type", detected_type)
                result["confidence_adjustment"] = reflection.get("confidence_adjustment", "downgraded")
                result["reflection_reasoning"] = reflection.get("reasoning", "")
                return result

            # Repair PoC
            repaired_poc = self._repair_poc(
                source_code, current_poc,
                sb_result.get("stderr", ""),
                sb_result.get("stdout", ""),
                detected_type,
            )
            if repaired_poc and repaired_poc != current_poc:
                current_poc = repaired_poc
            else:
                # Repair failed — don't retry with same PoC
                break

        # Final reflection after all iterations exhausted
        last_result = result["sandbox_results"][-1] if result["sandbox_results"] else {}
        reflection = self._reflect_on_sandbox_failure(
            source_code, detected_type, detection_confidence, last_result
        )
        result["final_verdict"] = "sandbox_failed"
        result["refined_poc"] = current_poc
        result["re_evaluated_type"] = reflection.get("re_evaluated_type", detected_type)
        result["confidence_adjustment"] = reflection.get("confidence_adjustment", "downgraded")
        result["reflection_reasoning"] = reflection.get("reasoning", "")
        return result

    # ------------------------------------------------------------------
    # Internal: LLM calls
    # ------------------------------------------------------------------

    def _get_client(self):
        if self._client is not None:
            return self._client
        cfg = self._resolve_config()
        if not cfg["api_key"]:
            return None
        try:
            from openai import OpenAI
            self._client = OpenAI(api_key=cfg["api_key"], base_url=cfg["base_url"])
            return self._client
        except Exception:
            return None

    def _repair_poc(
        self, target_code: str, poc_code: str, stderr: str, stdout: str, vuln_type: str
    ) -> str:
        """Ask LLM to fix a failing PoC."""
        client = self._get_client()
        if client is None:
            return ""

        try:
            resp = client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": _POC_REPAIR_SYSTEM},
                    {"role": "user", "content": _POC_REPAIR_USER.format(
                        target_code=target_code[:2000],
                        poc_code=poc_code[:2000],
                        stderr=stderr[:1500],
                        stdout=stdout[:800],
                        vuln_type=vuln_type,
                    )},
                ],
                temperature=0.1,
                max_tokens=2048,
                timeout=60,
            )
            raw = resp.choices[0].message.content or ""
            m = re.search(r"```(?:solidity)?\s*([\s\S]*?)```", raw)
            if m:
                return m.group(1).strip()
            return raw.strip() if raw.strip().startswith("//") or raw.strip().startswith("pragma") else ""
        except Exception:
            return ""

    def _reflect_on_sandbox_failure(
        self, code: str, detected_type: str, confidence: float, sandbox_result: dict
    ) -> dict[str, str]:
        """Re-evaluate vulnerability after sandbox failure."""
        client = self._get_client()
        if client is None:
            return {
                "re_evaluated_type": detected_type,
                "confidence_adjustment": "downgraded",
                "reasoning": "No LLM available for reflection",
            }

        error_summary = sandbox_result.get("stderr", "")[:500]
        if not error_summary:
            error_summary = sandbox_result.get("stdout", "")[:500]

        try:
            resp = client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": _REFLECTION_SYSTEM},
                    {"role": "user", "content": _REFLECTION_USER.format(
                        detected_type=detected_type,
                        confidence=confidence,
                        code=code[:2000],
                        compile_success=sandbox_result.get("compile_success", False),
                        test_passed=sandbox_result.get("test_passed", False),
                        error_summary=error_summary,
                    )},
                ],
                temperature=0.0,
                max_tokens=512,
                timeout=30,
            )
            raw = resp.choices[0].message.content or ""
            # Parse JSON from response
            import json
            for m in re.finditer(r"\{[\s\S]*?\}", raw):
                try:
                    parsed = json.loads(m.group())
                    if "confidence_adjustment" in parsed:
                        return parsed
                except json.JSONDecodeError:
                    pass
            return {
                "re_evaluated_type": detected_type,
                "confidence_adjustment": "downgraded",
                "reasoning": raw[:300],
            }
        except Exception:
            return {
                "re_evaluated_type": detected_type,
                "confidence_adjustment": "downgraded",
                "reasoning": "Reflection API call failed",
            }

    def _reflect_on_code(
        self, code: str, detected_type: str, confidence: float
    ) -> dict[str, str]:
        """Reflect on detection accuracy without sandbox data."""
        client = self._get_client()
        if client is None:
            return {
                "re_evaluated_type": detected_type,
                "confidence_adjustment": "confirmed",
                "reasoning": "No LLM available for reflection",
            }

        try:
            resp = client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": _REFLECTION_SYSTEM},
                    {"role": "user", "content": f"""## Original Detection
Type: {detected_type}
Confidence: {confidence:.2f}

## Contract Code
```solidity
{code[:2000]}
```

## Sandbox: NOT EXECUTED
Re-evaluate the detection based on code analysis alone."""},
                ],
                temperature=0.0,
                max_tokens=512,
                timeout=30,
            )
            raw = resp.choices[0].message.content or ""
            import json
            for m in re.finditer(r"\{[\s\S]*?\}", raw):
                try:
                    parsed = json.loads(m.group())
                    if "confidence_adjustment" in parsed:
                        return parsed
                except json.JSONDecodeError:
                    pass
            return {
                "re_evaluated_type": detected_type,
                "confidence_adjustment": "confirmed",
                "reasoning": raw[:300],
            }
        except Exception:
            return {
                "re_evaluated_type": detected_type,
                "confidence_adjustment": "confirmed",
                "reasoning": "Reflection API call failed",
            }

    def _resolve_config(self) -> dict[str, str]:
        api_key = self.api_key or ""
        if not api_key:
            for k in ("DEEPSEEK_API_KEY", "OPENAI_API_KEY", "AUTOAUDIT_LLM_API_KEY"):
                v = os.environ.get(k, "").strip()
                if v:
                    api_key = v
                    break
        base_url = self.base_url or os.environ.get("OPENAI_BASE_URL", "").strip() or \
                   "https://api.deepseek.com/v1"
        return {"api_key": api_key, "base_url": base_url}
