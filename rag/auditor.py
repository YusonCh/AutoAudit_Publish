# -*- coding: utf-8 -*-
"""
Reference for prompt words in this code https://github.com/PROMFUZZ/promfuzz/ The PROMFUZZ project has been rewritten and improved
auditor.py — Smart contract vulnerability auditor using LLM.

Usage:
    from rag.auditor import audit

    result = audit(
        code="pragma solidity ^0.8.0; ...",
        api_key="sk-...",
        base_url="https://...",
        model="deepseek-v4-pro",
    )
    # result["type"]        -> vulnerability type name or None
    # result["analysis"]     -> full LLM response text
    # result["error"]        -> error message or None

    # Or use the Auditor class for more control:
    auditor = Auditor(api_key="...", base_url="...", model="...")
    result = auditor.classify_simple(code)      # 1-shot
    result = auditor.classify(code)            # 2-stage (multi-call)
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any, ClassVar

# ---------------------------------------------------------------------------
# API defaults — read from environment so you never need to hardcode a key
# ---------------------------------------------------------------------------
_API_KEY = (
    os.environ.get("AUTOAUDIT_DEFAULT_DEEPSEEK_API_KEY", "").strip()
)
_BASE_URL = (
    os.environ.get("AUTOAUDIT_DEFAULT_DEEPSEEK_API_BASE", "").strip()
    or "https://api.deepseek.com/v1"
)
_MODEL = os.environ.get("AUTOAUDIT_DEFAULT_LLM_MODEL", "deepseek-v4-pro").strip()

# ---------------------------------------------------------------------------
# Bug type definitions
# ---------------------------------------------------------------------------

DEFAULT_BUG_DEFINITIONS: list[dict] = [
    {
        "type": "Reentrancy",
        "scenario": "The contract makes an external call (e.g., call, transfer, send) before updating its internal state (e.g., balance).",
        "property": "The external call can trigger a callback to a malicious contract that re-enters the function and manipulates state.",
    },
    {
        "type": "Access-Control",
        "scenario": "The contract has privileged functions (e.g., admin, owner, manager) that modify critical state.",
        "property": "These functions lack proper access control modifiers (e.g., onlyOwner, hasRole) or use tx.origin, allowing unauthorized callers to invoke them.",
    },
    {
        "type": "Oracle-Manipulation",
        "scenario": "The contract reads price or value from an on-chain source (e.g., Uniswap pair reserves, Chainlink, TWAP oracle).",
        "property": "The oracle is manipulatable — there is no TWAP window, staleness check, or circuit breaker — allowing attackers to influence the price within a single transaction.",
    },
    {
        "type": "Flash-Loan-Attack",
        "scenario": "The contract's state or price depends on values that can be temporarily manipulated within a single transaction.",
        "property": "An attacker can use a flash loan to amplify their position, manipulate the price or state, and profit in the same transaction.",
    },
    {
        "type": "Arithmetic",
        "scenario": "The contract performs arithmetic operations (addition, subtraction, multiplication, division, casting) on numeric values.",
        "property": "Operations can overflow, underflow, or lose precision due to unsafe downcasting, missing SafeMath, or incorrect order of operations.",
    },
    {
        "type": "Weak-Randomness",
        "scenario": "The contract generates randomness or uses values that should be unpredictable.",
        "property": "The randomness source (blockhash, block.timestamp, keccak256 of public values) is predictable by miners or other participants.",
    },
    {
        "type": "Front-Running",
        "scenario": "The contract processes user transactions that affect state visible in the mempool.",
        "property": "An attacker can observe pending transactions and front-run them (e.g., sandwich attacks) to extract value from the victim.",
    },
    {
        "type": "DOS-Attack",
        "scenario": "The contract iterates over unbounded data structures or makes external calls inside loops.",
        "property": "An attacker can make the loop iteration exceed the block gas limit, permanently denying service to other users.",
    },
    {
        "type": "Signature-Vulnerability",
        "scenario": "The contract verifies signatures using ecrecover or ECDSA.",
        "property": "Invalid signatures (e.g., ecrecover returning address(0)) are accepted, or signatures lack replay protection (missing nonce).",
    },
    {
        "type": "Permit-Vulnerability",
        "scenario": "The contract implements EIP-2612 permit or similar approval-by-signature mechanism.",
        "property": "The permit lacks deadline enforcement, or the signature can be replayed due to missing nonce increment.",
    },
    {
        "type": "Incorrect-Reward-Calculation",
        "scenario": "The contract calculates and distributes staking, yield, or dividend rewards.",
        "property": "Reward amounts are miscalculated due to rounding errors, order-of-operations mistakes, or double-claiming vulnerabilities.",
    },
    {
        "type": "Incorrect-calculation",
        "scenario": "The contract performs financial calculations (e.g., fees, amounts, exchange rates).",
        "property": "The calculation formula is flawed, resulting in incorrect token amounts, lost funds, or incorrect fees.",
    },
    {
        "type": "Logic-Flaw",
        "scenario": "The contract implements business logic (e.g., deposits, withdrawals, transfers, state transitions).",
        "property": "The logic contains bugs: missing validation, wrong order of operations, state inconsistency, or conditions that allow fund drainage.",
    },
    {
        "type": "Storage-Collision",
        "scenario": "The contract uses delegatecall, proxy patterns, or multiple contract implementations.",
        "property": "Storage slot layouts between implementations are incompatible, causing state variables to be read/written at wrong positions.",
    },
    {
        "type": "Self-Destruct",
        "scenario": "The contract contains selfdestruct or can receive forced ETH.",
        "property": "The selfdestruct has no access control, or force-sending ETH breaks assumptions about address(this).balance for accounting.",
    },
    {
        "type": "NFT-Vulnerability",
        "scenario": "The contract handles ERC-721 or ERC-1155 tokens.",
        "property": "NFT transfers do not properly check approvals or use safeTransferFrom, risking loss of NFTs sent to contracts that don't implement onERC721Received.",
    },
    {
        "type": "Encoding",
        "scenario": "The contract uses abi.encodePacked or complex encoding/decoding.",
        "property": "abi.encodePacked with multiple variable-length arguments can cause hash collisions, producing the same output for different inputs.",
    },
    {
        "type": "Rug-Pull",
        "scenario": "The contract holds user funds and has an owner or admin with elevated privileges.",
        "property": "The owner can mint unlimited tokens, drain all funds, or transfer ownership to a dead address, rugging users.",
    },
    {
        "type": "Bridge",
        "scenario": "The contract relays messages or assets across chains.",
        "property": "Messages lack proper merkle proof validation, can be replayed, or the contract can be made to release funds incorrectly.",
    },
    {
        "type": "Not-Slippage-Protection",
        "scenario": "The contract executes token swaps or trades.",
        "property": "No slippage or deadline protection is enforced, allowing MEV bots or front-runners to give victims worse prices.",
    },
    {
        "type": "Precision-Loss",
        "scenario": "The contract handles token amounts with different decimal precisions or performs division.",
        "property": "Division before multiplication or truncation of decimals causes rounding down to zero, permanently losing small amounts.",
    },
    {
        "type": "Uninitialized-State-Variables",
        "scenario": "The contract uses proxy patterns with implementation contracts.",
        "property": "Storage variables are not properly initialized in the implementation, leaving them at zero and exploitable.",
    },
    {
        "type": "Initialization",
        "scenario": "The contract has an initialize() function (instead of a constructor) for proxy setups.",
        "property": "The initialize() function lacks access control and can be front-run, allowing attackers to become owner or set malicious values.",
    },
    {
        "type": "Delegatecall-Vulnerability",
        "scenario": "The contract uses delegatecall to execute code from another address.",
        "property": "delegatecall is used with an untrusted or mismatched library, corrupting storage or executing code in the wrong context.",
    },
    {
        "type": "Bypass-Iscontract",
        "scenario": "The contract checks whether the caller is a contract using codesize or isContract.",
        "property": "The check can be bypassed by deploying a contract in the same transaction (CREATE2) that passes the check, then self-destructs.",
    },
    {
        "type": "Arbitrage",
        "scenario": "The contract allows trading or exchanging tokens at prices derived from market conditions.",
        "property": "Price discrepancies across DEXs can be exploited for risk-free profit, often involving flash loans.",
    },
    {
        "type": "Donation-Attack",
        "scenario": "The contract uses a share-based accounting model (e.g., ERC-4626 vault).",
        "property": "An attacker donates tokens directly to the contract, inflating shares and stealing from subsequent depositors.",
    },
    {
        "type": "Bypassed-Insolvency-Check",
        "scenario": "The contract manages collateral and tracks user health factors or solvency.",
        "property": "The insolvency or health-factor check is missing, manipulable, or can be bypassed, allowing the protocol to become insolvent.",
    },
]


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

_SYSTEM_STAGE1 = """You are an expert smart contract security auditor.

For each vulnerability category, determine whether the contract contains the
structural pattern described. Answer each category with YES or NO.

Be conservative: answer YES only if the structural pattern is clearly present.
Answer NO if the pattern is absent, or if the code has guards/protections."""

_SYSTEM_STAGE2 = """You are an expert smart contract security auditor.

Given an audit analysis of a Solidity contract, determine whether the contract
violates a specific behavioral property. Answer YES if the property is violated,
NO if it is not."""

_SYSTEM_SIMPLE = """You are an expert smart contract security auditor specialized in DeFi vulnerabilities."""

_SIMPLE_PROMPT_TEMPLATE = """Analyze this Solidity contract and identify the PRIMARY vulnerability type.

{type_list}

Contract code:
```{code}```

Respond in exactly this format:
---ANALYSIS---
[Your analysis here]
---ANSWER---
[One vulnerability type from the list above, or "Unknown"]"""


def _kebab(s: str) -> str:
    if not s:
        return ""
    s = s.lower().strip()
    s = re.sub(r"[-_\s]+", "-", s)
    s = re.sub(r"[^a-z0-9-]", "", s)
    return s.strip("-")


def _normalize_type(raw: str) -> str | None:
    if not raw:
        return None
    raw = raw.strip()
    raw_k = _kebab(raw)
    for entry in DEFAULT_BUG_DEFINITIONS:
        if _kebab(entry["type"]) == raw_k:
            return entry["type"]
        if raw_k in _kebab(entry["type"]) or _kebab(entry["type"]) in raw_k:
            return entry["type"]
    return raw if raw else None


def _parse_json_answers(text: str) -> dict[str, bool]:
    text = text.strip()
    for seg in re.findall(r"\{[\s\S]*?\}", text):
        try:
            parsed = json.loads(seg)
            if isinstance(parsed, dict):
                result = {}
                for k, v in parsed.items():
                    if isinstance(v, str):
                        result[str(k)] = v.strip().lower() in ("yes", "true", "1")
                    elif isinstance(v, bool):
                        result[str(k)] = v
                    elif isinstance(v, (int, float)):
                        result[str(k)] = bool(v)
                if result:
                    return result
        except json.JSONDecodeError:
            pass
    result = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        m = re.match(r"^\[?([a-z0-9]+)\]?\s*[:\-]?\s*(yes|no|true|false|1|0)", line, re.IGNORECASE)
        if m:
            result[m.group(1).lower()] = m.group(2).lower() in ("yes", "true", "1")
    return result


# ---------------------------------------------------------------------------
# Auditor class
# ---------------------------------------------------------------------------

class Auditor:
    """
    Two-stage LLM vulnerability classifier.

    Parameters
    ----------
    api_key : str | None
        API key for the LLM provider. Falls back to AUDITOR_API_KEY env var,
        then to the module-level _API_KEY (which reads AUDITOR_API_KEY env).
        If left as None, must be provided via env var.
    base_url : str
        Base URL of the OpenAI-compatible API endpoint.
        Falls back to AUTOAUDIT_DEFAULT_DEEPSEEK_API_BASE env var,
        default: "https://api.deepseek.com/v1".
    model : str
        Model name to use. Falls back to AUDITOR_MODEL env var,
        default: "deepseek-v4-pro".
    bug_defs : list[dict] | None
        Custom bug definitions. Uses DEFAULT_BUG_DEFINITIONS if None.
    max_code_len : int
        Truncate code to this many characters before sending (default 4000).
    """

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        bug_defs: list[dict] | None = None,
        max_code_len: int = 4000,
    ) -> None:
        self._api_key = (api_key or _API_KEY).strip()
        self._base_url = (base_url or _BASE_URL).rstrip("/")
        self._model = (model or _MODEL).strip()
        self._bug_defs: list[dict] = bug_defs if bug_defs is not None else DEFAULT_BUG_DEFINITIONS
        self._max_code_len = max_code_len
        self._client: Any = None

    # ------------------------------------------------------------------
    # Internal: lazy OpenAI client
    # ------------------------------------------------------------------
    def _get_client(self):
        if self._client is None:
            import openai
            self._client = openai.OpenAI(api_key=self._api_key, base_url=self._base_url)
        return self._client

    # ------------------------------------------------------------------
    # Stage 1: batch scenario matching
    # ------------------------------------------------------------------
    def _build_stage1_prompt(self, code: str) -> str:
        lines = [
            "Analyze this Solidity contract.",
            "For each category below, answer YES if the contract contains that structural pattern, NO otherwise.",
            "",
        ]
        for i, entry in enumerate(self._bug_defs, 1):
            lines.append(f"[{i}] {entry['type']}")
            lines.append(f"    Scenario: {entry['scenario']}")
            lines.append("")
        lines.append("Answer in JSON format:")
        keys = ", ".join(f'"{i}"' for i in range(1, len(self._bug_defs) + 1))
        lines.append(f"  {{{keys}}}")
        lines.append('Example: {"1": "Yes", "2": "No", "3": "Yes"}')
        lines.append("")
        lines.append(f"Contract code:\n```{code}```")
        return "\n".join(lines)

    def stage1(self, code: str) -> tuple[dict[str, bool], str]:
        """Return (answers dict, raw response)."""
        client = self._get_client()
        code_trunc = code[:self._max_code_len]
        prompt = self._build_stage1_prompt(code_trunc)
        for attempt in range(3):
            try:
                resp = client.chat.completions.create(
                    model=self._model,
                    messages=[
                        {"role": "system", "content": _SYSTEM_STAGE1},
                        {"role": "user", "content": prompt},
                    ],
                    temperature=0.0,
                    max_tokens=512,
                )
                raw = resp.choices[0].message.content or ""
                return _parse_json_answers(raw), raw
            except Exception as e:
                if attempt == 2:
                    return {}, f"ERROR: {e}"
                time.sleep(1.5)
        return {}, ""

    # ------------------------------------------------------------------
    # Stage 2: property matching per candidate
    # ------------------------------------------------------------------
    def _build_stage2_prompt(self, code: str, scenario: str, property_desc: str) -> str:
        return (
            "Analyze this Solidity contract for the following specific property violation.\n"
            f"\nStructural scenario: {scenario}\n"
            f"\nProperty to check: {property_desc}\n"
            f"\nContract code:\n```{code}```\n\n"
            "Does the contract violate this property? Answer YES or NO and explain briefly."
        )

    def stage2(self, scenario: str, property_desc: str, code: str) -> tuple[bool | None, str]:
        """Return (violated, reasoning)."""
        client = self._get_client()
        code_trunc = code[:self._max_code_len]
        prompt = self._build_stage2_prompt(code_trunc, scenario, property_desc)
        for attempt in range(3):
            try:
                resp = client.chat.completions.create(
                    model=self._model,
                    messages=[
                        {"role": "system", "content": _SYSTEM_STAGE2},
                        {"role": "user", "content": prompt},
                    ],
                    temperature=0.0,
                    max_tokens=256,
                )
                raw = (resp.choices[0].message.content or "").strip()
                first_line = raw.split("\n")[0].strip().lower()
                if first_line.startswith("yes"):
                    return True, raw
                elif first_line.startswith("no"):
                    return False, raw
                return None, raw
            except Exception as e:
                if attempt == 2:
                    return None, f"ERROR: {e}"
                time.sleep(1.5)
        return None, ""

    # ------------------------------------------------------------------
    # Public: two-stage classify
    # ------------------------------------------------------------------
    def classify(self, code: str) -> dict[str, Any]:
        """
        Two-stage classification.

        Returns
        -------
        dict
            {
                "type": str | None,           # primary vulnerability type
                "method": str,               # "two_stage", "stage1_only", "unknown"
                "candidates": [...],          # all types that passed Stage 1
                "verified": [...],            # types that passed both stages
                "stage1_raw": str,
                "stage2_raw": dict,
            }
        """
        answers, stage1_raw = self.stage1(code)

        candidates = [
            {"type": entry["type"], "stage1_match": bool(answers.get(str(i), False))}
            for i, entry in enumerate(self._bug_defs, 1)
        ]

        verified: list[dict] = []
        stage2_raw: dict[str, str] = {}

        for i, entry in enumerate(self._bug_defs, 1):
            if not answers.get(str(i), False):
                continue
            violated, reasoning = self.stage2(entry["scenario"], entry["property"], code)
            stage2_raw[entry["type"]] = reasoning
            if violated is True:
                verified.append({
                    "type": entry["type"],
                    "property_violated": True,
                    "property_reasoning": reasoning,
                })
            time.sleep(0.3)

        if len(verified) == 1:
            primary_type = verified[0]["type"]
            method = "two_stage"
        elif len(verified) > 1:
            primary_type = verified[0]["type"]
            method = "two_stage_multiple"
        elif candidates and any(c["stage1_match"] for c in candidates):
            stage1_matches = [c for c in candidates if c["stage1_match"]]
            primary_type = stage1_matches[0]["type"]
            method = "stage1_only"
        else:
            primary_type = None
            method = "unknown"

        return {
            "type": primary_type,
            "method": method,
            "candidates": candidates,
            "verified": verified,
            "stage1_raw": stage1_raw,
            "stage2_raw": stage2_raw,
        }

    # ------------------------------------------------------------------
    # Public: simple one-shot classify
    # ------------------------------------------------------------------
    def classify_simple(self, code: str) -> dict[str, Any]:
        """
        One-shot classification. Ask LLM to pick a type in a single call.
        Faster but less accurate than classify().
        """
        client = self._get_client()
        code_trunc = code[:self._max_code_len]
        type_list = "\n".join(f"  - {e['type']}" for e in self._bug_defs)
        prompt = _SIMPLE_PROMPT_TEMPLATE.format(type_list=type_list, code=code_trunc)

        for attempt in range(3):
            try:
                resp = client.chat.completions.create(
                    model=self._model,
                    messages=[
                        {"role": "system", "content": _SYSTEM_SIMPLE},
                        {"role": "user", "content": prompt},
                    ],
                    temperature=0.0,
                    max_tokens=1024,
                    timeout=60,
                )
                content = resp.choices[0].message.content or ""

                type_name = None
                answer_started = False
                for line in content.splitlines():
                    stripped = line.strip()
                    if "---ANSWER---" in stripped or "--- ANSWER ---" in stripped:
                        answer_started = True
                        continue
                    if "---" in stripped:
                        continue
                    if answer_started and stripped:
                        type_name = _normalize_type(stripped)
                        if type_name:
                            break
                if not type_name:
                    for line in reversed(content.splitlines()):
                        stripped = line.strip()
                        if (stripped and len(stripped) < 100
                                and not stripped.startswith("```")
                                and not stripped.startswith("-")):
                            type_name = _normalize_type(stripped)
                            if type_name:
                                break

                return {"type": type_name, "analysis": content, "error": None}
            except Exception as e:
                if attempt == 2:
                    return {"type": None, "analysis": "", "error": str(e)}
                time.sleep(1.5)
        return {"type": None, "analysis": "", "error": "max retries"}


# ---------------------------------------------------------------------------
# Module-level convenience functions (use class defaults)
# ---------------------------------------------------------------------------

def classify(code: str, **kwargs: Any) -> dict[str, Any]:
    """Two-stage classify using DEFAULT API settings or env vars."""
    auditor = Auditor(**kwargs)
    return auditor.classify(code)


def classify_simple(code: str, **kwargs: Any) -> dict[str, Any]:
    """One-shot classify using DEFAULT API settings or env vars."""
    auditor = Auditor(**kwargs)
    return auditor.classify_simple(code)


# ---------------------------------------------------------------------------
# Top-level convenience: one call, one-shot, fully self-contained
# ---------------------------------------------------------------------------

def audit(
    code: str,
    api_key: str,
    base_url: str,
    model: str = "deepseek-v4-pro",
) -> dict[str, Any]:
    """
    One-shot vulnerability audit of a Solidity contract.

    Parameters
    ----------
    code : str
        Solidity contract source code.
    api_key : str
        API key for the LLM provider.
    base_url : str
        Base URL of the OpenAI-compatible API endpoint.
    model : str
        Model name. Default: "deepseek-v4-pro".

    Returns
    -------
    dict
        {
            "type": str | None,    # vulnerability type (e.g. "Reentrancy", "Oracle-Manipulation")
            "analysis": str,       # full LLM response
            "error": str | None,   # error message or None
        }
    """
    auditor = Auditor(api_key=api_key, base_url=base_url, model=model)
    return auditor.classify_simple(code)


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    test_cases = [
        ("Reentrancy",
         "pragma solidity ^0.8.0;\n"
         "contract Vault { mapping(address=>uint) b; function w(uint amt) external { "
         "require(b[msg.sender]>=amt); (bool ok,)=msg.sender.call{value:amt}(\"\"); "
         "require(ok); b[msg.sender]-=amt; } }"),

        ("Weak-Randomness",
         "pragma solidity ^0.8.0;\n"
         "contract L { function f() external view returns(uint) { "
         "return uint256(keccak256(abi.encodePacked(block.timestamp,msg.sender))); } }"),

        ("Oracle-Manipulation",
         "pragma solidity ^0.8.0;\n"
         "contract O { function p() external view returns(uint) { "
         "(uint r,,)=I(msg.sender).getReserves(); return r; } }"),
    ]

    print("=== Auditor self-test (using Auditor class) ===\n")
    for gt_type, code in test_cases:
        print(f"[GT={gt_type}]")
        auditor = Auditor()  # reads env vars or module defaults
        r = auditor.classify_simple(code)
        print(f"  classify_simple -> {r['type']}  (error={r.get('error')})")
        r2 = auditor.classify(code)
        print(f"  classify       -> type={r2['type']}  method={r2['method']}  "
              f"verified={len(r2['verified'])}")
        print()
