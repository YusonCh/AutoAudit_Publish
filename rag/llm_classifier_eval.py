"""
llm_classifier_eval.py — Test the accuracy of the large model directly determining the vulnerability type from the code

Data source: rag/test_cases.json (shared with eval_comprehensive.py)

Run:
    python rag/llm_classifier_eval.py [-o OUTPUT.json]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# ---------------------------------------------------------------------------
# LLM configuration
# ---------------------------------------------------------------------------

_HARDCODED_KEY = ""

_llm_client: Any = None


def _get_client() -> Any | None:
    global _llm_client
    if _llm_client is not None:
        return _llm_client
    api_key = os.environ.get("OPENAI_API_KEY", "") or _HARDCODED_KEY
    base_url = os.environ.get("OPENAI_BASE_URL", "") or "https://jmpb-szb.com/v1"
    model = os.environ.get("OPENAI_MODEL", "") or "deepseek-v4-pro"
    if not api_key:
        return None
    try:
        from openai import OpenAI
        _llm_client = OpenAI(api_key=api_key, base_url=base_url)
        _llm_client._model = model
        return _llm_client
    except Exception:
        return None


SYSTEM_PROMPT = """You are a smart contract security auditor. Your task is to analyze the provided Solidity code and identify the exact vulnerability type.

Available vulnerability types (choose ONE most accurate):
- Reentrancy
- Access-Control
- Oracle-Manipulation
- Business-Logic-Flaw
- Logic-Flaw
- Flash-Loan-Attack
- Arbitrary-Call
- Bridge-Exploit
- Incorrect-Calculation
- Input-Validation
- Rug-Pull
- Arithmetic
- Delegatecall-Vulnerability
- Reflection-Token
- Sandwich-Attack
- Weak-Randomness
- None (no vulnerability found)

Output format: ONLY output the vulnerability type name, nothing else. Example responses:
  Reentrancy
  Access-Control
  None"""


USER_PROMPT_TEMPLATE = """Analyze this Solidity smart contract code and identify the vulnerability type.

```solidity
{code}
```

Vulnerability type:"""


def _call_llm(code: str, timeout: int = 60) -> str:
    client = _get_client()
    if client is None:
        print("  [WARN] No LLM client available, skipping...")
        return ""
    try:
        resp = client.chat.completions.create(
            model=client._model,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": USER_PROMPT_TEMPLATE.format(code=code)},
            ],
            temperature=0.1,
            timeout=timeout,
        )
        return (resp.choices[0].message.content or "").strip()
    except Exception as e:
        return f"[ERROR: {e}]"


# ---------------------------------------------------------------------------
# Type normalization & matching (completely consistent with eval_classification.py)
# ---------------------------------------------------------------------------

_TYPE_ALIAS: dict[str, str] = {
    "swc 103 access control": "Access-Control",
    "swc 103": "Access-Control",
    "access control": "Access-Control",
    "lack of access control": "Access-Control",
    "incorrect access control": "Access-Control",
    "lack of permission check": "Access-Control",
    "lack of permission control": "Access-Control",
    "insufficient permission check": "Access-Control",
    "bad access control": "Access-Control",
    "accesscontrol": "Access-Control",
    "swc 107 reentrancy": "Reentrancy",
    "swc 107": "Reentrancy",
    "reentrancy": "Reentrancy",
    "oracle manipulation": "Oracle-Manipulation",
    "price manipulation": "Oracle-Manipulation",
    "oracle bad price": "Oracle-Manipulation",
    "bad oracle": "Oracle-Manipulation",
    "faulty oracle": "Oracle-Manipulation",
    "price out of date": "Oracle-Manipulation",
    "business logic flaw": "Business-Logic-Flaw",
    "business logic": "Business-Logic-Flaw",
    "bussiness logic flaw": "Business-Logic-Flaw",
    "logic flaw": "Logic-Flaw",
    "logic error": "Logic-Flaw",
    "fault logic": "Logic-Flaw",
    "incorrect logic check": "Logic-Flaw",
    "transfer logic flaw": "Logic-Flaw",
    "bridge exploit": "Bridge-Exploit",
    "bridge": "Bridge-Exploit",
    "flashloan attack": "Flash-Loan-Attack",
    "flash loan attack": "Flash-Loan-Attack",
    "flashloan": "Flash-Loan-Attack",
    "flash loan": "Flash-Loan-Attack",
    "flashloans attack": "Flash-Loan-Attack",
    "sandwich attack": "Sandwich-Attack",
    "arbitrary call": "Arbitrary-Call",
    "arbitrary external call": "Arbitrary-Call",
    "arbitrary external call vulnerability": "Arbitrary-Call",
    "arbitrary call vulnerability": "Arbitrary-Call",
    "arbitrary call error": "Arbitrary-Call",
    "unverified external call": "Arbitrary-Call",
    "unchecked external calls": "Arbitrary-Call",
    "incorrect input validation": "Input-Validation",
    "insufficient validation": "Input-Validation",
    "no input validation": "Input-Validation",
    "lack of validation": "Input-Validation",
    "lack slippage protection": "Slippage-Protection",
    "slippage protection absent": "Slippage-Protection",
    "no slippage protection": "Slippage-Protection",
    "rug pull": "Rug-Pull",
    "overflow": "Arithmetic",
    "underflow": "Arithmetic",
    "integer overflow": "Arithmetic",
    "integer underflow": "Arithmetic",
    "integer truncation": "Arithmetic",
    "unsafe math": "Arithmetic",
    "precision loss": "Arithmetic",
    "div precision loss": "Arithmetic",
    "precision truncation": "Arithmetic",
    "loss of precision": "Arithmetic",
    "incorrect calculation": "Incorrect-Calculation",
    "incorrect calculation via cached data": "Incorrect-Calculation",
    "incorrect reward calculation": "Incorrect-Calculation",
    "reward calculation error": "Incorrect-Calculation",
    "miscalculation": "Incorrect-Calculation",
    "wrong price calculation": "Incorrect-Calculation",
    "delegatecall vulnerability": "Delegatecall-Vulnerability",
    "storage collision": "Storage-Collision",
    "storage slot1 collision": "Storage-Collision",
    "donation attack": "Donation-Attack",
    "rounding error && business logic flaw": "Donation-Attack",
    "reflection token": "Reflection-Token",
    "bad reflection": "Reflection-Token",
    "arbitrage": "Sandwich-Attack",
    "weak rng": "Weak-Randomness",
    "predicting random numbers": "Weak-Randomness",
    "weak random mint": "Weak-Randomness",
    "pair manipulation": "Oracle-Manipulation",
    "pool manipulation": "Oracle-Manipulation",
    "price caching design defect": "Oracle-Manipulation",
    "flashloan manipulate price": "Oracle-Manipulation",
    "manipulation of prices using flashloan": "Oracle-Manipulation",
    "manipulating price": "Oracle-Manipulation",
    "overpriced asset in oracle": "Oracle-Manipulation",
    "rebasing logic issue": "Rebasing-Issue",
    "compoundv2 inflation attack": "Inflation-Attack",
    "inflation attack": "Inflation-Attack",
    "signature malleability vulnerability": "Signature-Vulnerability",
    "invalid signature verification": "Signature-Vulnerability",
    "incorrect signature verification": "Signature-Vulnerability",
    "signature replay": "Signature-Vulnerability",
    "unprotected public function": "Unprotected-Function",
    "unprotected function": "Unprotected-Function",
    "phishing attack": "Phishing",
    "uninitialized proxy": "Uninitialized",
    "free mint bug": "Free-Mint",
    "dao": "DAO-Vulnerability",
    "dao + flashloan": "DAO-Vulnerability",
    "dao   pair manipulate": "DAO-Vulnerability",
}


def _normalize_type(t: str) -> str:
    t = t.strip().lower().replace("-", " ").replace("_", " ").replace("  ", " ")
    if t in _TYPE_ALIAS:
        return _TYPE_ALIAS[t]
    for key, val in _TYPE_ALIAS.items():
        if key in t or t in key:
            return val
    return t.title()


def _is_relevant(retrieved_type: str, ground_type: str) -> bool:
    rt = _normalize_type(retrieved_type)
    gt = _normalize_type(ground_type)
    if gt in ("none", "unknown", ""):
        return rt in ("none", "unknown", "")
    if rt == gt:
        return True
    if rt in gt or gt in rt:
        return True
    rt_words = set(w for w in rt.replace("-", " ").replace("_", " ").split() if len(w) >= 4)
    gt_words = set(w for w in gt.replace("-", " ").replace("_", " ").split() if len(w) >= 4)
    if rt_words & gt_words:
        return True
    return False


# ---------------------------------------------------------------------------
# Main logic
# ---------------------------------------------------------------------------

def run(cases: list[dict]) -> list[dict]:
    client = _get_client()
    model_name = client._model if client else "N/A"
    print(f"  LLM: ON ({client._model})")
    print(f"  Cases: {len(cases)}\n")

    results: list[dict] = []
    for i, tc in enumerate(cases, 1):
        code = tc["code"]
        gt = tc["ground_truth"]
        name = tc["name"]

        print(f"[{i:02d}/{len(cases)}] {name} (GT={gt})")
        t0 = time.perf_counter()
        llm_answer = _call_llm(code)
        elapsed = time.perf_counter() - t0

        match = _is_relevant(llm_answer, gt)
        match_strict = llm_answer.strip().lower().replace("-", " ").replace("_", " ") == gt.lower().replace("-", " ").replace("_", " ")

        print(f"       LLM: {llm_answer}")
        print(f"       Match: {match} | Strict: {match_strict} | Time: {elapsed:.1f}s")

        results.append({
            "case_id": tc.get("case_id", i),
            "name": name,
            "ground_truth": gt,
            "llm_answer": llm_answer,
            "llm_answer_normalized": _normalize_type(llm_answer),
            "match": match,
            "match_strict": match_strict,
            "latency_s": round(elapsed, 1),
            "code": code,
        })

    return results


def print_summary(results: list[dict]):
    total = len(results)
    match_count = sum(1 for r in results if r["match"])
    strict_count = sum(1 for r in results if r["match_strict"])

    by_type: dict[str, list[dict]] = {}
    for r in results:
        by_type.setdefault(r["ground_truth"], []).append(r)

    print(f"""
========================================================================
  LLM classification accuracy evaluation results
========================================================================
  Total cases: {total}
  Match (loose): {match_count}/{total} = {match_count/total:.2%}
  Match (strict): {strict_count}/{total} = {strict_count/total:.2%}
========================================================================

  Group by vulnerability type:
  {'Vulnerability type':<30} {'Total':>4} {'Match':>4} {'Accuracy':>8}
  {'-'*50}""")

    for vt, items in sorted(by_type.items(), key=lambda x: -len(x[1])):
        n = len(items)
        hits = sum(1 for r in items if r["match"])
        print(f"  {vt:<30} {n:>4} {hits:>4} {hits/n:>8.1%}")

    print(f"  {'-'*50}\n")

    print("  Failed cases:")
    print(f"  {'-'*80}")
    for r in results:
        if not r["match"]:
            print(f"  [{r['case_id']:02d}] {r['name']}")
            print(f"       GT: {r['ground_truth']}")
            print(f"       LLM: {r['llm_answer']}")
            print(f"       LLM_norm: {r['llm_answer_normalized']}")


def main():
    parser = argparse.ArgumentParser(description="LLM classification accuracy evaluation")
    parser.add_argument("-o", "--output", type=str, default="rag/llm_classifier_results.json",
                        help="Output JSON file path")
    parser.add_argument("--test-file", type=str, default="rag/test_cases.json",
                        help="Test cases JSON file path")
    args = parser.parse_args()

    # Load test cases
    with open(args.test_file, encoding="utf-8") as f:
        cases = json.load(f)
    print(f"Loaded {len(cases)} test cases from {args.test_file}")

    print("\n" + "=" * 80)
    print("  LLM classification accuracy evaluation — start")
    print("=" * 80)

    t0 = time.perf_counter()
    results = run(cases)
    elapsed = time.perf_counter() - t0

    print(f"\n  Total time: {elapsed:.1f}s")

    print_summary(results)

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump({
            "total_cases": len(results),
            "total_time_s": round(elapsed, 1),
            "match_count": sum(1 for r in results if r["match"]),
            "match_strict_count": sum(1 for r in results if r["match_strict"]),
            "results": results,
        }, f, ensure_ascii=False, indent=2)
    print(f"\n  Results saved to: {args.output}")


if __name__ == "__main__":
    main()
