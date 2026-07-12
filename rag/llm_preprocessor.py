"""
llm_preprocessor.py

LLM-based code analyzer that extracts semantic vulnerability context from user code.

User flow:
    User code → LLM (what does this code do? what could go wrong?)
                        → NL description → RAG → historical POC + attack context

LLM's role is to UNDERSTAND the code, not to DETECT vulnerabilities.
The vulnerability conclusion comes from RAG matching historical cases.
LLM bridges "raw code" → "semantic description for RAG".

API config (via environment variables):
    OPENAI_BASE_URL  — LLM API base URL
    OPENAI_API_KEY   — LLM API key
    OPENAI_MODEL     — model name, default: v4-flash
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

# Automatically load backend/.env, so that rag standalone scripts can also use the same API key
try:
    _env_path = Path(__file__).resolve().parent.parent / "backend" / ".env"
    if _env_path.exists():
        from dotenv import load_dotenv
        load_dotenv(_env_path)
except Exception:
    pass

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# LLM client
# ---------------------------------------------------------------------------

_llm_client: Any = None
_llm_initialized: bool = False


def _env_first(*keys: str) -> str:
    for k in keys:
        v = os.environ.get(k, "").strip()
        if v:
            return v
    return ""


def _get_client() -> Any | None:
    global _llm_client, _llm_initialized
    if _llm_initialized:
        return _llm_client

    _llm_initialized = True

    api_key = _env_first(
        "AUTOAUDIT_DEFAULT_DEEPSEEK_API_KEY",
    )
    base_url = _env_first(
        "AUTOAUDIT_DEFAULT_DEEPSEEK_API_BASE",
    ) or "https://api.deepseek.com/v1"
    model = _env_first(
        "AUTOAUDIT_DEFAULT_LLM_MODEL",
    ) or "deepseek-v4-flash"

    if not api_key:
        logger.warning("No LLM API key configured — set AUTOAUDIT_DEFAULT_DEEPSEEK_API_KEY env var")
        return None

    try:
        from openai import OpenAI
        _llm_client = OpenAI(api_key=api_key, base_url=base_url)
        _llm_client._model = model
        logger.info(f"LLM client ready: base_url={base_url}, model={model}")
        return _llm_client
    except ImportError:
        logger.warning("openai package not installed")
        return None
    except Exception as e:
        logger.warning(f"Failed to init LLM client: {e}")
        return None


def _model() -> str:
    """Return model name using same priority as backend (iam/llm.py)."""
    return _env_first(
        "AUTOAUDIT_DEFAULT_LLM_MODEL",
        "AUDIT_LLM_MODEL",
        "AUTOAUDIT_LLM_MODEL",
        "OPENAI_MODEL",
    ) or "v4-flash"


# ---------------------------------------------------------------------------
# Prompt — LLM understands code semantics, NOT detecting vulnerabilities
# ---------------------------------------------------------------------------

_SYSTEM = """You are an expert Solidity code analyst. Your job is to describe what this contract DOES and what security-relevant behaviors are present — in natural language suitable for matching against historical vulnerability databases.

Output ONLY valid JSON:
{
  "code_summary": "1-2 sentence description of what this contract does",
  "key_operations": ["list of important operations: external calls, state changes, access control checks, etc."],
  "semantic_tags": ["reentrancy", "flashloan", "oracle_manipulation", "access_control", "arithmetic", "weak_randomness", "delegatecall", "selfdestruct", "initialization", "nft", "encoding", "dos", "tx_order_dependence", "visibility", "deprecated_functions", "untrusted_call", "external_call_loop", "storage_pointer", "assert_misuse"],
  "vulnerability_hypotheses": [
    {
      "tag": "semantic tag from above",
      "reason": "why this operation might be risky — based on how it's implemented, not asserting it's a bug",
      "context_needed": "what historical case would help verify or refute this hypothesis"
    }
  ],
  "entry_points": ["public/external function names that are entry points"],
  "external_dependencies": ["interfaces or libraries used: ERC20, Chainlink, Uniswap, etc."],
  "confidence": 0.0-1.0,
  "analysis_notes": "brief notes on overall security posture (max 200 chars)"
}
"""


_USER_TEMPLATE = """Describe the security-relevant semantics of this Solidity contract.

For each significant operation, explain what it does and why it might be risky (as a hypothesis, not a detection). The goal is to generate a description that can match against historical real-world vulnerability cases.

Focus on HOW the code works, not just WHAT it contains:
- How are external calls made? Before or after state updates?
- How is access control enforced?
- How are prices or randomness obtained?
- How are funds handled?
- What deprecated patterns are used?
- Are there loops with external calls?
- Are storage pointers initialized properly?

Contract code:
```{code}```"""


# Maps LLM semantic tags → hybrid_search-compatible patterns
_TAG_TO_PATTERNS: dict[str, list[str]] = {
    "reentrancy": ["reentrancy", "re-entran", "swc-107", "external-call-with-value-before-state"],
    "flashloan": ["flashloan", "flash-loan", "defi", "lending"],
    "oracle_manipulation": ["oracle", "chainlink", "price", "manipulation", "twap", "getReserves"],
    "access_control": ["access", "permission", "owner", "tx.origin", "txorigin"],
    "arithmetic": ["overflow", "underflow", "safemath", "integer"],
    "weak_randomness": ["randomness", "blockhash", "timestamp", "weak", "manipulable"],
    "delegatecall": ["delegatecall", "library", "proxy"],
    "selfdestruct": ["selfdestruct", "suicide", "destroy"],
    "initialization": ["initializer", "proxy", "initialization", "reinitializer"],
    "nft": ["nft", "erc721", "receiver", "hook"],
    "encoding": ["encoding", "collision", "packed", "abi.encodePacked", "ecrecover"],
    "dos": ["dos", "failed-call", "external-call-loop", "push-payment"],
    "tx_order_dependence": ["race", "front-running", "transaction-order", "tod", "approval-race"],
    "visibility": ["visibility", "default", "state-variable"],
    "deprecated_functions": ["deprecated", "sha3", "suicide", "callcode", "block.blockhash(uint)", "var"],
    "untrusted_call": ["delegatecall", "untrusted", "external-call"],
    "external_call_loop": ["loop", "external-call", "send", "transfer", "call"],
    "storage_pointer": ["storage-pointer", "uninitialized", "memory", "struct"],
    "assert_misuse": ["assert", "invariant", "misuse", "require"],
}


def _call_llm(client: Any, model: str, code: str, timeout: int = 60) -> dict[str, Any] | None:
    """Call LLM API and parse JSON response."""
    try:
        resp = client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": _SYSTEM},
                {"role": "user", "content": _USER_TEMPLATE.format(code=code)},
            ],
            response_format={"type": "json_object"},
            temperature=0.1,
            max_tokens=2048,
            timeout=timeout,
        )
        raw = resp.choices[0].message.content
        if not raw:
            return None
        # Strip markdown code fences (some providers return ```json ... ```)
        text = raw.strip()
        if text.startswith("```"):
            text = re.sub(r"^```(?:json)?\s*", "", text)
        if text.endswith("```"):
            text = text[:-3].strip()
        return json.loads(text)
    except json.JSONDecodeError as e:
        logger.error(f"LLM returned invalid JSON: {e} | raw: {raw[:200] if raw else 'empty'}")
    except Exception as e:
        logger.error(f"LLM call failed: {e}")
    return None


def _build_retrieval_query(analysis: dict[str, Any]) -> str:
    """
    Convert LLM semantic analysis into a query suitable for RAG retrieval.
    Combines code_summary, key operations, semantic tags, and vulnerability hypotheses.
    """
    parts: list[str] = []

    summary = analysis.get("code_summary", "")
    if summary:
        parts.append(summary)

    tags = analysis.get("semantic_tags", [])
    if tags:
        tag_descriptions = []
        for tag in tags:
            tag_descriptions.append(tag.replace("_", " "))
        parts.append(" | ".join(tag_descriptions))

    hypotheses = analysis.get("vulnerability_hypotheses", [])
    for h in hypotheses[:5]:
        tag = h.get("tag", "")
        reason = h.get("reason", "")
        context = h.get("context_needed", "")
        parts.append(f"{tag}: {reason}. Need: {context}")

    entry_points = analysis.get("entry_points", [])
    if entry_points:
        parts.append(f"Entry points: {', '.join(entry_points)}")

    external_deps = analysis.get("external_dependencies", [])
    if external_deps:
        parts.append(f"Uses: {', '.join(external_deps)}")

    return " | ".join(parts) if parts else "smart contract vulnerability security audit"


def _normalize(analysis: dict[str, Any]) -> dict[str, Any]:
    """Normalize LLM output to hybrid_search-compatible format."""
    tags: list[str] = analysis.get("semantic_tags", [])

    # Build patterns compatible with hybrid_search
    patterns: list[str] = []
    for tag in tags:
        tag_clean = tag.replace("-", "_").replace(" ", "_")
        p = _TAG_TO_PATTERNS.get(tag_clean, _TAG_TO_PATTERNS.get(tag, []))
        for item in p:
            if item not in patterns:
                patterns.append(item)

    # Categorize risk/protective (LLM only provides semantic tags)
    risk_sigs: list[str] = []
    protective_sigs: list[str] = []

    _RISK_TAGS = {
        "reentrancy", "flashloan", "oracle_manipulation", "access_control",
        "arithmetic", "weak_randomness", "delegatecall", "selfdestruct",
        "initialization", "nft", "encoding", "dos", "tx_order_dependence",
        "deprecated_functions", "untrusted_call", "external_call_loop",
        "storage_pointer", "assert_misuse",
    }
    _PROTECTIVE_TAGS = {"safemath", "reentrancy_guard", "openzeppelin"}

    for tag in tags:
        tag_clean = tag.replace("-", "_").replace(" ", "_")
        if tag_clean in _RISK_TAGS:
            for sig in _TAG_TO_PATTERNS.get(tag_clean, []):
                if sig not in risk_sigs:
                    risk_sigs.append(sig)
        if tag_clean in _PROTECTIVE_TAGS:
            for sig in _TAG_TO_PATTERNS.get(tag_clean, []):
                if sig not in protective_sigs:
                    protective_sigs.append(sig)

    query_text = _build_retrieval_query(analysis)

    return {
        "categories": tags,
        "risk_sigs": risk_sigs,
        "protective_sigs": protective_sigs,
        "patterns": patterns,
        "patterns_text": query_text,
        "description": analysis.get("code_summary", ""),
        "llm_confidence": float(analysis.get("confidence", 0.0)),
        "risk_score": float(analysis.get("confidence", 0.0)),
        "raw_analysis": analysis,
        "vulnerability_hypotheses": analysis.get("vulnerability_hypotheses", []),
        "analysis_notes": analysis.get("analysis_notes", ""),
        "fallback_used": False,
    }


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------

_CACHE: dict[str, dict[str, Any]] = {}
_MAX_CACHE = 64


def _fingerprint(code: str) -> str:
    """Simple cache key from code hash."""
    import hashlib
    return hashlib.sha256(code.encode()).hexdigest()[:32]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

MIN_LLM_CONFIDENCE = float(os.environ.get("LLM_MIN_CONFIDENCE", "0.0"))


def analyze(source_code: str, *, timeout: int = 60) -> dict[str, Any]:
    """
    Analyze user code with LLM to extract semantic context for RAG retrieval.

    Args:
        source_code: Solidity contract code from the user.
        timeout: LLM API timeout in seconds.

    Returns:
        dict with:
            categories, risk_sigs, protective_sigs, patterns, patterns_text,
            description, llm_confidence, risk_score, raw_analysis,
            vulnerability_hypotheses, analysis_notes, fallback_used,
            retrieval_query (the text to use for RAG search)
    """
    fp = _fingerprint(source_code)

    if fp in _CACHE:
        return _CACHE[fp]

    client = _get_client()
    model = _model()

    if client is None:
        logger.warning("LLM unavailable — returning empty analysis")
        result = _empty_result()
        result["fallback_used"] = True
        _CACHE[fp] = result
        return result

    t0 = time.time()
    raw = _call_llm(client, model, source_code, timeout=timeout)
    elapsed = time.time() - t0
    logger.info(f"LLM analysis done in {elapsed:.1f}s")

    if raw is None:
        logger.warning("LLM returned no result")
        result = _empty_result()
        result["fallback_used"] = True
        _CACHE[fp] = result
        return result

    result = _normalize(raw)
    result["retrieval_query"] = _build_retrieval_query(raw)
    result["fallback_used"] = False

    if len(_CACHE) >= _MAX_CACHE:
        oldest = next(iter(_CACHE))
        del _CACHE[oldest]
    _CACHE[fp] = result

    return result


def _empty_result() -> dict[str, Any]:
    return {
        "categories": [],
        "risk_sigs": [],
        "protective_sigs": [],
        "patterns": [],
        "patterns_text": "smart contract vulnerability security audit",
        "description": "",
        "llm_confidence": 0.0,
        "risk_score": 0.0,
        "raw_analysis": {},
        "vulnerability_hypotheses": [],
        "analysis_notes": "No analysis available",
        "fallback_used": True,
        "retrieval_query": "smart contract vulnerability security audit",
    }


def clear_cache() -> None:
    _CACHE.clear()


def to_hybrid_search_input(analysis: dict[str, Any]) -> dict[str, Any]:
    """
    Convert LLM analysis to the format hybrid_search.search() expects.

    hybrid_search.search(user_code, code_patterns=dict, top_k=5)
    code_patterns needs: patterns, categories, risk_sigs, protective_sigs, patterns_text, risk_score
    """
    return {
        "patterns": analysis.get("risk_sigs", []),
        "categories": analysis.get("categories", []),
        "risk_sigs": analysis.get("risk_sigs", []),
        "protective_sigs": analysis.get("protective_sigs", []),
        "patterns_text": analysis.get("patterns_text", ""),
        "risk_score": analysis.get("risk_score", 0.0),
        "llm_analysis": analysis,
    }


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")

    TEST_CASES = [
        (
            r"""
pragma solidity ^0.4.19;
contract AssertConstructor {
    function AssertConstructor() public { assert(false); }
}
            """,
            "SWC-110: Assert Violation",
        ),
        (
            r"""
pragma solidity ^0.4.24;
contract Proxy {
    address owner;
    constructor() public { owner = msg.sender; }
    function forward(address callee, bytes _data) public {
        require(callee.delegatecall(_data));
    }
}
            """,
            "SWC-112: Delegatecall",
        ),
        (
            r"""
pragma solidity 0.4.24;
contract Refunder {
    address[] private refundAddresses;
    mapping (address => uint) public refunds;
    constructor() {
        refundAddresses.push(0x79B483371E87d664cd39491b5F06250165e4b184);
    }
    function refundAll() public {
        for(uint x; x < refundAddresses.length; x++) {
            require(refundAddresses[x].send(refunds[refundAddresses[x]]));
        }
    }
}
            """,
            "SWC-113: DoS with Failed Call",
        ),
        (
            r"""
pragma solidity 0.4.24;
contract MyContract {
    address owner;
    function MyContract() public { owner = msg.sender; }
    function sendTo(address receiver, uint amount) public {
        require(tx.origin == owner);
        receiver.transfer(amount);
    }
}
            """,
            "SWC-115: tx.origin",
        ),
        (
            r"""
pragma solidity 0.4.24;
contract DeprecatedSimple {
    function useDeprecated() public constant {
        bytes32 blockhash = block.blockhash(0);
        bytes32 hashofhash = sha3(blockhash);
        suicide(address(0));
    }
}
            """,
            "SWC-111: Deprecated Functions",
        ),
        (
            r"""
pragma solidity ^0.4.19;
contract CryptoRoulette {
    uint256 private secretNumber;
    function shuffle() internal {
        secretNumber = uint8(sha3(now, block.blockhash(block.number-1))) % 20 + 1;
    }
    function play(uint256 number) payable public {
        Game game;
        game.player = msg.sender;
        gamesPlayed.push(game);
    }
}
            """,
            "SWC-109: Uninitialized Storage Pointer",
        ),
    ]

    for code, name in TEST_CASES:
        print(f"\n{'='*60}")
        print(f"  {name}")
        print('='*60)
        result = analyze(code, timeout=60)
        print(f"  fallback_used : {result['fallback_used']}")
        print(f"  categories    : {result['categories']}")
        print(f"  retrieval_query: {result.get('retrieval_query', '')[:200]}")
        print(f"  llm_conf      : {result['llm_confidence']:.2f}")
        if result.get("vulnerability_hypotheses"):
            print(f"  hypotheses:")
            for h in result["vulnerability_hypotheses"]:
                print(f"    [{h.get('tag','?')}] {h.get('reason','')[:100]}")
