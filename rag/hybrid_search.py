"""
hybrid_search.py

Hybrid retrieval engine that combines:
1. Dense vector search (via ChromaDB, same index as retriever.py)
2. Sparse keyword matching (vuln_type, attack_primitives, tags, aliases)
3. Code-signature → vuln-type mapping (from code_parser.py signals)

The output is a ranked list of candidate POC records, each enriched with
code-pattern signals and a confidence score.

Public API
----------
    search(user_code: str, top_k: int = 5) -> list[dict]
        Main entry point. Takes Solidity source code and returns ranked
        vulnerability matches from the knowledge base.

    _build_code_query(code_patterns: dict) -> str
        Convert code-parser output into a retrieval-friendly text query.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from rag.retriever import (
    _get_collection,
    _encode_query_cached,
    _load_records_index,
    _build_doc_idf,
    _tokenize,
    _normalize_text,
    COLLECTION_NAME,
    CHROMA_DIR,
    DEFAULT_TOP_N,
)

# ---------------------------------------------------------------------------
# Code-signature → vulnerability-type mapping
# Used to boost results that match the detected code pattern.
# ---------------------------------------------------------------------------

# Maps code_parser signatures → keyword strings that appear in vuln_type fields
# or description fields in the knowledge base.
_SIG_TO_VULN_KEYWORDS: dict[str, list[str]] = {
    # Reentrancy
    "external-call-with-value-before-state": [
        "reentran", "re-entran", "swc-107",
    ],
    "low-level-call": [
        "reentran", "low-level-call", "unsafe-call",
        "call-injection",
    ],
    "call-with-value": [
        "reentran", "call", "withdraw",
    ],
    "value-transfer-to-address": [
        "reentran", "external-call", "withdraw",
    ],
    "receive-function": [
        "reentran", "callback", "receive",
    ],
    "fallback-function": [
        "reentran", "callback", "fallback",
    ],
    "balance-increment-before-external": [
        "reentran", "state-update", "race-condition",
    ],
    "erc777-callback": [
        "erc777", "reentran", "callback",
    ],
    "reentrancy-guard": [],  # protective — no boost
    "reentrancy-check": [],   # protective — no boost

    # Flashloan
    "erc20-token-interface": [
        "flashloan", "flash-loan", "defi", "lending",
    ],
    "dex-interface": [
        "flashloan", "dex", "swap", "amm",
    ],
    "dex-swap": [
        "swap", "amm", "flashloan",
    ],
    "dex-protocol-name": [
        "uniswap", "sushi", "curve", "balancer", "pancake", "dex",
    ],
    "flashloan-keyword": [
        "flashloan", "flash-loan",
    ],
    "lending-protocol": [
        "lending", "borrow", "flashloan",
    ],
    "aave-flashloan": [
        "aave", "flashloan",
    ],
    "flashloan-borrower": [
        "flashloan", "borrower",
    ],

    # Oracle manipulation
    "chainlink-latestRoundData": [
        "oracle", "chainlink", "price", "manipulation",
        "stale",
    ],
    "chainlink-deprecated-answer": [
        "oracle", "chainlink", "deprecated",
    ],
    "uniswap-getReserves": [
        "oracle", "manipulation", "spot-price", "getreserves",
        "amm", "dex",
    ],
    "dex-getAmounts": [
        "oracle", "amm", "swap", "price",
    ],
    "price-check": [
        "oracle", "price", "validation",
    ],
    "oracle-keyword": [
        "oracle", "price-feed", "manipulation",
    ],
    "spot-price": [
        "oracle", "spot", "price", "manipulation",
    ],
    "twap": [
        "twap", "oracle", "average",
    ],
    "chainlink-aggregator": [
        "chainlink", "oracle", "aggregator",
    ],
    "price-feed-variable": [
        "oracle", "price-feed",
    ],

    # Arithmetic
    "balance-add-without-safemath": [
        "overflow", "arithmetic", "safemath", "integer",
    ],
    "balance-plus-equal": [
        "overflow", "arithmetic", "safemath",
    ],
    "balance-minus-equal": [
        "underflow", "arithmetic", "safemath",
    ],
    "safemath-used": [],  # protective
    "safe-cast": [],      # protective

    # Access control
    "access-control-modifier": [
        "access", "permission", "owner", "admin",
    ],
    "explicit-sender-check": [
        "access", "owner", "admin", "permission",
    ],
    "openzeppelin-ownable": [],    # protective
    "openzeppelin-accesscontrol": [],  # protective
    "tx-origin-usage": [
        "tx.origin", "phishing", "authorization",
    ],
    "tx-origin-variable": [
        "tx.origin", "phishing",
    ],

    # Critical / miscellaneous
    "selfdestruct-call": [
        "selfdestruct", "destroy", "kill",
    ],
    "suicide-call": [
        "selfdestruct", "suicide",
    ],
    "delegatecall-usage": [
        "delegatecall", "library", "proxy",
    ],
    "ecrecover-usage": [
        "signature", "ecrecover", "replay",
    ],
    "unsafe-encoding": [
        "encoding", "collision", "hash", "signature",
    ],
    "packed-encoding-tuple": [
        "packed", "encoding", "collision", "signature",
    ],
    "block-timestamp": [
        "timestamp", "manipulation", "lottery", "random",
    ],
    "past-blockhash": [
        "random", "blockhash", "lottery",
    ],
    "randomness-source": [
        "random", "lottery", "manipulation",
    ],
    "extcodesize-check": [
        "constructor", "bypass", "eoa",
    ],
    "iscontract-function": [
        "constructor", "eoa", "check",
    ],
    "approval-race-condition": [
        "approve", "race", "allowance",
    ],
    "safe-allowance": [],  # protective
    "transfer-from": [
        "transfer", "approval", "erc20",
    ],
    "pause-function": [
        "pause", "admin", "emergency",
    ],
    "paused-check": [
        "pause", "emergency", "admin",
    ],
    "initializer-function": [
        "initializer", "proxy", "implementation",
    ],
    "reinitializer": [
        "reinitializer", "proxy", "initialization",
    ],
    "nft-receiver-hook": [
        "nft", "erc721", "receiver", "hook",
    ],
    "nft-callback": [
        "nft", "erc721", "callback",
    ],
    "unprotected-nft-callback": [
        "nft", "erc721", "unprotected", "theft",
    ],
    "balance-division": [
        "precision", "loss", "division", "arithmetic",
    ],
    "price-multiplication": [
        "arithmetic", "overflow", "price",
    ],
    "price-division": [
        "precision", "loss", "division",
    ],
    "overflow-mention": [
        "overflow", "arithmetic", "safemath",
    ],
    "block-gaslimit": [
        "gas", "limit", "manipulation",
    ],
}

# Priority order of vulnerability types (from most critical to least)
_VULN_PRIORITY = {
    "reentran": 10,
    "flashloan": 9,
    "oracle": 9,
    "access": 7,
    "arithmetic": 7,
    "overflow": 7,
    "delegatecall": 8,
    "selfdestruct": 9,
    "tx.origin": 6,
    "random": 6,
    "nft": 6,
    "encoding": 6,
    "initialization": 7,
    "pause": 5,
}

# Code signatures that indicate high confidence when combined with a matching record
_HIGH_CONFIDENCE_SIGS = {
    "call-with-value", "external-call-with-value-before-state",
    "selfdestruct-call", "suicide-call", "delegatecall-usage",
    "unsafe-encoding", "packed-encoding-tuple", "tx-origin-usage",
    "unprotected-nft-callback", "reinitializer",
}


def _score_keyword_match(text: str, keywords: list[str]) -> float:
    """Return 0.0-1.0 based on keyword overlap."""
    if not keywords or not text:
        return 0.0
    text_lower = text.lower()
    matched = sum(1 for kw in keywords if kw.lower() in text_lower)
    return min(1.0, matched / max(1, len(keywords)))


def _score_category_match(record: dict[str, Any], sig: str) -> float:
    """Score how well a record matches a code signature category."""
    vuln_type = record.get("vuln_type", "").lower()
    description = record.get("description", "").lower()
    primitives = " ".join(record.get("attack_primitives", [])).lower()
    tags = " ".join(record.get("tags", [])).lower()

    combined = f"{vuln_type} {description} {primitives} {tags}"

    keywords = _SIG_TO_VULN_KEYWORDS.get(sig, [])
    return _score_keyword_match(combined, keywords)


def _get_vuln_priority(record: dict[str, Any]) -> float:
    """Higher = more critical."""
    vuln_type = record.get("vuln_type", "").lower()
    description = record.get("description", "").lower()
    combined = f"{vuln_type} {description}"
    max_prio = 0.0
    for kw, score in _VULN_PRIORITY.items():
        if kw in combined:
            max_prio = max(max_prio, score)
    return max_prio


def _build_code_query(code_patterns: dict) -> str:
    """
    Convert the output of code_parser.extract_patterns() into a text query
    suitable for dense vector retrieval.
    """
    categories = code_patterns.get("categories", [])
    sigs = code_patterns.get("patterns", [])
    risk_sigs = code_patterns.get("risk_sigs", [])
    protective_sigs = code_patterns.get("protective_sigs", [])

    parts: list[str] = []

    # Add category-level terms (most important)
    # When weak_randomness is detected, exclude oracle_manipulation to avoid
    # confusing blockhash-based randomness with Chainlink/oracle price feeds
    active_categories = list(categories)
    if "weak_randomness" in active_categories and "oracle_manipulation" in active_categories:
        active_categories.remove("oracle_manipulation")
    cat_map = {
        "reentrancy": "reentrancy vulnerability external call state update attack pattern",
        "flashloan": "flashloan attack price manipulation DeFi lending vulnerability",
        "oracle_manipulation": "oracle price manipulation AMM DEX Chainlink staleness vulnerability",
        "access_control": "access control permission owner vulnerability bypass",
        "arithmetic": "integer overflow underflow arithmetic vulnerability SafeMath",
        "initialization": "proxy initialization vulnerability initializer implementation",
        "nft": "NFT ERC721 callback hook vulnerability receiver",
        "weak_randomness": "weak randomness blockhash timestamp manipulation lottery vulnerability miner attack",
    }
    for cat in active_categories:
        if cat in cat_map:
            parts.append(cat_map[cat])

    # Add risk signature keywords
    sig_map = {
        "call-with-value": "external call value reentrancy withdraw before state",
        "external-call-with-value-before-state": "external call value before state reentrancy",
        "low-level-call": "low level call reentrancy vulnerability",
        "receive-function": "receive fallback callback reentrancy",
        "fallback-function": "fallback receive reentrancy callback",
        "balance-increment-before-external": "balance update after external call reentrancy",
        "erc777-callback": "ERC777 callback hook reentrancy",
        "chainlink-latestRoundData": "Chainlink oracle latestRoundData staleness price",
        "chainlink-deprecated-answer": "Chainlink deprecated latestAnswer oracle vulnerability",
        "uniswap-getReserves": "Uniswap getReserves spot price oracle manipulation",
        "dex-swap": "DEX swap AMM price manipulation flashloan",
        "price-check": "price validation oracle manipulation",
        "oracle-keyword": "oracle price feed manipulation vulnerability",
        "spot-price": "spot price oracle manipulation DEX",
        "tx-origin-usage": "tx.origin phishing authorization vulnerability",
        "selfdestruct-call": "selfdestruct destroy contract vulnerability",
        "delegatecall-usage": "delegatecall library vulnerability proxy",
        "unsafe-encoding": "abi.encodePacked hash collision signature replay",
        "packed-encoding-tuple": "packed encoding collision signature vulnerability",
        "block-timestamp": "block.timestamp manipulation randomness vulnerability",
        "past-blockhash": "blockhash randomness manipulation vulnerability",
        "randomness-source": "weak randomness manipulation lottery vulnerability",
        "initializer-function": "initializer proxy vulnerability implementation",
        "reinitializer": "reinitializer proxy vulnerability initialization",
        "nft-callback": "ERC721 callback NFT receiver vulnerability",
        "unprotected-nft-callback": "ERC721 unprotected callback NFT theft vulnerability",
        "approval-race-condition": "approve race condition ERC20 allowance vulnerability",
        "iscontract-function": "isContract EOA constructor bypass vulnerability",
        "extcodesize-check": "extcodesize check constructor bypass vulnerability",
        "balance-division": "precision loss division arithmetic vulnerability",
        "price-multiplication": "price multiplication overflow arithmetic vulnerability",
    }

    for sig in risk_sigs:
        if sig in sig_map and sig not in protective_sigs:
            parts.append(sig_map[sig])

    return " | ".join(parts) if parts else "smart contract vulnerability security audit"


def _hybrid_score(
    dense_score: float,
    sparse_score: float,
    code_sig_score: float,
    vuln_priority: float,
    has_high_conf_sig: bool,
) -> float:
    """
    Combine multiple signals into a single 0-1 score.

    Weights:
        dense retrieval         : 40%  (semantic similarity to knowledge base)
        sparse keyword match    : 15%  (vuln_type / primitives overlap)
        code signature match    : 25%  (how well record matches detected code)
        vulnerability priority  : 10%  (prioritize critical vulns)
        high-confidence sig    : 10%  (bonus when code signature is unambiguous)
    """
    priority_norm = vuln_priority / 10.0 if vuln_priority > 0 else 0.0
    conf_bonus = 0.1 if has_high_conf_sig else 0.0

    hybrid = (
        0.40 * dense_score
        + 0.15 * sparse_score
        + 0.25 * code_sig_score
        + 0.10 * priority_norm
        + conf_bonus
    )
    return min(1.0, max(0.0, hybrid))


def search(user_code: str, code_patterns: dict | None = None, top_k: int = 5) -> list[dict]:
    """
    Hybrid retrieval: find vulnerability records matching user Solidity code.

    Parameters
    ----------
    user_code     : Solidity source code string.
    code_patterns : Optional pre-computed patterns from code_parser.extract_patterns().
                    If None, will be computed automatically.
    top_k         : Maximum number of results to return.

    Returns
    -------
    List of dicts, each containing:
        vuln_type          : Vulnerability type label
        source_protocol    : Protocol name in the knowledge base
        description        : Vulnerability description
        poc_template       : Proof-of-concept exploit code
        similarity_score   : Combined hybrid score (0-1)
        dense_score        : Raw vector similarity
        sparse_score       : Raw keyword match score
        code_match_score   : Code signature match score
        matched_signatures : Which code signatures matched this record
        vuln_priority      : Vulnerability severity priority
    """
    if top_k <= 0:
        return []

    # ── Step 1: Parse code if not provided ───────────────────────────────────
    if code_patterns is None:
        from rag.code_parser import extract_patterns
        code_patterns = extract_patterns(user_code)

    sigs = set(code_patterns.get("patterns", []))
    risk_sigs = set(code_patterns.get("risk_sigs", []))
    categories = code_patterns.get("categories", [])

    # ── Step 2: Build text query for dense retrieval ───────────────────────
    # Priority: LLM-generated retrieval query > code_parser query
    retrieval_query = code_patterns.get("retrieval_query", "")
    if retrieval_query:
        query_text = retrieval_query
    else:
        query_text = _build_code_query(code_patterns)
    norm_query = _normalize_text(query_text)

    # ── Step 3: Dense retrieval ─────────────────────────────────────────────
    collection = _get_collection()
    record_by_id = _load_records_index()
    idf_by_token = _build_doc_idf()

    count = collection.count()
    if count <= 0:
        return []

    top_n = min(count, max(DEFAULT_TOP_N * 3, top_k * 6))
    query_embedding = list(_encode_query_cached(norm_query))

    results = collection.query(
        query_embeddings=[query_embedding],
        n_results=top_n,
        include=["documents", "metadatas", "distances"],
    )

    ids = results.get("ids", [[]])[0]
    docs = results.get("documents", [[]])[0]
    metas = results.get("metadatas", [[]])[0]
    dists = results.get("distances", [[]])[0]

    if not ids:
        return []

    # ── Step 4: Score each candidate ────────────────────────────────────────
    scored: list[dict[str, Any]] = []

    for i, rid in enumerate(ids):
        dense = max(0.0, min(1.0, 1.0 - float(dists[i]) if i < len(dists) else 0.0))
        doc_text = docs[i] if i < len(docs) and docs[i] else ""

        # Sparse: token overlap with description fields
        query_tokens = _tokenize(norm_query)
        if query_tokens and doc_text:
            doc_tokens = set(_tokenize(doc_text))
            overlap = doc_tokens.intersection(query_tokens)
            if overlap:
                numerator = sum(idf_by_token.get(t, 1.0) for t in overlap)
                denominator = sum(idf_by_token.get(t, 1.0) for t in query_tokens)
                sparse = min(1.0, numerator / max(1, denominator)) if denominator else 0.0
            else:
                sparse = 0.0
        else:
            sparse = 0.0

        raw = record_by_id.get(rid, {})
        meta = metas[i] if i < len(metas) and metas[i] else {}

        # Code signature matching
        code_sig_scores: list[float] = []
        matched_sigs: list[str] = []
        for sig in sigs:
            score = _score_category_match(raw, sig)
            if score > 0:
                code_sig_scores.append(score)
                matched_sigs.append(sig)

        code_sig_score = max(code_sig_scores) if code_sig_scores else 0.0
        has_high_conf = any(sig in _HIGH_CONFIDENCE_SIGS for sig in matched_sigs)

        vuln_priority = _get_vuln_priority(raw)

        hybrid = _hybrid_score(
            dense, sparse, code_sig_score, vuln_priority, has_high_conf
        )

        vuln_type = meta.get("vuln_type") or raw.get("vuln_type", "")
        source_protocol = meta.get("protocol_name") or raw.get("protocol_name", "")

        # ── Step 5: Category gating ─────────────────────────────────────────
        # If code detected "reentrancy" but the record is about "oracle",
        # penalize unless code_sig_score is high enough.
        category_penalty = 0.0
        record_categories: list[str] = []
        if categories:
            record_categories = _detect_record_categories(raw)
            if not any(c in record_categories for c in categories):
                # Code detected X but record is about Y — apply penalty
                # But only if dense score is mediocre (i.e., record was returned
                # just because it shares some generic keywords)
                if dense < 0.7:
                    category_penalty = 0.15
                elif dense < 0.5:
                    category_penalty = 0.30

        hybrid = max(0.0, hybrid - category_penalty)

        scored.append({
            "id": rid,
            "vuln_type": vuln_type,
            "source_protocol": source_protocol,
            "description": raw.get("description", ""),
            "poc_template": raw.get("poc_template", ""),
            "mitigation": raw.get("metadata", {}).get("mitigation", ""),
            "references": raw.get("metadata", {}).get("references", []),
            "similarity_score": round(hybrid, 4),
            "dense_score": round(dense, 4),
            "sparse_score": round(sparse, 4),
            "code_match_score": round(code_sig_score, 4),
            "matched_signatures": matched_sigs,
            "vuln_priority": vuln_priority,
            "categories_detected": categories,
            "categories_record": record_categories,
            "risk_score": code_patterns.get("risk_score", 0.0),
        })

    # ── Step 6: Sort and trim ───────────────────────────────────────────────
    scored.sort(key=lambda x: x["similarity_score"], reverse=True)
    return scored[:top_k]


def _detect_record_categories(record: dict[str, Any]) -> list[str]:
    """Infer vulnerability categories from a knowledge base record."""
    vuln_type = record.get("vuln_type", "").lower()
    description = record.get("description", "").lower()
    primitives = " ".join(record.get("attack_primitives", [])).lower()
    tags = " ".join(record.get("tags", [])).lower()
    combined = f"{vuln_type} {description} {primitives} {tags}"

    cats: list[str] = []
    if any(k in combined for k in ["reentran", "swc-107"]):
        cats.append("reentrancy")
    if any(k in combined for k in ["flashloan", "flash-loan", "flash_loan"]):
        cats.append("flashloan")
    if any(k in combined for k in ["oracle", "manipulation", "chainlink", "price feed"]):
        cats.append("oracle_manipulation")
    if any(k in combined for k in ["access", "permission", "owner", "tx.origin", "txorigin"]):
        cats.append("access_control")
    if any(k in combined for k in ["overflow", "arithmetic", "safemath", "underflow"]):
        cats.append("arithmetic")
    if any(k in combined for k in ["delegatecall", "library"]):
        cats.append("delegatecall")
    if any(k in combined for k in ["selfdestruct", "suicide", "kill"]):
        cats.append("selfdestruct")
    if any(k in combined for k in ["nft", "erc721", "receiver"]):
        cats.append("nft")
    if any(k in combined for k in ["encoding", "collision", "replay"]):
        cats.append("encoding")
    if any(k in combined for k in ["initialization", "initializer", "proxy"]):
        cats.append("initialization")
    if any(k in combined for k in ["random", "lottery", "timestamp"]):
        cats.append("randomness")
    if any(k in combined for k in ["pause", "emergency"]):
        cats.append("pause")
    return cats


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("Hybrid search self-test — import and run detector_cli.py for full demo")
    print("Basic API: from rag.hybrid_search import search")
