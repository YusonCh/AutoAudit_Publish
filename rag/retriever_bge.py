"""
retriever_bge.py — Improved RAG retriever using BGE-small embedding.

Reads from rag/chroma_db_improve/ (chroma_v2_full_B_bgesm_trunc_title).
This DB was built with:
  - Embedding model : BAAI/bge-small-en-v1.5
  - Text field     : "title" prefix + description text  (strategy B)
  - Collection name : vulns
  - Record count   : 39122
  - Metadata fields : title, source, chunk_idx, n_chunks

Usage:
    from retriever_bge import retrieve_vulns, retrieve_vulns_enhanced
    results = retrieve_vulns("unchecked transferFrom call vulnerability", top_k=3)

Enhanced mode (auditor-assisted):
    results = retrieve_vulns_enhanced(
        code="pragma solidity ^0.8.0; ...",
        auditor_type="Reentrancy",
        auditor_analysis="The withdraw function calls msg.sender.call{value:} before updating balances...",
        top_k=3,
    )
"""

from __future__ import annotations

import os
import re
import threading
from functools import lru_cache
from pathlib import Path
from typing import Any

import chromadb
from chromadb.errors import NotFoundError
from sentence_transformers import SentenceTransformer

# ── DB location ────────────────────────────────────────────────────────────────
# Points to the BGE-small + title-prefix DB (strategy B, full 39k).
# User may also copy this folder to rag/chroma_db_improve/ for a self-contained setup.
_CHROMA_DIR_FALLBACK = Path(__file__).parent.parent / "v2_improved" / "embeddings" / "chroma_v2_full_B_bgesm_trunc_title"
CHROMA_DIR = Path(__file__).parent / "chroma_db_improve"
CHROMA_DIR_V2 = CHROMA_DIR / "chroma_v2_B_bgesm_trunc_title"
COLLECTION_NAME = "vulns"
MODEL_NAME = "BAAI/bge-small-en-v1.5"
DEFAULT_TOP_K = 3

# ── Module-level caches ───────────────────────────────────────────────────────
_embedding_model: SentenceTransformer | None = None
_collection = None
_model_lock = threading.Lock()


# ── Logging suppression ───────────────────────────────────────────────────────
def _cached_model_path() -> str | None:
    model_dir = Path.home() / ".cache" / "huggingface" / "hub" / "models--BAAI--bge-small-en-v1.5"
    ref_file = model_dir / "refs" / "main"
    if not ref_file.exists():
        return None
    try:
        revision = ref_file.read_text(encoding="utf-8").strip()
    except Exception:
        return None
    snapshot_dir = model_dir / "snapshots" / revision
    required = ("config.json", "modules.json", "model.safetensors", "tokenizer.json")
    if snapshot_dir.exists() and all((snapshot_dir / name).exists() for name in required):
        return str(snapshot_dir)
    return None


def _configure_model_logging() -> None:
    os.environ.setdefault("HF_HUB_DISABLE_PROGRESS_BARS", "1")
    os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
    os.environ.setdefault("TRANSFORMERS_VERBOSITY", "error")
    if _cached_model_path() is not None:
        os.environ.setdefault("HF_HUB_OFFLINE", "1")
        os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
    try:
        from huggingface_hub.utils import disable_progress_bars
        disable_progress_bars()
    except Exception:
        pass
    try:
        from transformers.utils import logging as transformers_logging
        transformers_logging.set_verbosity_error()
    except Exception:
        pass


_configure_model_logging()


# ── Lazy singletons ───────────────────────────────────────────────────────────
def _get_model() -> SentenceTransformer:
    global _embedding_model
    if _embedding_model is not None:
        return _embedding_model
    with _model_lock:
        if _embedding_model is None:
            cached_path = _cached_model_path()
            if cached_path:
                _embedding_model = SentenceTransformer(
                    cached_path,
                    local_files_only=True,
                )
            else:
                _embedding_model = SentenceTransformer(MODEL_NAME)
    return _embedding_model


def _get_collection():
    global _collection
    if _collection is not None:
        try:
            _collection.count()
            return _collection
        except NotFoundError:
            _collection = None

    if _collection is None:
        _paths_to_try = [CHROMA_DIR, CHROMA_DIR_V2, _CHROMA_DIR_FALLBACK]
        tried = []
        for db_path in _paths_to_try:
            tried.append(str(db_path))
            if db_path.exists():
                client = chromadb.PersistentClient(path=str(db_path))
                try:
                    _collection = client.get_collection(COLLECTION_NAME)
                    break
                except Exception:
                    _collection = None
        else:
            raise RuntimeError(
                f"Collection '{COLLECTION_NAME}' not found. Tried: {tried}. "
                "Please run the embedding build or copy the DB folder."
            )
    return _collection


# ── Text normalisation (mirrors retriever.py) ──────────────────────────────────
def _normalize_text(text: str) -> str:
    if not text:
        return ""
    out = text.lower()
    for pattern, repl in [
        (r"\breenter(?:ing|ed)?\b", "reentrancy"),
        (r"\breentrant\b", "reentrancy"),
        (r"\bflash[\s_-]*loan\b", "flashloan"),
        (r"\berc[\s_-]*777\b", "erc777"),
        (r"\berc[\s_-]*20\b", "erc20"),
        (r"\bprice[\s_-]*oracle\b", "oracle"),
    ]:
        out = re.sub(pattern, repl, out)
    out = re.sub(r"[^a-z0-9\s]+", " ", out)
    out = re.sub(r"\s+", " ", out).strip()
    return out


# ── Query encoding ─────────────────────────────────────────────────────────────
@lru_cache(maxsize=256)
def _encode_query_cached(normalized_query: str) -> tuple[float, ...]:
    model = _get_model()
    query_text = "Represent this sentence for searching relevant passages: " + normalized_query
    embedding = model.encode(
        query_text,
        normalize_embeddings=True,
        show_progress_bar=False,
    )
    return tuple(float(v) for v in embedding.tolist())


# ── Public API ────────────────────────────────────────────────────────────────
def retrieve_vulns(
    vulnerability_description: str,
    top_k: int = DEFAULT_TOP_K,
) -> list[dict[str, Any]]:
    """
    Search the BGE-small vector DB for similar vulnerability records.

    Parameters
    ----------
    vulnerability_description : str
        Natural-language description of the vulnerability to search for.
    top_k : int
        Number of results to return (default 3).

    Returns
    -------
    list[dict]
        Each item contains:
          - title         : vulnerability finding title from the DB
          - source        : protocol / audit source
          - chunk_idx     : which chunk of the source document this came from
          - n_chunks      : total chunks in the source document
          - similarity_score : cosine-similarity score (0–1)
    """
    if top_k <= 0:
        return []

    norm_query = _normalize_text(vulnerability_description)
    if not norm_query:
        return []

    collection = _get_collection()
    count = collection.count()
    if count <= 0:
        return []

    # Over-fetch for better recall, then trim
    fetch_n = min(count, max(DEFAULT_TOP_K * 4, top_k))
    query_embedding = list(_encode_query_cached(norm_query))

    results = collection.query(
        query_embeddings=[query_embedding],
        n_results=fetch_n,
        include=["documents", "metadatas", "distances"],
    )

    ids = results.get("ids", [[]])[0]
    docs = results.get("documents", [[]])[0]
    metas = results.get("metadatas", [[]])[0]
    dists = results.get("distances", [[]])[0]

    ranked: list[dict[str, Any]] = []
    for i in range(len(ids)):
        dist = dists[i] if i < len(dists) else 0.0
        similarity = max(0.0, min(1.0, 1.0 - float(dist)))
        meta = metas[i] if (i < len(metas) and metas[i]) else {}
        ranked.append({
            "id": ids[i],
            "title": meta.get("title", ""),
            "source": meta.get("source", ""),
            "chunk_idx": meta.get("chunk_idx", 0),
            "n_chunks": meta.get("n_chunks", 1),
            "document": docs[i] if (i < len(docs) and docs[i]) else "",
            "similarity_score": round(similarity, 4),
        })

    ranked.sort(key=lambda x: x["similarity_score"], reverse=True)
    ranked = ranked[:top_k]

    # Return only the clean public fields (drop internal 'id')
    return [
        {
            "title": r["title"],
            "source": r["source"],
            "chunk_idx": r["chunk_idx"],
            "n_chunks": r["n_chunks"],
            "similarity_score": r["similarity_score"],
            "document": r.get("document", ""),
        }
        for r in ranked
    ]


def warmup() -> None:
    """Eagerly load the model and collection so the first real query is fast."""
    _get_collection()
    _get_model()
    _encode_query_cached("warmup reentrancy flashloan oracle manipulation")


# ── Auditor type → KB natural-language query vocabulary mapping ─────────────────
# Maps the canonical auditor type name (e.g. "Reentrancy") to one or more
# natural-language phrases that appear in the KB document titles / descriptions.
# These phrases are embedded together with the code snippet to steer the retriever
# toward the correct cluster of findings.
#
# How it works:
#   1. auditor.classify_simple(code) returns auditor_type  (e.g. "Reentrancy")
#   2. We look up the canonical phrase(s) here.
#   3. We build:  "reentrancy vulnerability ... [code snippet]"
#      instead of the generic "Describe the vulnerability pattern: CEIViolationReentrancy ..."
#
# KB title keywords were extracted from a 500-doc sample of chroma_v2_full_B:
#   - Re-entrancy / reentrancy appears in ~hundreds of titles
#   - "no slippage" appears in multiple findings
#   - "permit" appears in multiple findings
#   - "abi.encodePacked" + "hash collision" appears explicitly
#   - etc.

_AUDITOR_TYPE_TO_KB_PHRASES: dict[str, list[str]] = {
    "Reentrancy": [
        "reentrancy",
        "re-entrancy",
        "reentrancy attack",
        "re-entrancy vulnerability",
    ],
    "Access-Control": [
        "access control",
        "missing access control",
        "no access control",
        "unauthorized access",
    ],
    "Oracle-Manipulation": [
        "oracle manipulation",
        "price manipulation",
        "chainlink stale",
        "latestRoundData",
        "TWAP manipulation",
    ],
    "Flash-Loan-Attack": [
        "flash loan attack",
        "flashloan attack",
        "flash-loan",
        "price manipulation",
    ],
    "Arithmetic": [
        "arithmetic overflow",
        "integer overflow",
        "integer underflow",
        "unsafe downcast",
        "precision loss",
    ],
    "Weak-Randomness": [
        "weak randomness",
        "predictable random",
        "blockhash randomness",
        "block.timestamp random",
    ],
    "Front-Running": [
        "front-running",
        "frontrunning",
        "sandwich attack",
        "MEV",
    ],
    "DOS-Attack": [
        "denial of service",
        "unbounded loop",
        "gas DOS",
        "DoS",
    ],
    "Signature-Vulnerability": [
        "signature vulnerability",
        "signature replay",
        "ecrecover address(0)",
        "invalid signature",
    ],
    "Permit-Vulnerability": [
        "permit function",
        "EIP-2612",
        "permit vulnerability",
        "signature replay",
    ],
    "Incorrect-Reward-Calculation": [
        "incorrect reward",
        "reward calculation bug",
        "reward miscalculation",
    ],
    "Incorrect-calculation": [
        "incorrect calculation",
        "wrong calculation",
        "rounding error",
        "incorrect amount",
    ],
    "Logic-Flaw": [
        "logic flaw",
        "logic bug",
        "incorrect logic",
        "business logic bug",
    ],
    "Storage-Collision": [
        "storage collision",
        "proxy storage",
        "storage layout mismatch",
    ],
    "Self-Destruct": [
        "selfdestruct",
        "self-destruct",
        "force send ether",
        "suicidal contract",
    ],
    "NFT-Vulnerability": [
        "NFT vulnerability",
        "ERC721 safeTransferFrom",
        "onERC721Received",
    ],
    "Encoding": [
        "abi.encodePacked collision",
        "hash collision",
        "encodePacked",
    ],
    "Rug-Pull": [
        "rug pull",
        "owner drain funds",
        "admin can steal",
    ],
    "Bridge": [
        "bridge vulnerability",
        "cross-chain replay",
        "bridge hack",
    ],
    "Not-Slippage-Protection": [
        "no slippage protection",
        "missing slippage",
        "slippage protection",
        "MEV sandwich",
    ],
    "Precision-Loss": [
        "precision loss",
        "rounding down",
        "dust loss",
        "divide before multiply",
    ],
    "Uninitialized-State-Variables": [
        "uninitialized storage",
        "uninitialized proxy",
        "implementation not initialized",
    ],
    "Initialization": [
        "unprotected initialize",
        "initialize vulnerability",
        "missing initializer guard",
    ],
    "Delegatecall-Vulnerability": [
        "delegatecall vulnerability",
        "untrusted delegatecall",
        "delegatecall storage corruption",
    ],
    "Bypass-Iscontract": [
        "bypass iscontract",
        "isContract bypass",
        "eoa check bypass",
    ],
    "Arbitrage": [
        "arbitrage",
        "dex price discrepancy",
    ],
    "Donation-Attack": [
        "donation attack",
        "donation vulnerability",
    ],
    "Bypassed-Insolvency-Check": [
        "insolvency check bypassed",
        "undercollateralized",
        "health factor check",
    ],
    "Transient-Storage-Misuse": [
        "transient storage",
        "tstore tload",
        "EIP-1153",
    ],
}


def retrieve_vulns_enhanced(
    code: str,
    auditor_type: str,
    auditor_analysis: str | None = None,
    top_k: int = DEFAULT_TOP_K,
) -> list[dict[str, Any]]:
    """
    Retrieve vulnerability records using auditor-assistance and type-to-KB mapping.

    Steps:
      1. Map ``auditor_type`` to natural-language KB phrases (e.g. "Reentrancy" → "reentrancy").
      2. Build an enhanced query: ``"[KB phrase] ... [code snippet truncated to 600 chars]"``.
      3. Embed and search the vector DB.

    This typically yields significantly better recall than a raw description query
    for types whose canonical name does NOT appear verbatim in the KB titles
    (e.g. "Not-Slippage-Protection" vs "no slippage protection").

    Parameters
    ----------
    code : str
        Solidity source code to search for.
    auditor_type : str
        Canonical vulnerability type from ``auditor.classify_simple()``
        (e.g. "Reentrancy", "Not-Slippage-Protection").
        If the type is not in the mapping table, falls back to a plain
        ``auditor_type`` query term.
    auditor_analysis : str, optional
        Free-text analysis from the auditor. If provided, a short prefix
        (first 200 chars) is prepended to the query to give the retriever
        additional semantic context.
    top_k : int
        Number of results to return (default 3).

    Returns
    -------
    list[dict]
        Same shape as ``retrieve_vulns()``:
          - title, source, chunk_idx, n_chunks, similarity_score

    Example
    -------
    >>> from rag.auditor import audit
    >>> from rag.retriever_bge import retrieve_vulns_enhanced
    >>>
    >>> ar = audit(code=contract_code, api_key="sk-...", ...)
    >>> results = retrieve_vulns_enhanced(
    ...     code=contract_code,
    ...     auditor_type=ar["type"],
    ...     auditor_analysis=ar.get("analysis"),
    ...     top_k=5,
    ... )
    """
    if top_k <= 0:
        return []

    # Step 1: resolve canonical phrase(s) for this auditor type
    phrases = _AUDITOR_TYPE_TO_KB_PHRASES.get(auditor_type, [auditor_type.lower()])

    # Step 2: build the enhanced query string
    code_truncated = code[:600] if code else ""
    phrase_part = " | ".join(phrases)
    query_parts = [phrase_part]
    if auditor_analysis:
        snippet = auditor_analysis.split("---ANALYSIS---")[-1].split("---")[0].strip()
        if snippet:
            query_parts.append(snippet[:200])
    query_parts.append(code_truncated)
    enhanced_query = " | ".join(query_parts)

    # Step 3: search
    return retrieve_vulns(enhanced_query, top_k=top_k)


# ── Self-test ─────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    warmup()
    test_queries = [
        "contract calls transfer before updating balance allowing re-entrancy attack",
        "unsafe downcast from uint256 to uint128 without bounds check",
        "swap function has no slippage or deadline protection",
        "delegatecall to untrusted library corrupts storage layout",
        "blockhash used as source of randomness is predictable by miners",
    ]
    for q in test_queries:
        print(f"\nQuery: {q}")
        results = retrieve_vulns(q, top_k=3)
        if not results:
            print("  (no results above threshold)")
        for i, r in enumerate(results, 1):
            print(f"  [{i}] score={r['similarity_score']} | {r['title']} | src={r['source']}")
