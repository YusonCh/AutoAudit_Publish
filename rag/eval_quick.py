"""
Minimalist RAG review: only tests search quality, does not run LLM answer generation/evaluation.
Each use case only requires one LLM call (llm_preprocessor analyzes code semantics).
"""
import sys
import time
import json
import statistics
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from rag.llm_preprocessor import analyze
from rag.hybrid_search import search
from rag.vuln_detector import _merge_duplicate_categories

# ── 测试用例 ──────────────────────────────────────────────────────────
TEST_CASES = [
    {
        "id": "c1", "name": "ReentrancyVault",
        "code": """
pragma solidity ^0.8.0;
contract ReentrancyVault {
    mapping(address => uint) public balances;
    function deposit() external payable { balances[msg.sender] += msg.value; }
    function withdraw(uint amount) external {
        require(balances[msg.sender] >= amount);
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success);
        balances[msg.sender] -= amount;
    }
}
""",
        "expected_vuln": "reentrancy",
    },
    {
        "id": "c2", "name": "ERC777Reentrancy",
        "code": """
pragma solidity ^0.8.0;
interface IERC777 {
    function send(address to, uint256 amount, bytes calldata data) external;
    function balanceOf(address who) external view returns (uint256);
}
contract VulnerableToken is IERC777 {
    mapping(address => uint) balances;
    function send(address to, uint amount, bytes calldata) external {
        require(balances[msg.sender] >= amount);
        balances[msg.sender] -= amount;
        balances[to] += amount;
        (bool ok, ) = to.call{value: 0}("");
        require(ok);
    }
    function balanceOf(address who) external view returns (uint) { return balances[who]; }
}
""",
        "expected_vuln": "reentrancy",
    },
    {
        "id": "c3", "name": "FlashloanOracleManipulation",
        "code": """
pragma solidity ^0.8.0;
contract PriceOracle {
    mapping(address => uint256) public prices;
    function setPrice(address token, uint256 price) external { prices[token] = price; }
    function getPrice(address token) external view returns (uint256) { return prices[token]; }
}
contract LiquidationBot {
    PriceOracle oracle;
    function liquidate(address borrower, address token) external {
        uint price = oracle.getPrice(token);
        require(price > 0);
    }
}
""",
        "expected_vuln": "oracle manipulation",
    },
    {
        "id": "c4", "name": "UnprotectedNFTBurn",
        "code": """
pragma solidity ^0.8.0;
interface IERC721 {
    function ownerOf(uint256 tokenId) external view returns (address);
    function transferFrom(address from, address to, uint256 tokenId) external;
    function burn(uint256 tokenId) external;
}
contract VulnerableNFT {
    mapping(uint => address) owners;
    function burn(uint256 tokenId) external {
        require(msg.sender == owners[tokenId]);
        delete owners[tokenId];
    }
}
""",
        "expected_vuln": "access control",
    },
    {
        "id": "c5", "name": "IntegerOverflow",
        "code": """
pragma solidity ^0.8.0;
contract Bank {
    mapping(address => uint256) public balances;
    function deposit() external payable { balances[msg.sender] += msg.value; }
    function withdrawAll() external {
        uint256 amount = balances[msg.sender];
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }
}
""",
        "expected_vuln": "arithmetic",
    },
]

NORMALIZED_VULN = {
    "reentrancy": {"reentrancy", "reentrancy_attack", "reentrancy_vulnerability", "recursive_call", "swc-107"},
    "oracle manipulation": {"oracle manipulation", "price oracle", "flashloan", "price_manipulation", "oracle_manipulation", "price manipulation", "flash loan", "twap", "swap manipulation"},
    "access control": {"access control", "access_control", "unprotected", "owner_only", "permission", "missing_access_control", "swc-105", "swc-106"},
    "arithmetic": {"arithmetic", "integer overflow", "overflow", "underflow", "unchecked", "swc-101", "swc-129"},
    "selfdestruct": {"selfdestruct", "suicide", "selfdestruct_injection", "kill_contract", "swc-106"},
    "delegatecall": {"delegatecall", "delegate_call", "proxy", "storage_collision", "swc-112"},
    "front-running": {"front-running", "front running", "frontrun", "sandwich", "sandwich_attack", "mev", "arbitrage"},
    "tx.origin": {"tx.origin", "tx.origin_phishing", "phishing", "swc-115"},
    "weak randomness": {"weak randomness", "randomness", "random", "blockhash", "block.number", "predictable", "entropy"},
    "initialization": {"uninitialized", "initialization", "proxy_initialization", "missing_initializer", "init_php"},
}


def _match_vuln_type(vuln_type_raw: str, expected: str) -> bool:
    raw = (vuln_type_raw or "").lower().strip()
    if not raw:
        return False
    norm_expected = NORMALIZED_VULN.get(expected, {expected})
    for kw in norm_expected:
        if kw in raw or raw in kw:
            return True
    return False


def _run_single(case: dict) -> dict:
    print(f"\n[Case: {case['name']}]")
    t0 = time.time()

    # Step 1: LLM analysis of code semantics
    analysis = analyze(case["code"])
    llm_elapsed = time.time() - t0
    print(f"  LLM analysis: {llm_elapsed:.1f}s  fallback={analysis.get('fallback_used')}")
    print(f"  LLM categories: {analysis.get('categories', [])[:3]}")
    print(f"  LLM risk_sigs: {analysis.get('risk_sigs', [])[:3]}")

    # Step 2: Retrieval
    t1 = time.time()
    patterns = {
        "categories": analysis.get("categories", []),
        "risk_sigs": analysis.get("risk_sigs", []),
    }
    raw_results = search(case["code"], code_patterns=patterns, top_k=5)
    merged = _merge_duplicate_categories(raw_results)
    retrieval_elapsed = time.time() - t1
    print(f"  Retrieval: {retrieval_elapsed:.1f}s  -> {len(merged)} results")

    # Step 3: Evaluation
    total_elapsed = time.time() - t0
    top1 = merged[0] if merged else {}
    top3_vulns = [r.get("vuln_type", "").lower() for r in merged[:3]]

    top1_match = _match_vuln_type(top1.get("vuln_type", ""), case["expected_vuln"])
    top3_match = any(_match_vuln_type(v, case["expected_vuln"]) for v in top3_vulns)

    sims = [r.get("similarity_score", 0.0) for r in merged]

    print(f"  Top1 vuln_type : {top1.get('vuln_type', 'N/A')}")
    print(f"  Top1 sim       : {top1.get('similarity_score', 0):.3f}")
    print(f"  Top1 match     : {top1_match}  (expected={case['expected_vuln']})")
    print(f"  Top3 match     : {top3_match}")

    return {
        "id": case["id"],
        "name": case["name"],
        "expected_vuln": case["expected_vuln"],
        "llm_elapsed_s": round(llm_elapsed, 1),
        "retrieval_elapsed_s": round(retrieval_elapsed, 1),
        "total_elapsed_s": round(total_elapsed, 1),
        "fallback_used": analysis.get("fallback_used"),
        "llm_categories": analysis.get("categories", []),
        "num_results": len(merged),
        "top1_vuln_type": top1.get("vuln_type", ""),
        "top1_sim": round(top1.get("similarity_score", 0), 3),
        "top3_vuln_types": top3_vulns,
        "vuln_match_top1": top1_match,
        "vuln_match_top3": top3_match,
        "avg_sim": round(statistics.mean(sims), 3) if sims else 0,
    }


def main():
    print("=" * 60)
    print("Minimalist RAG review — only tests retrieval quality")
    print("=" * 60)

    results = []
    for case in TEST_CASES:
        r = _run_single(case)
        results.append(r)

    # ── 汇总 ────────────────────────────────────────────────
    print("\n" + "=" * 60)
    print("Summary results")
    print("=" * 60)

    n = len(results)
    top1_rate = round(sum(r["vuln_match_top1"] for r in results) / n, 3)
    top3_rate = round(sum(r["vuln_match_top3"] for r in results) / n, 3)
    avg_sim = round(statistics.mean(r["avg_sim"] for r in results), 3)
    total_time = round(sum(r["total_elapsed_s"] for r in results), 1)
    fallback_count = sum(1 for r in results if r["fallback_used"])

    print(f"  Test cases   : {n}")
    print(f"  Time Cost        : {total_time}s")
    print(f"  Vuln Match@1  : {top1_rate:.1%}  ({sum(r['vuln_match_top1'] for r in results)}/{n})")
    print(f"  Vuln Match@3  : {top3_rate:.1%}  ({sum(r['vuln_match_top3'] for r in results)}/{n})")
    print(f"  Avg Similarity: {avg_sim}")
    print(f"  LLM Fallback  : {fallback_count}/{n}")

    print(f"\nDetailed by use case:")
    print(f"  {'Case':<25} {'Top1 Match':<12} {'Top3 Match':<12} {'Avg Sim':<10} {'Time':<8} {'Fallback'}")
    print(f"  {'-'*25} {'-'*12} {'-'*12} {'-'*10} {'-'*8} {'-'*8}")
    for r in results:
        status = "YES" if r["vuln_match_top1"] else " NO"
        top3 = "YES" if r["vuln_match_top3"] else " NO"
        fb = "YES" if r["fallback_used"] else ""
        print(f"  {r['name']:<25} {status:<12} {top3:<12} {r['avg_sim']:<10.3f} {r['total_elapsed_s']:<8.1f}s {fb}")

    # Save results
    out = Path(__file__).parent / "eval_results.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump({
            "summary": {
                "n": n, "top1_rate": top1_rate, "top3_rate": top3_rate,
                "avg_sim": avg_sim, "total_time_s": total_time,
                "fallback_count": fallback_count,
            },
            "cases": results,
        }, f, ensure_ascii=False, indent=2)
    print(f"\nResults saved: {out}")


if __name__ == "__main__":
    main()
