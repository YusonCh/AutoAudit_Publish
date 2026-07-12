"""
code_parser.py

Extract vulnerability-relevant semantic patterns from user-supplied Solidity code.
The goal is to bridge the gap between raw Solidity syntax and the natural-language
descriptions stored in the RAG knowledge base.

Public API
----------
    extract_patterns(source_code: str) -> dict
        Returns a dict with keys:
            - patterns        : list[str]  – semantic tokens fed to the retriever
            - code_signatures : list[str]  – short code snippets (optional display)
            - detected_issues  : list[str]  – human-readable flag list

    explain_vulnerability(source_code: str) -> str
        One-liner explanation of the most likely vulnerability class.
"""

from __future__ import annotations

import re
from typing import Any

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

_REENTRY_PATTERNS = [
    (r"\b(call|transfer|send)\s*\(\s*\{[^\}]*value\s*:", "external-call-with-value-before-state"),
    (r"\.call\s*\(\s*\{", "low-level-call"),
    (r"\.transfer\s*\(", "transfer-call"),
    (r"\.send\s*\(", "send-call"),
    (r"receive\s*\(\s*\)", "receive-function"),
    (r"fallback\s*\(\s*\)", "fallback-function"),
    (r"\{[^\}]{0,300}value[^\}]{0,300\}\s*\.", "value-transfer-to-address"),
    (r"msg\.sender\.call\s*\(", "call-to-sender"),
    (r"\.call\{value:", "call-with-value"),
    (r"balances?\s*\[[^\]]+\]\s*\+\=", "balance-increment-before-external"),
    (r"require\s*\(\s*balances?\s*\[[^\]]+\]\s*>=", "balance-check-before-transfer"),
]

_FLASHLOAN_PATTERNS = [
    (r"\bIERC20?\s*\(", "erc20-token-interface"),
    (r"\bIUniswap\d?[A-Za-z]*\s*\(", "dex-interface"),
    (r"\bIBorrower\b", "flashloan-borrower"),
    (r"\bflash\s*loan", "flashloan-mention"),
    (r"swapExact\w+\s*\(", "dex-swap"),
    (r"uniswap|curve|sushiswap|pancakeswap|balancer", "dex-protocol-name"),
    (r"executeOperation\s*\(", "aave-flashloan"),
    (r"\bAAVE\b|\bComptroller\b|\bDyDx\b", "lending-protocol"),
    (r"flashloan|flash-borrow", "flashloan-keyword"),
]

_ORACLE_PATTERNS = [
    (r"latestRoundData\s*\(", "chainlink-latestRoundData"),
    (r"latestAnswer\s*\(", "chainlink-deprecated-answer"),
    (r"getReserves\s*\(", "uniswap-getReserves"),
    (r"getAmounts(Out|In)\s*\(", "dex-getAmounts"),
    (r"price\s*[=<>]", "price-check"),
    (r"oracle|Oracle", "oracle-keyword"),
    (r"spot\s*price", "spot-price"),
    (r"twap|TimeWeightedAverage", "twap"),
    (r"AggregatorV\d", "chainlink-aggregator"),
    (r"priceFeed", "price-feed-variable"),
]

_ARITHMETIC_PATTERNS = [
    (r"\+\s*balances?\s*\[[^\]]+\]", "balance-add-without-safemath"),
    (r"balances?\s*\[[^\]]+\]\s*\+=", "balance-plus-equal"),
    (r"balances?\s*\[[^\]]+\]\s*-=", "balance-minus-equal"),
    (r"\bSafeMath\b", "safemath-used"),
    (r"\/\s*balances?\s*\[[^\]]+\]", "balance-division"),
    (r"\*\s*price", "price-multiplication"),
    (r"\/\s*price", "price-division"),
    (r"uint256\b", "uint256-type"),
    (r"int256\b", "int256-type"),
    (r"overflow|Overflow", "overflow-mention"),
    (r"safeCast|SafeCast", "safe-cast"),
]

_ACCESS_PATTERNS = [
    (r"onlyOwner|onlyAdmin|onlyRole", "access-control-modifier"),
    (r"require\s*\(\s*msg\.sender\s*==", "explicit-sender-check"),
    (r"Ownable\b", "openzeppelin-ownable"),
    (r"AccessControl\b", "openzeppelin-accesscontrol"),
    (r"tx\.origin", "tx-origin-usage"),
    (r"txorigin|tx\.origin", "tx-origin-variable"),
    (r"authorize|auth", "authorization-keyword"),
]

_MISC_VULN_PATTERNS = [
    (r"selfdestruct\s*\(", "selfdestruct-call"),
    (r"suicide\s*\(", "suicide-call"),
    (r"delegatecall\s*\(", "delegatecall-usage"),
    (r"ecrecover\s*\(", "ecrecover-usage"),
    (r"keccak256\s*\(\s*abi\.encodePacked\s*\(", "unsafe-encoding"),
    (r"abi\.encodePacked\s*\(\s*\(", "packed-encoding-tuple"),
    (r"block\.timestamp", "block-timestamp"),
    (r"block\.number", "block-number"),
    (r"now\b", "now-keyword"),
    (r"blockhash\s*\(\s*block\.number", "past-blockhash"),
    (r"random\(|blockhash\s*\(", "randomness-source"),
    (r"block\.coinbase", "block-coinbase"),
    (r"extcodesize\s*\(", "extcodesize-check"),
    (r"isContract\s*\(", "iscontract-function"),
    (r"approve\s*\(\s*\w+\s*,\s*0\s*\)", "approval-race-condition"),
    (r"increaseAllowance|decreaseAllowance", "safe-allowance"),
    (r"transferFrom\s*\(", "transfer-from"),
    (r"pause[d]?|Pause[d]?", "pause-function"),
    (r"paused\s*\(", "paused-check"),
    (r"initialize\s*\(", "initializer-function"),
    (r"reinitializer\d?", "reinitializer"),
    (r"ERC721Receiver", "nft-receiver-hook"),
    (r"onERC721Received", "nft-callback"),
    (r"noReentrant|nonReentrant|ReentrancyGuard", "reentrancy-guard"),
    (r"require\s*\(\s*!reentr", "reentrancy-check"),
    (r"locked\s*=", "reentrancy-lock-flag"),
    (r"block\.gaslimit", "block-gaslimit"),
]

# Mapping from category → vulnerability label (used in descriptions)
_CATEGORY_LABELS: dict[str, list[str]] = {
    "reentrancy": [
        "external-call-with-value-before-state",
        "low-level-call",
        "call-with-value",
        "value-transfer-to-address",
        "receive-function",
        "fallback-function",
        "balance-increment-before-external",
        "reentrancy-guard",
        "reentrancy-check",
        "reentrancy-lock-flag",
        "erc777-callback",
    ],
    "flashloan": [
        "erc20-token-interface",
        "dex-interface",
        "dex-swap",
        "dex-protocol-name",
        "flashloan-keyword",
        "lending-protocol",
        "aave-flashloan",
        "flashloan-borrower",
    ],
    "oracle_manipulation": [
        "chainlink-latestRoundData",
        "chainlink-deprecated-answer",
        "uniswap-getReserves",
        "dex-getAmounts",
        "price-check",
        "oracle-keyword",
        "spot-price",
        "twap",
        "chainlink-aggregator",
        "price-feed-variable",
    ],
    "access_control": [
        "access-control-modifier",
        "explicit-sender-check",
        "openzeppelin-ownable",
        "openzeppelin-accesscontrol",
        "tx-origin-usage",
        "tx-origin-variable",
        "authorization-keyword",
    ],
    "arithmetic": [
        "balance-add-without-safemath",
        "balance-plus-equal",
        "balance-minus-equal",
        "safemath-used",
        "balance-division",
        "price-multiplication",
        "price-division",
        "overflow-mention",
        "safe-cast",
    ],
    "initialization": [
        "initializer-function",
        "reinitializer",
    ],
    "nft": [
        "nft-receiver-hook",
        "nft-callback",
        "unprotected-nft-callback",
    ],
    "weak_randomness": [
        "past-blockhash",
        "randomness-source",
    ],
}

# Short human-readable labels
_SIGNATURE_LABELS: dict[str, str] = {
    "external-call-with-value-before-state": "⚠ external-call with value before state update (reentrancy risk)",
    "low-level-call": "⚠ low-level .call() detected",
    "call-with-value": "⚠ .call{value:} pattern (reentrancy vector)",
    "value-transfer-to-address": "⚠ value transfer to address (EOA/contract)",
    "receive-function": "⚠ receive()/fallback() present (callback entry point)",
    "balance-increment-before-external": "⚠ balance incremented before external call",
    "reentrancy-guard": "✓ ReentrancyGuard found (protective)",
    "reentrancy-check": "✓ reentrancy check found (protective)",
    "reentrancy-lock-flag": "✓ reentrancy lock flag found (protective)",
    "erc777-callback": "⚠ ERC777 callback hook present (reentrancy risk)",
    "erc20-token-interface": "⚠ ERC20 token interface used (flashloan vector)",
    "dex-interface": "⚠ DEX interface detected (oracle manipulation vector)",
    "dex-swap": "⚠ DEX swap function call",
    "dex-protocol-name": "⚠ DEX protocol name in source",
    "flashloan-keyword": "⚠ flashloan keyword present",
    "lending-protocol": "⚠ lending protocol interface",
    "aave-flashloan": "⚠ Aave flashloan executeOperation",
    "flashloan-borrower": "⚠ Flashloan borrower interface",
    "chainlink-latestRoundData": "⚠ Chainlink latestRoundData (check staleness)",
    "chainlink-deprecated-answer": "⚠ deprecated Chainlink latestAnswer",
    "uniswap-getReserves": "⚠ Uniswap getReserves (spot price oracle)",
    "dex-getAmounts": "⚠ DEX getAmounts (price-sensitive)",
    "price-check": "⚠ price comparison/validation found",
    "oracle-keyword": "⚠ oracle keyword in code",
    "spot-price": "⚠ spot price reference (manipulable)",
    "twap": "⚠ TWAP reference",
    "chainlink-aggregator": "⚠ Chainlink Aggregator interface",
    "price-feed-variable": "⚠ priceFeed variable (oracle dependency)",
    "safemath-used": "✓ SafeMath used (protective)",
    "safe-cast": "✓ SafeCast used (protective)",
    "access-control-modifier": "⚠ access control modifier (check visibility)",
    "explicit-sender-check": "⚠ explicit msg.sender check (access control)",
    "openzeppelin-ownable": "✓ OpenZeppelin Ownable (access control)",
    "openzeppelin-accesscontrol": "✓ OpenZeppelin AccessControl (access control)",
    "tx-origin-usage": "⚠ tx.origin used (phishing vector)",
    "tx-origin-variable": "⚠ tx.origin variable reference",
    "selfdestruct-call": "⚠ selfdestruct() call (destructible)",
    "suicide-call": "⚠ suicide() call (destructible)",
    "delegatecall-usage": "⚠ delegatecall() (library vulnerability vector)",
    "ecrecover-usage": "⚠ ecrecover() (signature verification)",
    "unsafe-encoding": "⚠ keccak256+encodePacked (hash collision risk)",
    "packed-encoding-tuple": "⚠ abi.encodePacked with tuple (collision risk)",
    "block-timestamp": "⚠ block.timestamp (manipulable by miner)",
    "block-number": "⚠ block.number reference",
    "now-keyword": "⚠ now keyword (deprecated)",
    "past-blockhash": "⚠ past blockhash (weak randomness)",
    "randomness-source": "⚠ randomness source detected",
    "block-coinbase": "⚠ block.coinbase (unreliable)",
    "extcodesize-check": "⚠ extcodesize check (can be bypassed in constructor)",
    "iscontract-function": "⚠ isContract check (constructor bypass)",
    "approval-race-condition": "⚠ approve-to-zero pattern (race condition risk)",
    "safe-allowance": "✓ safeIncreaseAllowance / safeDecreaseAllowance",
    "transfer-from": "⚠ transferFrom (requires approval)",
    "pause-function": "⚠ pause functionality (admin risk)",
    "paused-check": "⚠ paused() check (emergency stop)",
    "initializer-function": "⚠ initializer function (proxy vulnerability vector)",
    "reinitializer": "⚠ reinitializer (multiple initialization risk)",
    "nft-receiver-hook": "⚠ NFT receiver hook (onERC721Received)",
    "nft-callback": "⚠ NFT callback function",
    "unprotected-nft-callback": "⚠ unprotected ERC721 callback (theft risk)",
    "balance-division": "⚠ division in balance calculation (precision loss)",
    "price-multiplication": "⚠ multiplication in price calculation",
    "price-division": "⚠ division in price calculation",
    "overflow-mention": "⚠ overflow mentioned (arithmetic risk)",
    "block-gaslimit": "⚠ block.gaslimit (gas-dependent logic)",
}


def _scan(code: str, patterns: list[tuple[str, str]]) -> list[tuple[str, bool]]:
    """Return [(signature, matched)] for each registered pattern."""
    results: list[tuple[str, bool]] = []
    for pattern, sig in patterns:
        try:
            matched = bool(re.search(pattern, code, re.IGNORECASE | re.MULTILINE))
        except re.error:
            matched = False
        results.append((sig, matched))
    return results


def _detect_category(signatures: list[str]) -> list[str]:
    """Map matched signatures to high-level vulnerability categories."""
    cats: list[str] = []
    for cat, sigs in _CATEGORY_LABELS.items():
        if any(s in signatures for s in sigs):
            cats.append(cat)
    return cats


def _build_patterns_text(signatures: list[str], categories: list[str]) -> str:
    """Build a natural-language query string from detected patterns."""
    parts: list[str] = list(categories)
    for sig in signatures:
        label = _SIGNATURE_LABELS.get(sig, sig)
        if label.startswith("⚠"):
            parts.append(label)
    return " | ".join(parts)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def extract_patterns(source_code: str) -> dict[str, Any]:
    """
    Extract semantic patterns from Solidity source code.

    Returns
    -------
    dict with keys:
        patterns        : list[str]   – codes signatures for retrieval
        code_signatures : list[str]   – short display strings
        detected_issues : list[str]  – human-readable flags
        categories      : list[str]  – vulnerability categories detected
        risk_score      : float      – 0.0-1.0 heuristic risk score
    """
    all_patterns = (
        _REENTRY_PATTERNS
        + _FLASHLOAN_PATTERNS
        + _ORACLE_PATTERNS
        + _ARITHMETIC_PATTERNS
        + _ACCESS_PATTERNS
        + _MISC_VULN_PATTERNS
    )

    matches = _scan(source_code, all_patterns)

    # Protective signatures reduce risk
    protective = {"safemath-used", "safe-cast", "safe-allowance",
                  "reentrancy-guard", "reentrancy-check", "reentrancy-lock-flag",
                  "openzeppelin-ownable", "openzeppelin-accesscontrol"}
    risk_raising = {"external-call-with-value-before-state", "low-level-call",
                    "call-with-value", "receive-function", "fallback-function",
                    "balance-increment-before-external", "erc777-callback",
                    "tx-origin-usage", "tx-origin-variable",
                    "selfdestruct-call", "suicide-call", "delegatecall-usage",
                    "unsafe-encoding", "packed-encoding-tuple", "block-timestamp",
                    "past-blockhash", "randomness-source", "iscontract-function",
                    "approval-race-condition", "initializer-function", "reinitializer",
                    "unprotected-nft-callback", "nft-callback",
                    # Oracle manipulation patterns
                    "chainlink-latestRoundData", "chainlink-deprecated-answer",
                    "uniswap-getReserves", "dex-getAmounts", "price-check",
                    "oracle-keyword", "spot-price", "twap",
                    "chainlink-aggregator", "price-feed-variable",
                    # Flashloan patterns
                    "erc20-token-interface", "dex-interface", "flashloan-keyword",
                    "lending-protocol", "aave-flashloan", "flashloan-borrower",
                    "dex-swap", "dex-protocol-name",
                    # Arithmetic patterns (that weren't already covered)
                    "balance-add-without-safemath", "balance-plus-equal",
                    "balance-minus-equal", "balance-division",
                    "price-multiplication", "price-division", "overflow-mention"}

    signatures = [sig for sig, m in matches if m]
    protective_sigs = {s for s in signatures if s in protective}
    risk_sigs = {s for s in signatures if s in risk_raising}

    risk_score = min(1.0, len(risk_sigs) / max(1, 8)) - 0.1 * len(protective_sigs)
    risk_score = max(0.0, risk_score)

    categories = _detect_category(signatures)
    code_signatures = [_SIGNATURE_LABELS[s] for s in signatures if s in _SIGNATURE_LABELS]
    detected_issues = [
        f"[RISK] {s}" if s in risk_sigs else f"[SAFE] {s}"
        for s in signatures if s in _SIGNATURE_LABELS
    ]

    patterns_text = _build_patterns_text(signatures, categories)

    return {
        "patterns": signatures,
        "patterns_text": patterns_text,
        "code_signatures": code_signatures,
        "detected_issues": detected_issues,
        "categories": categories,
        "risk_score": round(risk_score, 3),
        "protective_sigs": list(protective_sigs),
        "risk_sigs": list(risk_sigs),
    }


def explain_vulnerability(source_code: str) -> str:
    """Return a one-line explanation of the most likely vulnerability class."""
    result = extract_patterns(source_code)
    cats = result["categories"]
    risk = result["risk_score"]

    if risk == 0:
        return "Low-risk: no obvious vulnerability patterns detected."
    if "reentrancy" in cats:
        return ("Reentrancy risk: external call detected before state update. "
                "Use Checks-Effects-Interactions pattern and ReentrancyGuard.")
    if "oracle_manipulation" in cats:
        return ("Oracle manipulation risk: DEX or Chainlink price feed used without "
                "sufficient staleness checks. Consider TWAP or redundant oracles.")
    if "flashloan" in cats:
        return ("Flashloan vector detected: ERC20/DEX interfaces present. "
                "Validate price at multiple blocks or use TWAP.")
    if "access_control" in cats:
        return ("Access control concern: ensure owner/role checks are not missing "
                "on critical functions.")
    if "arithmetic" in cats:
        return ("Arithmetic risk: balance operations detected. Ensure SafeMath "
                "or Solidity 0.8+ is used.")
    if "initialization" in cats:
        return ("Initialization risk: initializer functions in proxy patterns. "
                "Ensure proper access control and use initializer guards.")
    if "nft" in cats:
        return ("NFT callback risk: ERC721 receiver hooks can be exploited. "
                "Validate operator and token IDs.")
    if "selfdestruct-call" in result["risk_sigs"]:
        return "Critical: selfdestruct() detected — contract can be permanently destroyed."
    if "delegatecall-usage" in result["risk_sigs"]:
        return "Delegatecall risk: ensure library address is trusted and immutable."
    if "tx-origin-usage" in result["risk_sigs"]:
        return "tx.origin usage: vulnerable to phishing attacks. Use msg.sender instead."
    if "randomness-source" in result["risk_sigs"]:
        return "Weak randomness: block-based randomness is manipulable by miners/validators."

    return f"Potential risk detected (score={risk:.2f}): review code carefully."


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    TEST_CONTRACTS = [
        # Reentrancy
        (
            """
pragma solidity ^0.8.0;
contract ReentrantVault {
    mapping(address => uint) public balances;
    function deposit() public payable { balances[msg.sender] += msg.value; }
    function withdraw(uint amt) public {
        require(balances[msg.sender] >= amt);
        (bool ok,) = msg.sender.call{value: amt}("");
        require(ok);
        balances[msg.sender] -= amt;
    }
    receive() external payable {}
}
            """,
            "Reentrancy Vault",
        ),
        # Oracle manipulation
        (
            """
pragma solidity ^0.8.0;
interface AggregatorV3Interface {
    function latestRoundData() external view returns (uint80,int256,uint256,uint256,uint80);
}
contract PriceConsumer {
    AggregatorV3Interface priceFeed;
    function getLatestPrice() public view returns (int) {
        (, int price,,,) = priceFeed.latestRoundData();
        return price;
    }
}
            """,
            "Oracle with no staleness check",
        ),
        # Safe
        (
            """
pragma solidity ^0.8.0;
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
contract SafeVault is ReentrancyGuard {
    mapping(address => uint) public balances;
    function deposit() public payable { balances[msg.sender] += msg.value; }
    function withdraw(uint amt) external nonReentrant {
        require(balances[msg.sender] >= amt);
        balances[msg.sender] -= amt;
        payable(msg.sender).transfer(amt);
    }
}
            """,
            "Protected Vault",
        ),
    ]

    print("=" * 72)
    print("Code Parser self-test")
    print("=" * 72)
    for code, name in TEST_CONTRACTS:
        print(f"\n--- {name} ---")
        result = extract_patterns(code)
        print(f"  Patterns     : {result['patterns']}")
        print(f"  Categories   : {result['categories']}")
        print(f"  Risk score   : {result['risk_score']}")
        print(f"  Issues       :")
        for issue in result["detected_issues"]:
            print(f"    {issue}")
        print(f"  Explanation  : {explain_vulnerability(code)}")
    print("=" * 72)
