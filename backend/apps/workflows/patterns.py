"""
Pattern and repairability policy shared by generation and fix workflows.

Responsibilities:
1. Contract pattern allowlist for generation skeletons
2. Vulnerability class allowlist for repair guidance
3. Pattern recognition from descriptions or source code
4. Repairability judgement for local patches versus architectural redesign
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


# =============================================================================
# Supported pattern allowlist
# =============================================================================

# Explicitly unsupported contract type keywords.
UNSUPPORTED_SCOPE_KEYWORDS: list[str] = [
    "nft", "erc721", "erc1155", "dao", "amm", "dex", "swap", "lottery",
    "random", "oracle", "flashloan", "bridge", "governance", "vote",
    "yield farming", "liquidity", "staking pool", "marketplace",
]


@dataclass(frozen=True)
class ContractPattern:
    """A supported contract pattern/skeleton."""
    pattern_id: str
    label: str
    description: str
    keywords: list[str] = field(default_factory=list)
    template_hint: str = ""  # Skeleton constraints for LLM generation.
    template_sample: str = ""  # Audited full contract sample; the LLM should only change parameters.


# Few-shot templates are intentionally minimal and designed to pass security review.
# During generation, the LLM may only change parameters such as name, symbol, supply, addresses, and role names.
# All templates are self-contained with zero external dependencies so they compile directly in the Docker sandbox.

ERC20_SAMPLE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SimpleERC20 {
    string public name;
    string public symbol;
    uint8 public immutable decimals;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    constructor(
        string memory name_,
        string memory symbol_,
        uint8 decimals_,
        uint256 initialSupply_
    ) {
        require(bytes(name_).length > 0, "name empty");
        require(bytes(symbol_).length > 0, "symbol empty");
        require(decimals_ <= 18, "decimals too high");
        name = name_;
        symbol = symbol_;
        decimals = decimals_;
        _mint(msg.sender, initialSupply_);
    }

    function transfer(address to, uint256 value) external returns (bool) {
        require(to != address(0), "zero to");
        require(value <= balanceOf[msg.sender], "insufficient balance");
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }

    function approve(address spender, uint256 value) external returns (bool) {
        require(spender != address(0), "zero spender");
        allowance[msg.sender][spender] = value;
        emit Approval(msg.sender, spender, value);
        return true;
    }

    function transferFrom(address from, address to, uint256 value) external returns (bool) {
        require(to != address(0), "zero to");
        require(value <= balanceOf[from], "insufficient balance");
        require(value <= allowance[from][msg.sender], "allowance exceeded");
        allowance[from][msg.sender] -= value;
        balanceOf[from] -= value;
        balanceOf[to] += value;
        emit Transfer(from, to, value);
        return true;
    }

    function _mint(address to, uint256 value) internal {
        require(to != address(0), "zero to");
        totalSupply += value;
        balanceOf[to] += value;
        emit Transfer(address(0), to, value);
    }
}
"""

VAULT_SAMPLE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 value) external returns (bool);
    function transfer(address to, uint256 value) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
    function totalSupply() external view returns (uint256);
}

contract SimpleVault {
    IERC20 public immutable asset;
    string public name;
    string public symbol;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    event Deposit(address indexed caller, address indexed owner, uint256 assets, uint256 shares);
    event Withdraw(address indexed caller, address indexed receiver, address indexed owner, uint256 assets, uint256 shares);

    constructor(address asset_, string memory name_, string memory symbol_) {
        require(asset_ != address(0), "zero asset");
        asset = IERC20(asset_);
        name = name_;
        symbol = symbol_;
    }

    function deposit(uint256 assets, address receiver) external returns (uint256 shares) {
        require(receiver != address(0), "zero receiver");
        shares = assets;
        _mint(receiver, shares);
        require(asset.transferFrom(msg.sender, address(this), assets), "transfer failed");
        emit Deposit(msg.sender, receiver, assets, shares);
    }

    function withdraw(uint256 assets, address receiver, address owner) external returns (uint256 shares) {
        require(receiver != address(0), "zero receiver");
        require(msg.sender == owner, "not owner");
        shares = assets;
        require(balanceOf[owner] >= shares, "insufficient shares");
        _burn(owner, shares);
        require(asset.transfer(receiver, assets), "transfer failed");
        emit Withdraw(msg.sender, receiver, owner, assets, shares);
    }

    function _mint(address to, uint256 amount) internal {
        totalSupply += amount;
        balanceOf[to] += amount;
    }

    function _burn(address from, uint256 amount) internal {
        totalSupply -= amount;
        balanceOf[from] -= amount;
    }
}
"""

STAKING_SAMPLE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
}

contract SimpleStaking {
    IERC20 public immutable stakingToken;
    mapping(address => uint256) public balanceOf;
    uint256 public totalStaked;

    event Staked(address indexed user, uint256 amount);
    event Unstaked(address indexed user, uint256 amount);

    constructor(address stakingToken_) {
        require(stakingToken_ != address(0), "zero address");
        stakingToken = IERC20(stakingToken_);
    }

    function stake(uint256 amount) external {
        require(amount > 0, "zero amount");
        balanceOf[msg.sender] += amount;
        totalStaked += amount;
        require(stakingToken.transferFrom(msg.sender, address(this), amount), "transfer failed");
        emit Staked(msg.sender, amount);
    }

    function unstake(uint256 amount) external {
        require(amount > 0, "zero amount");
        require(balanceOf[msg.sender] >= amount, "insufficient balance");
        balanceOf[msg.sender] -= amount;
        totalStaked -= amount;
        require(stakingToken.transfer(msg.sender, amount), "transfer failed");
        emit Unstaked(msg.sender, amount);
    }
}
"""

ESCROW_SAMPLE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SimpleEscrow {
    address public immutable buyer;
    address public immutable seller;
    address public immutable arbitrator;
    uint256 public immutable amount;
    bool public released;
    bool public refunded;

    event Deposited(address indexed buyer, uint256 amount);
    event Released(address indexed seller, uint256 amount);
    event Refunded(address indexed buyer, uint256 amount);

    constructor(address buyer_, address seller_, address arbitrator_, uint256 amount_) {
        require(buyer_ != address(0) && seller_ != address(0) && arbitrator_ != address(0), "zero address");
        require(amount_ > 0, "zero amount");
        buyer = buyer_;
        seller = seller_;
        arbitrator = arbitrator_;
        amount = amount_;
    }

    function deposit() external payable {
        require(msg.sender == buyer, "not buyer");
        require(!released && !refunded, "already settled");
        require(msg.value == amount, "wrong amount");
        emit Deposited(buyer, amount);
    }

    function release() external {
        require(!released && !refunded, "already settled");
        require(msg.sender == buyer || msg.sender == arbitrator, "not authorized");
        released = true;
        (bool ok, ) = seller.call{value: amount}("");
        require(ok, "transfer failed");
        emit Released(seller, amount);
    }

    function refund() external {
        require(!released && !refunded, "already settled");
        require(msg.sender == seller || msg.sender == arbitrator, "not authorized");
        refunded = true;
        (bool ok, ) = buyer.call{value: amount}("");
        require(ok, "transfer failed");
        emit Refunded(buyer, amount);
    }
}
"""

TIMELOCK_SAMPLE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SimpleTimelock {
    address public admin;
    uint256 public minDelay;

    struct Tx {
        address target;
        uint256 value;
        bytes data;
        uint256 executableAt;
        bool executed;
        bool cancelled;
    }

    mapping(bytes32 => Tx) public txs;

    event TransactionQueued(bytes32 indexed txHash, address indexed target, uint256 executableAt);
    event TransactionExecuted(bytes32 indexed txHash);
    event TransactionCancelled(bytes32 indexed txHash);

    constructor(address admin_, uint256 minDelay_) {
        require(admin_ != address(0), "zero address");
        admin = admin_;
        minDelay = minDelay_;
    }

    modifier onlyAdmin() {
        require(msg.sender == admin, "not admin");
        _;
    }

    function queue(address target, uint256 value, bytes calldata data) external onlyAdmin returns (bytes32) {
        require(target != address(0), "zero target");
        bytes32 txHash = keccak256(abi.encode(target, value, data, block.timestamp));
        require(txs[txHash].target == address(0), "already queued");
        uint256 executableAt = block.timestamp + minDelay;
        txs[txHash] = Tx(target, value, data, executableAt, false, false);
        emit TransactionQueued(txHash, target, executableAt);
        return txHash;
    }

    function execute(bytes32 txHash) external onlyAdmin {
        Tx storage t = txs[txHash];
        require(t.target != address(0), "not found");
        require(!t.executed && !t.cancelled, "settled");
        require(block.timestamp >= t.executableAt, "too early");
        t.executed = true;
        (bool ok, ) = t.target.call{value: t.value}(t.data);
        require(ok, "execution failed");
        emit TransactionExecuted(txHash);
    }

    function cancel(bytes32 txHash) external onlyAdmin {
        Tx storage t = txs[txHash];
        require(t.target != address(0), "not found");
        require(!t.executed && !t.cancelled, "settled");
        t.cancelled = true;
        emit TransactionCancelled(txHash);
    }
}
"""

ROLE_ACCESS_SAMPLE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SimpleRoleAccess {
    bytes32 public constant DEFAULT_ADMIN_ROLE = 0x00;
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");

    mapping(bytes32 => mapping(address => bool)) private _roles;

    event RoleGranted(bytes32 indexed role, address indexed account, address indexed sender);
    event RoleRevoked(bytes32 indexed role, address indexed account, address indexed sender);
    event MinterGranted(address indexed account);

    modifier onlyRole(bytes32 role) {
        require(_roles[role][msg.sender], "unauthorized");
        _;
    }

    constructor(address admin_) {
        require(admin_ != address(0), "zero address");
        _grantRole(DEFAULT_ADMIN_ROLE, admin_);
    }

    function grantMinter(address account) external onlyRole(DEFAULT_ADMIN_ROLE) {
        require(account != address(0), "zero address");
        _grantRole(MINTER_ROLE, account);
        emit MinterGranted(account);
    }

    function _grantRole(bytes32 role, address account) internal {
        _roles[role][account] = true;
        emit RoleGranted(role, account, msg.sender);
    }

    function _revokeRole(bytes32 role, address account) internal {
        _roles[role][account] = false;
        emit RoleRevoked(role, account, msg.sender);
    }
}
"""


SUPPORTED_PATTERNS: dict[str, ContractPattern] = {
    "erc20": ContractPattern(
        pattern_id="erc20",
        label="ERC-20 Token",
        description="Standard ERC-20 fungible token with fixed supply, no owner privileges, and a minimal implementation",
        keywords=["erc20", "token", "transfer", "approve", "transferfrom"],
        template_hint=(
            "Must be based on the provided template_sample and only change name_, symbol_, decimals_, and initialSupply_. "
            "Do not add privileged mint/burn/owner features and do not change contract structure. "
            "Security requirements: self-contained implementation, zero external dependencies, decimals <= 18, initial supply minted once to the deployer in the constructor, zero-address checks, and balance checks."
        ),
        template_sample=ERC20_SAMPLE,
    ),
    "vault": ContractPattern(
        pattern_id="vault",
        label="Vault",
        description="Minimal self-contained Vault with zero external dependencies",
        keywords=["vault", "deposit", "withdraw", "shares"],
        template_hint=(
            "Must be based on the provided template_sample and only change asset_, name_, and symbol_. "
            "Do not add custom yield logic, emergency pause, or owner privileges. "
            "Security requirements: self-contained IERC20 interface, 1:1 shares, and mint before transfer."
        ),
        template_sample=VAULT_SAMPLE,
    ),
    "staking": ContractPattern(
        pattern_id="staking",
        label="Staking",
        description="Minimal staking contract with deposit/withdraw only, no reward logic, and zero external dependencies",
        keywords=["staking", "stake", "unstake"],
        template_hint=(
            "Must be based on the provided template_sample and only change stakingToken_. "
            "Do not add reward calculation, lock periods, or owner privileges. "
            "Security requirements: update state before transfer, zero-address checks, and self-contained IERC20 interface."
        ),
        template_sample=STAKING_SAMPLE,
    ),
    "escrow": ContractPattern(
        pattern_id="escrow",
        label="Escrow",
        description="Two-party ETH escrow with release and refund support",
        keywords=["escrow", "deposit", "release", "refund", "arbitrator"],
        template_hint=(
            "Must be based on the provided template_sample and only change buyer_, seller_, arbitrator_, and amount_. "
            "Do not add state-machine complexity or extra roles. "
            "Security requirements: immutable participant addresses, settled checks before release/refund, only buyer/arbitrator can release, and only seller/arbitrator can refund."
        ),
        template_sample=ESCROW_SAMPLE,
    ),
    "timelock": ContractPattern(
        pattern_id="timelock",
        label="Timelock",
        description="Minimal timelock with queue, execute, and cancel support",
        keywords=["timelock", "delay", "queue", "execute", "cancel"],
        template_hint=(
            "Must be based on the provided template_sample and only change admin_ and minDelay_. "
            "Do not add multisig, batch execution, or governance logic. "
            "Security requirements: only admin can queue/execute/cancel, minDelay must be satisfied before execution, and executed/canceled transactions cannot be repeated."
        ),
        template_sample=TIMELOCK_SAMPLE,
    ),
    "role_access": ContractPattern(
        pattern_id="role_access",
        label="Role-Based Access",
        description="Self-contained role access control with zero external dependencies",
        keywords=["role", "access", "admin", "permission", "rbac"],
        template_hint=(
            "Must be based on the provided template_sample and only change admin_. "
            "Do not add extra roles or complex permission functions. "
            "Security requirements: self-contained role management, only admin can grant roles, and zero-address checks."
        ),
        template_sample=ROLE_ACCESS_SAMPLE,
    ),
}


def get_supported_pattern(pattern_id: str) -> ContractPattern | None:
    return SUPPORTED_PATTERNS.get(pattern_id.lower())


def list_supported_patterns() -> list[dict[str, Any]]:
    return [
        {
            "pattern_id": p.pattern_id,
            "label": p.label,
            "description": p.description,
            "keywords": p.keywords,
        }
        for p in SUPPORTED_PATTERNS.values()
    ]


# =============================================================================
# Vulnerability class allowlist
# =============================================================================

@dataclass(frozen=True)
class VulnClass:
    """A supported vulnerability class."""
    vuln_class: str
    label: str
    description: str
    is_local: bool  # True = locally repairable, False = architectural.

    # Matching keywords for classifying report text.
    keywords: list[str] = field(default_factory=list)

    # Upper bound for what can be safely repaired in this class.
    safe_fix_note: str = ""

    # Whether automatic patch generation is allowed.
    allow_patch: bool = True


SUPPORTED_VULN_CLASSES: dict[str, VulnClass] = {
    "access_control": VulnClass(
        vuln_class="access_control",
        label="Access Control Missing",
        description="Function lacks a permission modifier such as onlyOwner/onlyRole, or access checks can be bypassed",
        is_local=True,
        keywords=["access control", "onlyowner", "onlyrole", "permission", "msg.sender", "authorization",
                  "unauthorized", "modifier", "missing permission"],
        safe_fix_note="Add the missing permission modifier, such as onlyOwner or onlyRole, without changing core business logic",
        allow_patch=True,
    ),
    "reentrancy": VulnClass(
        vuln_class="reentrancy",
        label="Reentrancy Protection Missing",
        description="State variables are not updated before external calls, or no reentrancy lock is used",
        is_local=True,
        keywords=["reentrancy", "nonreentrant", "reentrant", "call.value",
                  "before external", "checks-effects", "checks effects",
                  "external call before", "external call"],
        safe_fix_note="Add ReentrancyGuard or move state updates before external calls",
        allow_patch=True,
    ),
    "input_validation": VulnClass(
        vuln_class="input_validation",
        label="Input Validation Insufficient",
        description="Function parameters are not validated, such as zero address, zero value, or out-of-range values",
        is_local=True,
        keywords=["validation", "zero address", "parameter", "overflow",
                  "unchecked parameter", "missing validation", "missing check"],
        safe_fix_note="Add require/if validation checks without changing the overall architecture",
        allow_patch=True,
    ),
    "transfer_handling": VulnClass(
        vuln_class="transfer_handling",
        label="Transfer Failure Handling",
        description="Transfer operations do not check return values, or low-level call failures are not handled",
        is_local=True,
        keywords=["call.value", "send", "bool success", "transfer failed",
                  "unchecked return", "call failed", "send eth"],
        safe_fix_note="Replace with SafeERC20 or add return-value checks without changing business semantics",
        allow_patch=True,
    ),
    "slippage_protection": VulnClass(
        vuln_class="slippage_protection",
        label="Slippage Protection Missing",
        description="AMM/swap operations lack slippage protection or minimum output checks",
        is_local=True,
        keywords=["slippage", "amountoutmin", "deadline", "swap",
                  "price impact", "front-running", "minimum output"],
        safe_fix_note="Add amountOutMin and deadline parameter checks",
        allow_patch=True,
    ),
}


def get_vuln_class(vuln_class: str) -> VulnClass | None:
    return SUPPORTED_VULN_CLASSES.get(vuln_class.lower())


def list_supported_vuln_classes() -> list[dict[str, Any]]:
    return [
        {
            "vuln_class": v.vuln_class,
            "label": v.label,
            "description": v.description,
            "is_local": v.is_local,
            "allow_patch": v.allow_patch,
        }
        for v in SUPPORTED_VULN_CLASSES.values()
    ]


# =============================================================================
# Pattern matcher
# =============================================================================

@dataclass
class PatternMatchResult:
    """Pattern recognition result."""
    matched: bool
    pattern_id: str = ""
    pattern_label: str = ""
    confidence: float = 0.0
    reason: str = ""


class PatternMatcher:
    """Recognize supported contract patterns from descriptions or source code."""

    @staticmethod
    def from_description(description: str) -> PatternMatchResult:
        """Match patterns from a natural-language description using keywords."""
        text = description.lower()

        # 1. Scope block: reject requirements that are clearly outside current support.
        for kw in UNSUPPORTED_SCOPE_KEYWORDS:
            if kw in text:
                return PatternMatchResult(
                    matched=False,
                    reason=f"Requirement contains '{kw}', which is outside the current supported scope. AutoAudit generation only supports ERC20, Vault, Staking, Escrow, Timelock, and Role-Based Access. Simplify the requirement or choose a supported pattern.",
                )

        best: tuple[str, str, float, int] = ("", "", 0.0, 0)
        # best = (pattern_id, label, confidence, matched_keywords_count)

        for pid, pattern in SUPPORTED_PATTERNS.items():
            hits = sum(1 for kw in pattern.keywords if kw in text)
            if hits == 0:
                continue
            confidence = min(1.0, hits / max(len(pattern.keywords), 1) + 0.3)
            if confidence > best[2]:
                best = (pid, pattern.label, confidence, hits)

        # 2. Strict threshold: at least 2 keyword hits and confidence >= 0.6.
        if best[3] < 2 or best[2] < 0.6:
            return PatternMatchResult(
                matched=False,
                reason="Unable to identify a supported contract pattern. Current support: ERC20, Vault, Staking, Escrow, Timelock, Role-Based Access. Specify a pattern, use a more specific requirement, or narrow the feature scope.",
            )

        return PatternMatchResult(
            matched=True,
            pattern_id=best[0],
            pattern_label=best[1],
            confidence=best[2],
            reason=f"Matched pattern {best[1]} (pattern_id={best[0]}, confidence={best[2]:.2f})",
        )

    @staticmethod
    def from_contract_source(source: str) -> PatternMatchResult:
        """Recognize a pattern from contract source code."""
        code = source.lower()

        # Do not apply scope blocking to source code because fix targets may contain complex concepts.
        patterns_to_check = [
            ("erc20", SUPPORTED_PATTERNS["erc20"]),
            ("vault", SUPPORTED_PATTERNS["vault"]),
            ("staking", SUPPORTED_PATTERNS["staking"]),
            ("escrow", SUPPORTED_PATTERNS["escrow"]),
            ("timelock", SUPPORTED_PATTERNS["timelock"]),
            ("role_access", SUPPORTED_PATTERNS["role_access"]),
        ]

        best: tuple[str, str, float, int] = ("", "", 0.0, 0)
        for pid, pattern in patterns_to_check:
            hits = sum(1 for kw in pattern.keywords if kw in code)
            if hits == 0:
                continue
            # Source matching uses a higher confidence baseline.
            confidence = min(1.0, hits / max(len(pattern.keywords), 1) + 0.5)
            if confidence > best[2]:
                best = (pid, pattern.label, confidence, hits)

        # Source matching also requires at least 2 keyword hits and confidence >= 0.7.
        if best[3] < 2 or best[2] < 0.7:
            return PatternMatchResult(
                matched=False,
                reason="Contract source does not match any supported pattern.",
            )

        return PatternMatchResult(
            matched=True,
            pattern_id=best[0],
            pattern_label=best[1],
            confidence=best[2],
            reason=f"Source matched pattern {best[1]} (pattern_id={best[0]}, confidence={best[2]:.2f})",
        )

    @staticmethod
    def from_llm_response(llm_output: str) -> PatternMatchResult:
        """Parse a pattern recognition result from JSON returned by the LLM."""
        import json

        try:
            data = json.loads(llm_output) if isinstance(llm_output, str) else (llm_output or {})
        except (json.JSONDecodeError, TypeError):
            return PatternMatchResult(matched=False, reason="LLM returned invalid JSON; unable to parse pattern.")

        if isinstance(data, dict):
            pattern_id = str(data.get("pattern_id") or data.get("pattern", "")).lower()
            confidence = float(data.get("confidence") or 0)
            matched = bool(data.get("matched") or data.get("supported", False))

            if not matched:
                reason = str(data.get("reason") or data.get("refusal_reason") or "LLM judged that no supported pattern matched")
                return PatternMatchResult(matched=False, reason=reason)

            if pattern_id in SUPPORTED_PATTERNS:
                p = SUPPORTED_PATTERNS[pattern_id]
                return PatternMatchResult(
                    matched=True,
                    pattern_id=pattern_id,
                    pattern_label=p.label,
                    confidence=min(1.0, max(0.0, confidence)),
                    reason=f"LLM recognized pattern {p.label} (pattern_id={pattern_id})",
                )
            else:
                return PatternMatchResult(
                    matched=False,
                    reason=f"LLM returned a pattern outside the allowlist: '{pattern_id}'. Allowlist: {', '.join(SUPPORTED_PATTERNS.keys())}",
                )
        return PatternMatchResult(matched=False, reason="LLM response format did not match expectations.")


# =============================================================================
# Repairability policy
# =============================================================================

@dataclass
class RepairabilityResult:
    """Repairability judgement result."""
    repairable: bool
    issue_class: str = ""
    issue_label: str = ""
    reason: str = ""
    suggestions: list[dict[str, str]] = field(default_factory=list)
    allow_patch: bool = False


class RepairabilityPolicy:
    """Classify fix risk and provide guidance without pre-blocking repair attempts."""

    # Indicators of architectural/economic/core semantic changes.
    UNREPAIRABLE_KEYWORDS: list[str] = [
        "tokenomics",
        "redesign", "refactor",
        "architecture", "economic model", "migration", "core semantic",
        "inflation", "deflation", "dividend", "governance",
        "upgradable proxy", "diamond pattern", "modular",
    ]

    @staticmethod
    def classify_vuln(vuln_report: dict[str, Any]) -> str:
        """Classify vulnerability report text and return vuln_class.

        Requires at least 2 keyword matches to avoid single-keyword false positives.
        Report text is serialized to JSON and matched case-insensitively by substring.
        """
        import json

        report_text = json.dumps(vuln_report, ensure_ascii=False).lower()

        for vc_id, vc in SUPPORTED_VULN_CLASSES.items():
            hits = sum(1 for kw in vc.keywords if kw in report_text)
            if hits >= 2:
                return vc_id

        # Do not fall back to single-keyword matching; the false-positive rate is too high.
        return ""

    @staticmethod
    def is_architecture_change(vuln_report: dict[str, Any]) -> tuple[bool, str]:
        """Judge whether the repair advice involves architectural changes."""
        import json

        text = json.dumps(vuln_report, ensure_ascii=False).lower()
        for kw in RepairabilityPolicy.UNREPAIRABLE_KEYWORDS:
            if kw in text:
                return True, f"Repair advice involves '{kw}', which is an architectural/economic-model change and is high risk for automatic repair."
        return False, ""

    @staticmethod
    def check(
        vuln_report: dict[str, Any],
        contract_source: str = "",
    ) -> RepairabilityResult:
        """
        Core judgement: can this issue enter an automatic repair attempt?

        Returns:
        - repairable: whether repair workflow may proceed
        - issue_class: vulnerability class, if allowlisted
        - reason: repair strategy note
        - suggestions: repair suggestions
        - allow_patch: whether patch generation is allowed
        """
        # 1. Check whether this involves architectural changes.
        is_arch, arch_reason = RepairabilityPolicy.is_architecture_change(vuln_report)
        if is_arch:
            return RepairabilityResult(
                repairable=True,
                issue_class="architecture_or_economic_change",
                issue_label="Architecture / economic model risk",
                reason=(
                    "This issue may involve architectural or economic-model changes. The system will still attempt a repair; "
                    "final acceptance depends only on the post-fix re-audit gate."
                ),
                suggestions=[
                    {
                        "type": "high_risk",
                        "severity": "high",
                        "detail": arch_reason,
                        "recommendation": "Allow an automatic repair attempt, but if the re-audit remains high/critical or needs_review, move to manual design review.",
                    }
                ],
                allow_patch=True,
            )

        # 2. Try to classify the vulnerability.
        vuln_class = RepairabilityPolicy.classify_vuln(vuln_report)
        if not vuln_class:
            return RepairabilityResult(
                repairable=True,
                issue_class="unknown",
                issue_label="Unclassified vulnerability",
                reason="Vulnerability type did not match built-in classes, but automatic repair is still allowed; final release is decided by the re-audit gate.",
                suggestions=[
                    {
                        "type": "warning",
                        "severity": "medium",
                        "detail": "Vulnerability type did not match the allowlist, so the repair plan may rely more heavily on the LLM's understanding of the report and code.",
                        "recommendation": "After fixing, review the re-audit gate, blocking_findings, and residual risk. If it does not pass, handle manually according to the recommendations.",
                    }
                ],
                allow_patch=True,
            )

        vc = SUPPORTED_VULN_CLASSES[vuln_class]

        # 3. Generate repair suggestions for an allowlisted class.
        suggestions = [
            {
                "type": "advice",
                "vuln_class": vc.vuln_class,
                "impact": f"Impact scope: functions related to {vc.label}",
                "recommendation": vc.safe_fix_note,
                "risk_note": "The repair is local and does not change core business logic. Re-audit after fixing.",
            }
        ]

        return RepairabilityResult(
            repairable=True,
            issue_class=vc.vuln_class,
            issue_label=vc.label,
            reason=f"Identified as {vc.label}, a locally repairable issue.",
            suggestions=suggestions,
            allow_patch=vc.allow_patch,
        )


# =============================================================================
# LLM pattern recognition prompt
# =============================================================================

PATTERN_MATCH_SYSTEM = """You are AutoAudit's pattern recognizer.
System duty: analyze user requirements and determine whether they match one of the supported contract patterns below.
Boundary: output strict JSON only; do not output explanations.

Supported contract pattern allowlist:
1. erc20 - ERC-20 Token: standard fungible token
2. vault - Vault: asset vault with deposit/withdraw/shares
3. staking - Staking: stake/unstake flows
4. escrow - Escrow: buyer/seller/arbitrator release/refund
5. timelock - Timelock: queue/execute/cancel with delay
6. role_access - Role-Based Access: grantRole/revokeRole/access control

Output JSON format:
{
  "matched": true/false,
  "pattern_id": "erc20|vault|staking|escrow|timelock|role_access",
  "pattern": "same as pattern_id",
  "confidence": 0.0-1.0,
  "reason": "matching analysis",
  "refusal_reason": "why it does not match, if unmatched"
}

Rules:
- When matched=true, pattern_id must come from the allowlist
- If the requirement is vague, try to match the closest supported pattern
- If the requirement is clearly outside the allowlist, such as NFT/DAO/AMM, matched=false
- If the user explicitly passes pattern_id, return matched=true with confidence=1.0"""


def pattern_match_user_prompt(requirements_text: str, pattern_id: str = "") -> str:
    if pattern_id and pattern_id in SUPPORTED_PATTERNS:
        p = SUPPORTED_PATTERNS[pattern_id]
        return f"""Application task:
The user explicitly specified pattern {p.label} (pattern_id={pattern_id}).

User requirements:
{requirements_text}

Must output JSON: matched=true, pattern_id="{pattern_id}", confidence=1.0, reason="User explicitly specified pattern {p.label}"."""

    return f"""Application task:
Analyze the following requirement and decide which supported pattern it matches.

User requirements:
{requirements_text}

Output strict JSON using the format above."""
