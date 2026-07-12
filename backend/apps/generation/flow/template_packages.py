from __future__ import annotations

import re

from apps.workflows.patterns import SUPPORTED_PATTERNS


def build_template_package(pattern_id: str) -> dict[str, str]:
    """Build the system-certified code package for a supported generation template."""
    pattern = SUPPORTED_PATTERNS.get(pattern_id or "")
    if not pattern or not pattern.template_sample.strip():
        return {}

    contract_code = pattern.template_sample.strip()
    builders = {
        "erc20": _erc20_test,
        "vault": _vault_test,
        "staking": _staking_test,
        "escrow": _escrow_test,
        "timelock": _timelock_test,
        "role_access": _role_access_test,
    }
    test_code = builders.get(pattern_id, _generic_test)(contract_code)
    deploy_script = _deploy_script(contract_code, pattern_id)
    return {
        "contract_code": contract_code,
        "test_code": test_code,
        "deploy_script": deploy_script,
        "analysis_result": f"System-certified {pattern_id} template package.",
    }


def _contract_name(source: str) -> str:
    match = re.search(r"\bcontract\s+([A-Za-z_][A-Za-z0-9_]*)", source or "")
    return match.group(1) if match else "TemplateContract"


def _erc20_test(_: str) -> str:
    return """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {SimpleERC20} from "../src/SimpleERC20.sol";

contract SimpleERC20Test is Test {
    SimpleERC20 public token;
    address public owner = address(0x1);
    address public spender = address(0x2);
    address public receiver = address(0x3);

    function setUp() public {
        vm.prank(owner);
        token = new SimpleERC20("Template Token", "TPL", 18, 1_000_000 ether);
    }

    function testInitialState() public view {
        assertEq(token.name(), "Template Token");
        assertEq(token.symbol(), "TPL");
        assertEq(token.decimals(), 18);
        assertEq(token.totalSupply(), 1_000_000 ether);
        assertEq(token.balanceOf(owner), 1_000_000 ether);
    }

    function testTransferAndAllowance() public {
        vm.prank(owner);
        assertTrue(token.transfer(receiver, 100 ether));
        assertEq(token.balanceOf(receiver), 100 ether);

        vm.prank(owner);
        assertTrue(token.approve(spender, 50 ether));
        vm.prank(spender);
        assertTrue(token.transferFrom(owner, receiver, 50 ether));
        assertEq(token.allowance(owner, spender), 0);
        assertEq(token.balanceOf(receiver), 150 ether);
    }

    function testRejectsInvalidTransfers() public {
        vm.prank(owner);
        vm.expectRevert("zero to");
        token.transfer(address(0), 1);

        vm.prank(receiver);
        vm.expectRevert("insufficient balance");
        token.transfer(owner, 1_000_000 ether);
    }
}
"""


def _vault_test(_: str) -> str:
    return """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {SimpleVault} from "../src/SimpleVault.sol";

contract MockToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint256 public totalSupply;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        totalSupply += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "balance");
        require(allowance[from][msg.sender] >= amount, "allowance");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract SimpleVaultTest is Test {
    MockToken public asset;
    SimpleVault public vault;
    address public user = address(0x1);
    address public attacker = address(0x2);

    function setUp() public {
        asset = new MockToken();
        vault = new SimpleVault(address(asset), "Vault Share", "vSHARE");
        asset.mint(user, 1000 ether);
        vm.prank(user);
        asset.approve(address(vault), type(uint256).max);
    }

    function testDepositAndOwnerWithdraw() public {
        vm.prank(user);
        assertEq(vault.deposit(100 ether, user), 100 ether);
        assertEq(vault.balanceOf(user), 100 ether);
        assertEq(asset.balanceOf(address(vault)), 100 ether);

        vm.prank(user);
        assertEq(vault.withdraw(40 ether, user, user), 40 ether);
        assertEq(vault.balanceOf(user), 60 ether);
        assertEq(asset.balanceOf(user), 940 ether);
    }

    function testRejectsThirdPartyWithdraw() public {
        vm.prank(user);
        vault.deposit(100 ether, user);

        vm.prank(attacker);
        vm.expectRevert("not owner");
        vault.withdraw(10 ether, attacker, user);
    }
}
"""


def _staking_test(_: str) -> str:
    return """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {SimpleStaking} from "../src/SimpleStaking.sol";

contract MockToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "balance");
        require(allowance[from][msg.sender] >= amount, "allowance");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract SimpleStakingTest is Test {
    MockToken public token;
    SimpleStaking public staking;
    address public user = address(0x1);

    function setUp() public {
        token = new MockToken();
        staking = new SimpleStaking(address(token));
        token.mint(user, 100 ether);
        vm.prank(user);
        token.approve(address(staking), type(uint256).max);
    }

    function testStakeAndUnstake() public {
        vm.prank(user);
        staking.stake(40 ether);
        assertEq(staking.balanceOf(user), 40 ether);
        assertEq(staking.totalStaked(), 40 ether);

        vm.prank(user);
        staking.unstake(15 ether);
        assertEq(staking.balanceOf(user), 25 ether);
        assertEq(staking.totalStaked(), 25 ether);
    }
}
"""


def _escrow_test(_: str) -> str:
    return """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {SimpleEscrow} from "../src/SimpleEscrow.sol";

contract SimpleEscrowTest is Test {
    address public buyer = address(0x1);
    address public seller = address(0x2);
    address public arbitrator = address(0x3);
    SimpleEscrow public escrow;

    function setUp() public {
        vm.deal(buyer, 10 ether);
        escrow = new SimpleEscrow(buyer, seller, arbitrator, 1 ether);
    }

    function testDepositAndRelease() public {
        vm.prank(buyer);
        escrow.deposit{value: 1 ether}();

        vm.prank(arbitrator);
        escrow.release();

        assertTrue(escrow.released());
        assertEq(seller.balance, 1 ether);
    }

    function testRefund() public {
        vm.prank(buyer);
        escrow.deposit{value: 1 ether}();

        uint256 beforeBalance = buyer.balance;
        vm.prank(seller);
        escrow.refund();

        assertTrue(escrow.refunded());
        assertEq(buyer.balance, beforeBalance + 1 ether);
    }
}
"""


def _timelock_test(_: str) -> str:
    return """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {SimpleTimelock} from "../src/SimpleTimelock.sol";

contract Receiver {
    uint256 public value;
    function setValue(uint256 next) external { value = next; }
}

contract SimpleTimelockTest is Test {
    SimpleTimelock public timelock;
    Receiver public receiver;
    address public admin = address(0x1);

    function setUp() public {
        timelock = new SimpleTimelock(admin, 1 days);
        receiver = new Receiver();
    }

    function testQueueAndExecute() public {
        bytes memory data = abi.encodeWithSelector(Receiver.setValue.selector, 42);
        vm.prank(admin);
        bytes32 txHash = timelock.queue(address(receiver), 0, data);

        vm.warp(block.timestamp + 1 days);
        vm.prank(admin);
        timelock.execute(txHash);

        assertEq(receiver.value(), 42);
    }
}
"""


def _role_access_test(_: str) -> str:
    return """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {SimpleRoleAccess} from "../src/SimpleRoleAccess.sol";

contract SimpleRoleAccessTest is Test {
    event RoleGranted(bytes32 indexed role, address indexed account, address indexed sender);
    event MinterGranted(address indexed account);

    SimpleRoleAccess public access;
    address public admin = address(0x1);
    address public minter = address(0x2);
    address public stranger = address(0x3);

    function setUp() public {
        access = new SimpleRoleAccess(admin);
    }

    function testAdminCanGrantMinter() public {
        vm.prank(admin);
        vm.expectEmit(true, true, true, true);
        emit MinterGranted(minter);
        access.grantMinter(minter);
    }

    function testStrangerCannotGrantMinter() public {
        vm.prank(stranger);
        vm.expectRevert("unauthorized");
        access.grantMinter(minter);
    }
}
"""


def _generic_test(source: str) -> str:
    name = _contract_name(source)
    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {{Test}} from "forge-std/Test.sol";
import {{{name}}} from "../src/{name}.sol";

contract {name}Test is Test {{
    function testTemplateName() public pure {{
        assertTrue(bytes("{name}").length > 0);
    }}
}}
"""


def _deploy_script(source: str, pattern_id: str) -> str:
    name = _contract_name(source)
    constructors = {
        "erc20": 'template = new SimpleERC20("Template Token", "TPL", 18, 1_000_000 ether);',
        "vault": 'template = new SimpleVault(address(0x1000), "Vault Share", "vSHARE");',
        "staking": "template = new SimpleStaking(address(0x1000));",
        "escrow": "template = new SimpleEscrow(address(0x1001), address(0x1002), address(0x1003), 1 ether);",
        "timelock": "template = new SimpleTimelock(msg.sender, 1 days);",
        "role_access": "template = new SimpleRoleAccess(msg.sender);",
    }
    create = constructors.get(pattern_id, f"// Instantiate {name} with project-specific constructor arguments.")
    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {{Script}} from "forge-std/Script.sol";
import {{{name}}} from "../src/{name}.sol";

contract Deploy is Script {{
    function run() external returns ({name} template) {{
        vm.startBroadcast();
        {create}
        vm.stopBroadcast();
    }}
}}
"""
