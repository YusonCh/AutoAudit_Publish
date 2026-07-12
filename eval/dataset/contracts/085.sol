// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: SafeVault — simple deposit/withdraw vault with CEI pattern
contract SafeVault_085 {
    mapping(address => uint256) public balances;

    event Deposit(address indexed user, uint256 amount);
    event Withdraw(address indexed user, uint256 amount);

    function deposit() external payable {
        require(msg.value > 0, "zero deposit");
        balances[msg.sender] += msg.value;
        emit Deposit(msg.sender, msg.value);
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient balance");
        // CEI pattern: checks → effects → interactions
        balances[msg.sender] -= amount;
        emit Withdraw(msg.sender, amount);
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }

    function balanceOf(address user) external view returns (uint256) {
        return balances[user];
    }
}
