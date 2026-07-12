// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: SimpleVault — vulnerable to reentrancy
contract SimpleVault_reentrancy_01_051 {
    mapping(address => uint256) public balances;
    address public immutable owner;
    constructor() { owner = msg.sender; }
    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        // [VULN]: reentrancy — external call BEFORE state update
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        balances[msg.sender] -= amount;
    }

    function emergencyPause() external onlyOwner {
        // owner can pause in an emergency
    }

    receive() external payable { deposit(); }
}
