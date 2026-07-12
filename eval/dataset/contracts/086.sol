// SPDX-License-Identifier: MIT
pragma solidity ^0.8.10;
// Archetype: LendingPool
// Vulnerability: reentrancy - withdraw() CEI violation

contract LendingPool_reentrancy_086 {
    mapping(address => uint256) public deposits;
    function deposit() external payable { deposits[msg.sender] += msg.value; }
    // [VULN]: CEI violation - external call before updating user balance
    function withdraw() external {
        uint256 amount = deposits[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        deposits[msg.sender] = 0;
    }
}