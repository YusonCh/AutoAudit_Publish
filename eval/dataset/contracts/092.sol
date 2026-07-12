// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;
// Archetype: BatchAuction
// Vulnerability: frontrun_inflation - tx.origin used for authorization

contract BatchAuction_frontrun_inflation_092 {
    address public owner;
    mapping(address => uint256) public bids;
    constructor() { owner = msg.sender; }
    function bid() external payable { bids[msg.sender] += msg.value; }
    // [VULN]: tx.origin for auth - MEV bots can front-run
    function claimRefund() external {
        require(tx.origin == owner);
        uint256 amount = bids[msg.sender];
        bids[msg.sender] = 0;
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
    }
}