// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;
// Archetype: RoyaltyDistributor
// Vulnerability: tx_origin_auth - tx.origin instead of msg.sender

contract RoyaltyDistributor_tx_origin_auth_100 {
    address public owner;
    mapping(address => uint256) public royalties;
    constructor() { owner = msg.sender; }
    function deposit(address creator) external payable { royalties[creator] += msg.value; }
    // [VULN]: tx.origin for auth - attacker can trick user via malicious contract
    function claimRoyalty() external {
        require(tx.origin == owner);
        uint256 a = royalties[msg.sender];
        royalties[msg.sender] = 0;
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok);
    }
}