// SPDX-License-Identifier: MIT
pragma solidity ^0.8.7;
// Archetype: StakingRewards
// Vulnerability: arithmetic - unchecked overflow in reward calculation

contract StakingRewards_arithmetic_087 {
    uint256 public rewardRate = 1e16;
    mapping(address => uint256) public stakes;
    function stake() external payable { stakes[msg.sender] += msg.value; }
    // [VULN]: unchecked arithmetic can overflow silently
    function calculateReward(address user) external view returns (uint256) {
        uint256 amount = stakes[user] * rewardRate;
        unchecked { return amount / 1e18; }
    }
}