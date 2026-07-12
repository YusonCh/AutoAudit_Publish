// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;
// Archetype: StakingPool
// Vulnerability: inflation_attack - direct transfer inflates pool

interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); }

contract StakingPool_inflation_attack_107 {
    address public token;
    uint256 public totalStaked;
    mapping(address => uint256) public stakes;
    constructor(address _t) { token = _t; }
    // [VULN]: direct transfer can inflate pool before first stake
    function stake(uint256 amount) external {
        IERC20(token).transferFrom(msg.sender, address(this), amount);
        stakes[msg.sender] += amount;
        totalStaked += amount;
    }
    function rewardOf(address user) external view returns (uint256) {
        return totalStaked == 0 ? 0 : (stakes[user] * 1e18) / totalStaked;
    }
}