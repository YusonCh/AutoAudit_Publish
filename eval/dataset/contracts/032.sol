// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: StakingPool — vulnerable reentrancy
contract StakingPool_reentrancy_04_032 {
    address public immutable owner;
    uint256 public totalStaked;
    uint256 public rewardRate = 1e15;
    uint256 public lastUpdateTime;
    mapping(address => uint256) public stakes;
    mapping(address => uint256) public rewards;
    constructor() { owner = msg.sender; lastUpdateTime = block.timestamp; }
    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }
    modifier updateReward(address account) {
        if (totalStaked > 0) {
            uint256 accrued = (block.timestamp - lastUpdateTime) * rewardRate;
            rewards[account] += (stakes[account] * accrued) / totalStaked;
        }
        lastUpdateTime = block.timestamp;
        _;
    }

    function stake() external payable updateReward(msg.sender) {
        stakes[msg.sender] += msg.value;
        totalStaked += msg.value;
    }

    // [VULN]: reentrancy — external call BEFORE state update
    function withdraw(uint256 amount) external updateReward(msg.sender) {
        require(stakes[msg.sender] >= amount, "insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        stakes[msg.sender] -= amount;
        totalStaked -= amount;
    }

    function claimReward() external updateReward(msg.sender) {
        uint256 reward = rewards[msg.sender];
        require(reward > 0, "no rewards");
        rewards[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: reward}("");
        require(ok, "transfer failed");
    }

    function fundRewards() external payable onlyOwner {}
    receive() external payable {}
}
