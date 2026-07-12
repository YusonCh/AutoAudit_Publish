// SPDX-License-Identifier: MIT
pragma solidity ^0.8.11;
// Archetype: LiquidityGauge - time-weighted reward distribution

interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); }

contract LiquidityGauge_116 {
    address public token;
    uint256 public rewardPerTokenStored;
    uint256 public lastUpdateTime;
    uint256 public periodFinish;
    uint256 public rewardRate;
    uint256 public totalStaked;
    mapping(address => uint256) public rewards;
    mapping(address => uint256) public stakes;
    constructor(address _t) { token = _t; }
    modifier updateReward(address a) {
        rewardPerTokenStored = _rp();
        lastUpdateTime = _lt();
        if (a != address(0)) rewards[a] = _e(a);
        _;
    }
    function _rp() internal view returns (uint256) {
        return totalStaked == 0 ? rewardPerTokenStored
            : rewardPerTokenStored + ((_lt() - lastUpdateTime) * rewardRate * 1e18) / totalStaked;
    }
    function _lt() internal view returns (uint256) {
        return block.timestamp < periodFinish ? block.timestamp : periodFinish;
    }
    function _e(address a) internal view returns (uint256) {
        return (stakes[a] * _rp()) / 1e18 + rewards[a];
    }
    function stake(uint256 a) external updateReward(msg.sender) {
        stakes[msg.sender] += a;
        totalStaked += a;
        IERC20(token).transferFrom(msg.sender, address(this), a);
    }
    function withdraw(uint256 a) external updateReward(msg.sender) {
        stakes[msg.sender] -= a;
        totalStaked -= a;
        IERC20(token).transfer(msg.sender, a);
    }
    function getReward() external updateReward(msg.sender) {
        uint256 r = rewards[msg.sender];
        rewards[msg.sender] = 0;
        IERC20(token).transfer(msg.sender, r);
    }
}