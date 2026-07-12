// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
// Archetype: InsurancePool
// Vulnerability: inflation_attack - first depositor can inflate share price

interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }

contract InsurancePool_inflation_attack_095 {
    uint256 public totalShares;
    mapping(address => uint256) public shares;
    address public token;
    constructor(address _t) { token = _t; }
    // [VULN]: share price manipulable via direct token donation
    function deposit(uint256 amount) external {
        IERC20(token).transferFrom(msg.sender, address(this), amount);
        uint256 mint = totalShares == 0
            ? amount
            : (amount * totalShares) / (IERC20(token).balanceOf(address(this)) - amount);
        shares[msg.sender] += mint;
        totalShares += mint;
    }
}