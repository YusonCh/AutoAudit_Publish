// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: YieldAggregator — vulnerable balanceOf-based accounting
contract YieldAggregator_inflation_attack_02_073 {
    address public immutable want;
    address public owner;
    uint256 public totalShares;
    mapping(address => uint256) public shares;
    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }

    constructor(address _want) { want = _want; owner = msg.sender; }

    // [VULN]: uses balanceOf for total assets — manipulable via direct transfer
    function deposit(uint256 amount) external returns (uint256) {
        IERC20(want).transferFrom(msg.sender, address(this), amount);
        uint256 pool = IERC20(want).balanceOf(address(this)) - amount; // before deposit
        uint256 _shares = (pool == 0) ? amount : (amount * totalShares) / pool;
        shares[msg.sender] += _shares;
        totalShares += _shares;
        return _shares;
    }

    function withdraw(uint256 _shares) external returns (uint256) {
        require(shares[msg.sender] >= _shares, "insufficient");
        uint256 total = IERC20(want).balanceOf(address(this));
        uint256 amount = (_shares * total) / totalShares;
        shares[msg.sender] -= _shares;
        totalShares -= _shares;
        IERC20(want).transfer(msg.sender, amount);
        return amount;
    }

    function harvest() external onlyOwner {}
}

interface IERC20 {
    function transferFrom(address, address, uint256) external returns (bool);
    function transfer(address, uint256) external returns (bool);
    function balanceOf(address) external view returns (uint256);
}
