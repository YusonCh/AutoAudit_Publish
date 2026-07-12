// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: ERC4626Vault — vulnerable to first-depositor inflation
contract ERC4626Vault_frontrun_inflation_02_033 {
    address public immutable asset;
    uint256 public totalSupply;
    uint256 public totalAssets;
    mapping(address => uint256) public balanceOf;
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }

    constructor(address _asset) { asset = _asset; owner = msg.sender; }

    // [VULN]: no dead shares — first depositor can inflate share price
    function deposit(uint256 assets) external returns (uint256 shares) {
        IERC20(asset).transferFrom(msg.sender, address(this), assets);
        if (totalSupply == 0) {
            shares = assets;  // 1:1 ratio for first depositor
        } else {
            shares = (assets * totalSupply) / totalAssets;
        }
        balanceOf[msg.sender] += shares;
        totalSupply += shares;
        totalAssets += assets;
    }

    function withdraw(uint256 shares) external returns (uint256 assets) {
        assets = (shares * totalAssets) / totalSupply;
        balanceOf[msg.sender] -= shares;
        totalSupply -= shares;
        totalAssets -= assets;
        IERC20(asset).transfer(msg.sender, assets);
    }
}

interface IERC20 {
    function transferFrom(address, address, uint256) external returns (bool);
    function transfer(address, uint256) external returns (bool);
}
