// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: ERC4626Vault — vulnerable to donation inflation
contract ERC4626Vault_inflation_attack_01_024 {
    address public immutable asset;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }

    constructor(address _asset) { asset = _asset; owner = msg.sender; }

    function deposit(uint256 assets) external returns (uint256 shares) {
        IERC20(asset).transferFrom(msg.sender, address(this), assets);
        // [VULN]: uses balanceOf for total assets — manipulable via donation
        uint256 total = IERC20(asset).balanceOf(address(this));
        if (totalSupply == 0) {
            shares = assets;
        } else {
            shares = (assets * totalSupply) / (total - assets);
        }
        balanceOf[msg.sender] += shares;
        totalSupply += shares;
    }

    function withdraw(uint256 shares) external returns (uint256 assets) {
        uint256 total = IERC20(asset).balanceOf(address(this));
        assets = (shares * total) / totalSupply;
        balanceOf[msg.sender] -= shares;
        totalSupply -= shares;
        IERC20(asset).transfer(msg.sender, assets);
    }
}

interface IERC20 {
    function transferFrom(address, address, uint256) external returns (bool);
    function transfer(address, uint256) external returns (bool);
    function balanceOf(address) external view returns (uint256);
}
