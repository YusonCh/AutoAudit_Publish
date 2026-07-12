// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;
// Archetype: ERC4626Vault - standard tokenized vault

interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }

contract ERC4626Vault_123 {
    address public asset;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    event Deposit(address indexed caller, address indexed owner, uint256 assets, uint256 shares);
    event Withdraw(address indexed caller, address indexed receiver, uint256 assets, uint256 shares);
    constructor(address _asset) { asset = _asset; }
    function deposit(uint256 assets, address receiver) external returns (uint256 shares) {
        uint256 totalAssets = IERC20(asset).balanceOf(address(this));
        shares = totalSupply == 0 ? assets : (assets * totalSupply) / totalAssets;
        IERC20(asset).transferFrom(msg.sender, address(this), assets);
        _mint(receiver, shares);
        emit Deposit(msg.sender, receiver, assets, shares);
    }
    function withdraw(uint256 assets, address receiver, address owner) external returns (uint256 shares) {
        uint256 totalAssets = IERC20(asset).balanceOf(address(this));
        shares = (assets * totalSupply) / totalAssets;
        if (msg.sender != owner) {
            uint256 allowed = allowance[owner][msg.sender];
            require(allowed >= shares, "allowance");
            allowance[owner][msg.sender] = allowed - shares;
        }
        _burn(owner, shares);
        IERC20(asset).transfer(receiver, assets);
        emit Withdraw(msg.sender, receiver, assets, shares);
    }
    function _mint(address to, uint256 amount) internal { totalSupply += amount; balanceOf[to] += amount; }
    function _burn(address from, uint256 amount) internal { balanceOf[from] -= amount; totalSupply -= amount; }
    function maxDeposit(address) external pure returns (uint256) { return type(uint256).max; }
    function maxWithdraw(address owner) external view returns (uint256) {
        return (balanceOf[owner] * IERC20(asset).balanceOf(address(this))) / totalSupply;
    }
}
