// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: ERC20Token — vulnerable arithmetic using unchecked
contract ERC20Token_arithmetic_05_001 {
    string public name = "GeneratedToken";
    string public symbol = "GTK";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    address public immutable owner;
    constructor(uint256 initialSupply) { owner = msg.sender; _mint(msg.sender, initialSupply); }
    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    function transfer(address to, uint256 amount) external returns (bool) {
        require(to != address(0), "zero address");
        balanceOf[msg.sender] -= amount;
        // [VULN]: unchecked arithmetic — balanceOf[to] can overflow
        unchecked { balanceOf[to] += amount; }
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(allowance[from][msg.sender] >= amount, "allowance");
        balanceOf[from] -= amount;
        unchecked { balanceOf[to] += amount; }
        allowance[from][msg.sender] -= amount;
        emit Transfer(from, to, amount);
        return true;
    }

    function mint(address to, uint256 amount) external onlyOwner { _mint(to, amount); }

    function _mint(address to, uint256 amount) internal {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }
}
