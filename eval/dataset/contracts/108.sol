// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;
// Archetype: TokenWrapper - 1:1 ERC20 wrapper

interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); }

contract TokenWrapper_108 {
    address public underlying;
    string public name = "Wrapped";
    string public symbol = "WRAP";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    event Transfer(address indexed f, address indexed t, uint256 v);
    event Approval(address indexed o, address indexed s, uint256 v);
    constructor(address _u) { underlying = _u; }
    function deposit(uint256 a) external {
        IERC20(underlying).transferFrom(msg.sender, address(this), a);
        _mint(msg.sender, a);
    }
    function withdraw(uint256 a) external {
        _burn(msg.sender, a);
        IERC20(underlying).transfer(msg.sender, a);
    }
    function transfer(address t, uint256 a) external returns (bool) {
        balanceOf[msg.sender] -= a;
        balanceOf[t] += a;
        emit Transfer(msg.sender, t, a);
        return true;
    }
    function approve(address s, uint256 a) external returns (bool) {
        allowance[msg.sender][s] = a;
        emit Approval(msg.sender, s, a);
        return true;
    }
    function transferFrom(address f, address t, uint256 a) external returns (bool) {
        require(allowance[f][msg.sender] >= a);
        allowance[f][msg.sender] -= a;
        balanceOf[f] -= a;
        balanceOf[t] += a;
        emit Transfer(f, t, a);
        return true;
    }
    function _mint(address t, uint256 a) internal {
        totalSupply += a;
        balanceOf[t] += a;
        emit Transfer(address(0), t, a);
    }
    function _burn(address f, uint256 a) internal {
        balanceOf[f] -= a;
        totalSupply -= a;
        emit Transfer(f, address(0), a);
    }
}