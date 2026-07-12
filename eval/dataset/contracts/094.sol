// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: CrossChainBridge
// Vulnerability: unchecked_return - transferFrom return value not checked

interface IERC20 { function transferFrom(address, address, uint256) external returns (bool); }

contract CrossChainBridge_unchecked_return_094 {
    address public token;
    mapping(bytes32 => bool) public processed;
    constructor(address _t) { token = _t; }
    // [VULN]: transferFrom return value unchecked - silent failure on non-standard tokens
    function bridgeOut(uint256 amount, bytes32 dest) external {
        IERC20(token).transferFrom(msg.sender, address(this), amount);
        emit Bridged(msg.sender, dest, amount);
    }
    event Bridged(address indexed from, bytes32 dest, uint256 amount);
}