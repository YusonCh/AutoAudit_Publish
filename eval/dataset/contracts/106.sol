// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;
// Archetype: MerkleAirdrop
// Vulnerability: unchecked_return - transfer() return value ignored

interface IERC20 { function transfer(address, uint256) external returns (bool); }

contract MerkleAirdrop_unchecked_return_106 {
    bytes32 public root;
    address public token;
    mapping(bytes32 => bool) public claimed;
    constructor(address _t, bytes32 _r) { token = _t; root = _r; }
    function _verify(bytes32 r, bytes32 l, bytes32[] calldata p) internal pure returns (bool) {
        bytes32 c = l;
        for (uint i = 0; i < p.length; i++) {
            c = c < p[i] ? keccak256(abi.encodePacked(c, p[i])) : keccak256(abi.encodePacked(p[i], c));
        }
        return c == r;
    }
    // [VULN]: transfer return value unchecked - silent failure
    function claim(uint256 amount, bytes32[] calldata proof) external {
        bytes32 leaf = keccak256(abi.encodePacked(msg.sender, amount));
        require(!claimed[leaf]);
        require(_verify(root, leaf, proof));
        claimed[leaf] = true;
        IERC20(token).transfer(msg.sender, amount);
    }
}