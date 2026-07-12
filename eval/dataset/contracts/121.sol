// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;
// Archetype: MerkleDistributor - token distribution with merkle proofs

interface IERC20 { function transfer(address, uint256) external returns (bool); }

contract MerkleDistributor_121 {
    address public token;
    bytes32 public root;
    mapping(uint256 => uint256) private bm;
    event Claimed(uint256 i, address a, uint256 amt);
    constructor(address _t, bytes32 _r) { token = _t; root = _r; }
    function isClaimed(uint256 i) public view returns (bool) {
        return (bm[i / 256] & (1 << (i % 256))) != 0;
    }
    function claim(uint256 i, address a, uint256 amt, bytes32[] calldata p) external {
        require(!isClaimed(i));
        bytes32 l = keccak256(abi.encodePacked(i, a, amt));
        bytes32 c = l;
        for (uint j = 0; j < p.length; j++) {
            c = c < p[j] ? keccak256(abi.encodePacked(c, p[j])) : keccak256(abi.encodePacked(p[j], c));
        }
        require(c == root);
        bm[i / 256] |= (1 << (i % 256));
        IERC20(token).transfer(a, amt);
        emit Claimed(i, a, amt);
    }
}