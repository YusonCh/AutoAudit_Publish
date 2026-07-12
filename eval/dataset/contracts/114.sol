// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;
// Archetype: NFTAirdrop - merkle airdrop with chainId

contract NFTAirdrop_114 {
    bytes32 public root;
    mapping(uint256 => uint256) private bm;
    constructor(bytes32 _r) { root = _r; }
    function isClaimed(uint256 i) public view returns (bool) {
        return (bm[i / 256] & (1 << (i % 256))) != 0;
    }
    function claim(uint256 i, address a, uint256 tid, bytes32[] calldata p) external {
        require(!isClaimed(i));
        bytes32 l = keccak256(abi.encodePacked(i, a, tid, block.chainid));
        bytes32 c = l;
        for (uint j = 0; j < p.length; j++) {
            c = c < p[j] ? keccak256(abi.encodePacked(c, p[j])) : keccak256(abi.encodePacked(p[j], c));
        }
        require(c == root);
        bm[i / 256] |= (1 << (i % 256));
    }
}