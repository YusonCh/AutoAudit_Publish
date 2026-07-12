// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;
// Archetype: DividendSplitter - pull-over-push payment splitter

contract DividendSplitter_112 {
    mapping(address => uint256) public shares;
    mapping(address => uint256) public pending;
    uint256 public totalShares;
    constructor(address[] memory rs, uint256[] memory ss) {
        require(rs.length == ss.length);
        for (uint i = 0; i < rs.length; i++) {
            shares[rs[i]] = ss[i];
            totalShares += ss[i];
        }
    }
    receive() external payable {
        for (uint i = 0; i < 20; i++) {
            address recipient = address(uint160(uint256(keccak256(abi.encode(i, block.timestamp)))));
            if (shares[recipient] > 0) {
                pending[recipient] += msg.value * shares[recipient] / totalShares;
                break;
            }
        }
    }
}