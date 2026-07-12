// SPDX-License-Identifier: MIT
pragma solidity ^0.8.14;
// Archetype: PaymentSplitter - pull-over-push revenue sharing

contract PaymentSplitter_119 {
    uint256 public totalShares;
    uint256 public totalReleased;
    mapping(address => uint256) public shares;
    mapping(address => uint256) public released;
    constructor(address[] memory ps, uint256[] memory ss) {
        require(ps.length == ss.length);
        for (uint i = 0; i < ps.length; i++) {
            shares[ps[i]] = ss[i];
            totalShares += ss[i];
        }
    }
    receive() external payable {}
    function release(address payable a) external {
        require(shares[a] > 0);
        uint256 p = (address(this).balance + totalReleased) * shares[a] / totalShares - released[a];
        require(p > 0);
        released[a] += p;
        totalReleased += p;
        a.transfer(p);
    }
}