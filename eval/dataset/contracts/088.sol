// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;
// Archetype: NFTAuction
// Vulnerability: access_control - cancelAuction() lacks access control

contract NFTAuction_access_control_088 {
    mapping(uint256 => uint256) public highestBid;
    mapping(uint256 => bool) public active;
    function createAuction(uint256 id) external { active[id] = true; }
    function bid(uint256 id) external payable {
        require(active[id]);
        require(msg.value > highestBid[id]);
        highestBid[id] = msg.value;
    }
    // [VULN]: no access control - anyone can cancel
    function cancelAuction(uint256 id) external {
        require(active[id]);
        active[id] = false;
    }
}