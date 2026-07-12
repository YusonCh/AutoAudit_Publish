// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;
// Archetype: LotteryPool
// Vulnerability: weak_randomness - block.timestamp as randomness source

contract LotteryPool_weak_randomness_099 {
    address[] public players;
    function enter() external payable {
        require(msg.value == 0.01 ether);
        players.push(msg.sender);
    }
    // [VULN]: weak randomness - miner can manipulate block.timestamp
    function drawWinner() external view returns (address) {
        uint256 idx = uint256(keccak256(abi.encodePacked(
            block.timestamp, block.difficulty
        ))) % players.length;
        return players[idx];
    }
}