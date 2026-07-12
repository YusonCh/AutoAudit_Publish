// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: LotteryGame — vulnerable randomness
contract LotteryGame_weak_randomness_02_048 {
    address public owner;
    uint256 public ticketPrice = 0.01 ether;
    uint256 public roundId;
    address[] public players;
    mapping(uint256 => address) public winners;
    constructor() { owner = msg.sender; }
    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }

    function buyTicket() external payable {
        require(msg.value == ticketPrice, "wrong amount");
        players.push(msg.sender);
    }

    // [VULN]: predictable randomness using block.timestamp + blockhash
    function drawWinner() external onlyOwner {
        require(players.length >= 2, "too few players");
        uint256 seed = uint256(keccak256(abi.encodePacked(
            block.timestamp, blockhash(block.number - 1), block.prevrandao
        )));
        uint256 winnerIdx = seed % players.length;
        address winner = players[winnerIdx];
        winners[roundId] = winner;
        uint256 prize = address(this).balance;
        players = new address[](0);
        roundId++;
        (bool ok, ) = winner.call{value: prize}("");
        require(ok, "prize transfer failed");
    }

    receive() external payable {}
}
