// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: StakingPool — vulnerable randomness
contract StakingPool_weak_randomness_01_006 {
    address public immutable owner;
    uint256 public totalStaked;
    mapping(address => uint256) public stakes;
    mapping(address => uint256) public rewards;
    uint256 public lastDistribution;
    constructor() { owner = msg.sender; }
    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }

    function stake() external payable {
        stakes[msg.sender] += msg.value;
        totalStaked += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(stakes[msg.sender] >= amount, "insufficient");
        stakes[msg.sender] -= amount;
        totalStaked -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }

    // [VULN]: weak randomness using block.timestamp
    function distributeBonus() external onlyOwner {
        require(block.timestamp >= lastDistribution + 1 days, "too soon");
        lastDistribution = block.timestamp;
        uint256 winner = uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao))) % totalStaked;
        // select winner from stakes — predictable by validators
        address payable recipient = payable(address(uint160(winner)));
        recipient.transfer(1 ether);
    }

    receive() external payable {}
}
