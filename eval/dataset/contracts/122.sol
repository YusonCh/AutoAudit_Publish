// SPDX-License-Identifier: MIT
pragma solidity ^0.8.16;
// Archetype: FeeCollector - timelocked fee withdrawal

contract FeeCollector_122 {
    address public treasury;
    uint256 public constant TIMELOCK = 7 days;
    mapping(address => uint256) public pendingAmt;
    mapping(address => uint256) public pendingTime;
    constructor(address _t) { treasury = _t; }
    receive() external payable {}
    function initiate(uint256 a) external {
        require(msg.sender == treasury && a <= address(this).balance);
        pendingAmt[treasury] = a;
        pendingTime[treasury] = block.timestamp + TIMELOCK;
    }
    function execute() external {
        require(msg.sender == treasury);
        require(block.timestamp >= pendingTime[treasury] && pendingAmt[treasury] > 0);
        uint256 a = pendingAmt[treasury];
        pendingAmt[treasury] = 0;
        (bool ok,) = treasury.call{value: a}("");
        require(ok);
    }
}