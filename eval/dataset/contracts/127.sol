// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;
// Archetype: WithdrawalQueue - FIFO withdrawal queue

interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); function balanceOf(address) external view returns (uint256); }

contract WithdrawalQueue_127 {
    address public token;
    uint256 public totalQueued;
    struct Withdrawal { address user; uint256 amount; uint256 timestamp; bool claimed; }
    Withdrawal[] public queue;
    constructor(address _token) { token = _token; }
    function requestWithdraw(uint256 amount) external {
        IERC20(token).transferFrom(msg.sender, address(this), amount);
        queue.push(Withdrawal(msg.sender, amount, block.timestamp, false));
        totalQueued += amount;
    }
    function claim(uint256 index) external {
        require(index < queue.length, "invalid index");
        Withdrawal storage w = queue[index];
        require(!w.claimed, "already claimed");
        require(msg.sender == w.user, "not owner");
        w.claimed = true;
        totalQueued -= w.amount;
        IERC20(token).transfer(w.user, w.amount);
    }
    function queueLength() external view returns (uint256) { return queue.length; }
}
