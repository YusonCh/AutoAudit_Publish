// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: SafeEscrow — simple escrow with no reentrancy risk
contract SafeEscrow_083 {
    address public immutable buyer;
    address public immutable seller;
    address public immutable arbiter;
    uint256 public immutable amount;
    uint256 public immutable deadline;

    enum State { AWAITING_PAYMENT, AWAITING_DELIVERY, COMPLETE, REFUNDED }
    State public state;

    modifier onlyBuyer() { require(msg.sender == buyer, "not buyer"); _; }
    modifier onlySeller() { require(msg.sender == seller, "not seller"); _; }
    modifier onlyArbiter() { require(msg.sender == arbiter, "not arbiter"); _; }
    modifier inState(State s) { require(state == s, "invalid state"); _; }

    constructor(address _seller, address _arbiter, uint256 _deadline) payable {
        require(_seller != address(0), "zero seller");
        require(_arbiter != address(0), "zero arbiter");
        require(msg.value > 0, "zero deposit");
        buyer = msg.sender;
        seller = _seller;
        arbiter = _arbiter;
        amount = msg.value;
        deadline = block.timestamp + _deadline;
        state = State.AWAITING_DELIVERY;
    }

    function confirmDelivery() external onlyBuyer inState(State.AWAITING_DELIVERY) {
        state = State.COMPLETE;
        (bool ok,) = seller.call{value: amount}("");
        require(ok, "transfer failed");
    }

    function refund() external onlySeller inState(State.AWAITING_DELIVERY) {
        require(block.timestamp > deadline, "deadline not passed");
        state = State.REFUNDED;
        (bool ok,) = buyer.call{value: amount}("");
        require(ok, "transfer failed");
    }

    function arbiterResolve(bool releaseToSeller) external onlyArbiter inState(State.AWAITING_DELIVERY) {
        if (releaseToSeller) {
            state = State.COMPLETE;
            (bool ok,) = seller.call{value: amount}("");
            require(ok, "transfer failed");
        } else {
            state = State.REFUNDED;
            (bool ok,) = buyer.call{value: amount}("");
            require(ok, "transfer failed");
        }
    }
}
