// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: SimpleVault — vulnerable to tx.origin auth
contract SimpleVault_tx_origin_auth_01_038 {
    mapping(address => uint256) public balances;
    address public owner;
    constructor() { owner = msg.sender; }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }

    // [VULN]: uses tx.origin instead of msg.sender for auth
    function emergencyWithdraw() external {
        require(tx.origin == owner, "not owner");
        payable(msg.sender).transfer(address(this).balance);
    }

    receive() external payable { deposit(); }
}
