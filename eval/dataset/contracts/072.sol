// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: SimpleVault — vulnerable to missing access control
contract SimpleVault_access_control_02_072 {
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

    // [VULN]: missing access control — anyone can drain
    function emergencyWithdraw() external {
        payable(msg.sender).transfer(address(this).balance);
    }

    receive() external payable { deposit(); }
}
