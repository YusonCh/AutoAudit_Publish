// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: SimpleVault — vulnerable selfdestruct
contract SimpleVault_selfdestruct_02_052 {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }

    // [VULN]: unprotected selfdestruct — anyone can destroy
    function kill() external {
        selfdestruct(payable(msg.sender));
    }

    receive() external payable { deposit(); }
}
