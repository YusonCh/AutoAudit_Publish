// SPDX-License-Identifier: MIT
pragma solidity ^0.8.7;
// Archetype: TokenMigrator
// Vulnerability: selfdestruct - selfdestruct without timelock

contract TokenMigrator_selfdestruct_098 {
    address public admin;
    constructor() { admin = msg.sender; }
    modifier onlyAdmin() { require(msg.sender == admin); _; }
    // [VULN]: selfdestruct without timelock - admin can destroy instantly
    function emergencyShutdown(address payable recipient) external onlyAdmin {
        selfdestruct(recipient);
    }
}