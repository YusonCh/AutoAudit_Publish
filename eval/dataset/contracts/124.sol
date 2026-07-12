// SPDX-License-Identifier: MIT
pragma solidity ^0.8.18;
// Archetype: AccessRegistry - role-based access control

contract AccessRegistry_124 {
    mapping(address => mapping(bytes32 => bool)) public roles;
    address public admin;
    address public pendingAdmin;
    uint256 public adminTransferTime;
    uint256 public constant TIMELOCK = 2 days;
    event RoleGranted(bytes32 indexed role, address indexed account);
    event RoleRevoked(bytes32 indexed role, address indexed account);
    constructor() { admin = msg.sender; }
    modifier onlyAdmin() { require(msg.sender == admin, "not admin"); _; }
    function grantRole(bytes32 role, address account) external onlyAdmin {
        roles[account][role] = true;
        emit RoleGranted(role, account);
    }
    function revokeRole(bytes32 role, address account) external onlyAdmin {
        roles[account][role] = false;
        emit RoleRevoked(role, account);
    }
    function hasRole(bytes32 role, address account) external view returns (bool) {
        return roles[account][role];
    }
    function transferAdmin(address newAdmin) external onlyAdmin {
        pendingAdmin = newAdmin;
        adminTransferTime = block.timestamp + TIMELOCK;
    }
    function acceptAdmin() external {
        require(msg.sender == pendingAdmin && block.timestamp >= adminTransferTime);
        admin = pendingAdmin;
        pendingAdmin = address(0);
    }
}
