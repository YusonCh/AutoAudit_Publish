// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: ProxyRouter — vulnerable storage collision
contract ProxyRouter_storage_collision_03_056 {
    // [VULN]: storage slot 0 used by both proxy and implementation
    // Admin address stored at slot 0; implementation may also use slot 0
    address public admin;
    address public implementation;
    constructor(address _impl) { implementation = _impl; admin = msg.sender; }
    modifier onlyAdmin() { require(msg.sender == admin, "not admin"); _; }

    function upgrade(address _newImpl) external onlyAdmin {
        implementation = _newImpl;
    }

    fallback() external payable {
        address _impl = implementation;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let result := delegatecall(gas(), _impl, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch result
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }

    receive() external payable {}
}
