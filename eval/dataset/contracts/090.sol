// SPDX-License-Identifier: MIT
pragma solidity ^0.8.11;
// Archetype: ProxyRouter
// Vulnerability: delegatecall - delegatecall to user-supplied address

contract ProxyRouter_delegatecall_090 {
    address public implementation;
    // [VULN]: missing access control - anyone can change implementation
    function upgradeTo(address _newImpl) external { implementation = _newImpl; }
    fallback() external payable {
        address _impl = implementation;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let r := delegatecall(gas(), _impl, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch r
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}