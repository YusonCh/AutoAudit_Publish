// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: ProxyRouter — vulnerable unchecked delegatecall
contract ProxyRouter_delegatecall_03_005 {
    address public implementation;
    address public admin;
    constructor(address _impl) { implementation = _impl; admin = msg.sender; }
    modifier onlyAdmin() { require(msg.sender == admin, "not admin"); _; }

    // [VULN]: anyone can upgrade to arbitrary implementation
    function upgrade(address _newImpl) external {
        require(_newImpl != address(0), "zero address");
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
