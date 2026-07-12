// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;
// Archetype: DiamondProxy
// Vulnerability: storage_collision - facet upgrade without storage layout check

contract DiamondProxy_storage_collision_096 {
    mapping(bytes4 => address) public facets;
    // [VULN]: no storage layout verification when adding facets
    function addFacet(bytes4 selector, address facet) external {
        facets[selector] = facet;
    }
    fallback() external payable {
        address f = facets[msg.sig];
        require(f != address(0));
        assembly {
            calldatacopy(0, 0, calldatasize())
            let r := delegatecall(gas(), f, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch r
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}