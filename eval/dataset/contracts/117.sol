// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;
// Archetype: VaultFactory - CREATE2 deployment with init protection

contract SimpleVault {
    address public o;
    bool public i;
    function init(address _o) external { require(!i); i = true; o = _o; }
    receive() external payable {}
    function withdraw(uint256 a) external {
        require(msg.sender == o);
        (bool ok,) = o.call{value: a}("");
        require(ok);
    }
}

contract VaultFactory_117 {
    event Created(address indexed c, address v);
    function create(bytes32 s) external returns (address v) {
        bytes memory bc = type(SimpleVault).creationCode;
        assembly { v := create2(0, add(bc, 0x20), mload(bc), s) }
        SimpleVault(v).init(msg.sender);
        emit Created(msg.sender, v);
    }
}