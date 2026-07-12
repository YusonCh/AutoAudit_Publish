// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// Archetype: MulticallRouter - batch execution with replay protection

contract MulticallRouter_110 {
    mapping(bytes32 => bool) public executed;
    function multicall(bytes32[] calldata ids, address[] calldata targets, bytes[] calldata data)
        external payable returns (bytes[] memory results)
    {
        require(ids.length == targets.length && targets.length == data.length);
        results = new bytes[](targets.length);
        for (uint256 i = 0; i < targets.length; i++) {
            require(!executed[ids[i]]);
            executed[ids[i]] = true;
            (bool ok, bytes memory r) = targets[i].call(data[i]);
            require(ok);
            results[i] = r;
        }
    }
}