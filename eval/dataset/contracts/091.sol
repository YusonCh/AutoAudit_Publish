// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;
// Archetype: TimelockController
// Vulnerability: signature_replay - digest lacks chainId

contract TimelockController_signature_replay_091 {
    mapping(bytes32 => bool) public executed;
    address public admin;
    constructor() { admin = msg.sender; }
    function getDigest(address target, uint256 value, bytes calldata data, uint256 nonce)
        public view returns (bytes32)
    {
        // [VULN]: missing chainId in digest - cross-chain replay
        return keccak256(abi.encodePacked(target, value, data, nonce));
    }
    function execute(address target, uint256 value, bytes calldata data, uint256 nonce) external {
        bytes32 d = getDigest(target, value, data, nonce);
        require(!executed[d]);
        executed[d] = true;
        (bool ok,) = target.call{value: value}(data);
        require(ok);
    }
}