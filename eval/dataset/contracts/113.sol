// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;
// Archetype: GasRelay - meta-transaction with EIP-712 signatures

contract GasRelay_113 {
    mapping(address => uint256) public nonces;
    function executeMetaTx(address from, address to, bytes calldata data, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 dh = keccak256(abi.encode(
            keccak256("EIP712Domain(string name,uint256 chainId,address verifyingContract)"),
            keccak256("GasRelay"), block.chainid, address(this)
        ));
        bytes32 sh = keccak256(abi.encode(
            keccak256("MetaTx(address from,address to,bytes data,uint256 nonce)"),
            from, to, keccak256(data), nonces[from]++
        ));
        bytes32 d = keccak256(abi.encodePacked("\x19\x01", dh, sh));
        require(ecrecover(d, v, r, s) == from);
        (bool ok,) = to.call(data);
        require(ok);
    }
}