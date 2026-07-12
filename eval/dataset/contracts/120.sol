// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;
// Archetype: SignatureVerifier - EIP-712 typed data verification

contract SignatureVerifier_120 {
    bytes32 public immutable DS;
    constructor() {
        DS = keccak256(abi.encode(
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256("SigVer"), keccak256("1"), block.chainid, address(this)
        ));
    }
    function verify(bytes32 sh, uint8 v, bytes32 r, bytes32 s, address signer)
        public view returns (bool)
    {
        return ecrecover(keccak256(abi.encodePacked("\x19\x01", DS, sh)), v, r, s) == signer;
    }
}