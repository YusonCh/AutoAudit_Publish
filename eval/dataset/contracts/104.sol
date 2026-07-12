// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
// Archetype: MultiSigWallet
// Vulnerability: signature_replay - off-chain signature without nonce

contract MultiSigWallet_signature_replay_104 {
    address[] public owners;
    mapping(address => bool) public isOwner;
    uint256 public required;
    constructor(address[] memory _o, uint256 _r) {
        for (uint i = 0; i < _o.length; i++) {
            isOwner[_o[i]] = true;
            owners.push(_o[i]);
        }
        required = _r;
    }
    function getTxHash(address to, uint256 value, bytes calldata data) public view returns (bytes32) {
        // [VULN]: no nonce - same signature replayable
        return keccak256(abi.encodePacked(to, value, data));
    }
    function execute(address to, uint256 value, bytes calldata data, bytes[] calldata sigs) external {
        bytes32 h = getTxHash(to, value, data);
        uint c;
        for (uint i = 0; i < sigs.length; i++) {
            address s = _recover(h, sigs[i]);
            if (isOwner[s]) c++;
        }
        require(c >= required);
        (bool ok,) = to.call{value: value}(data);
        require(ok);
    }
    function _recover(bytes32 h, bytes memory sig) internal pure returns (address) {
        bytes32 r; bytes32 s; uint8 v;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        return ecrecover(h, v, r, s);
    }
}