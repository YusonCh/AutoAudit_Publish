// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: MultisigWallet — vulnerable signature replay
contract MultisigWallet_signature_replay_02_030 {
    address[] public owners;
    mapping(address => bool) public isOwner;
    uint256 public immutable required;
    mapping(bytes32 => bool) public executed;
    constructor(address[] memory _owners, uint256 _required) {
        require(_owners.length >= _required, "invalid threshold");
        for (uint256 i; i < _owners.length; i++) {
            require(!isOwner[_owners[i]], "duplicate");
            isOwner[_owners[i]] = true;
        }
        owners = _owners;
        required = _required;
    }

    // [VULN]: signature lacks nonce — replayable across chains/times
    function executeSigned(
        address to, uint256 value, bytes calldata data, bytes[] calldata signatures
    ) external {
        bytes32 txHash = keccak256(abi.encodePacked(to, value, data));
        // Missing: nonce and chainId in hash — signatures can be replayed
        require(!executed[txHash], "already executed");
        uint256 count;
        for (uint256 i; i < signatures.length; i++) {
            address signer = _recover(txHash, signatures[i]);
            if (isOwner[signer]) count++;
        }
        require(count >= required, "insufficient sigs");
        executed[txHash] = true;
        (bool ok, ) = to.call{value: value}(data);
        require(ok, "tx failed");
    }

    function _recover(bytes32 hash, bytes memory sig) internal pure returns (address) {
        require(sig.length == 65, "invalid sig");
        bytes32 r; bytes32 s; uint8 v;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        if (v < 27) v += 27;
        return ecrecover(hash, v, r, s);
    }

    receive() external payable {}
}
