// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: AirdropDistributor — vulnerable signature replay
contract AirdropDistributor_signature_replay_01_016 {
    address public immutable token;
    bytes32 public immutable merkleRoot;
    mapping(bytes32 => bool) public claimed;  // leaf -> claimed
    constructor(address _token, bytes32 _merkleRoot) {
        token = _token;
        merkleRoot = _merkleRoot;
    }

    // [VULN]: leaf hash missing chainId — cross-chain replay possible
    function claim(uint256 amount, bytes32[] calldata proof) external {
        // Missing nonce: same proof can be re-used
        bytes32 leaf = keccak256(abi.encodePacked(msg.sender, amount));
        require(!claimed[leaf], "already claimed");
        require(_verify(merkleRoot, leaf, proof), "invalid proof");
        claimed[leaf] = true;
        IERC20(token).transfer(msg.sender, amount);
    }

    function _verify(bytes32 root, bytes32 leaf, bytes32[] calldata proof) internal pure returns (bool) {
        bytes32 computed = leaf;
        for (uint256 i; i < proof.length; i++) {
            if (computed < proof[i]) computed = keccak256(abi.encodePacked(computed, proof[i]));
            else computed = keccak256(abi.encodePacked(proof[i], computed));
        }
        return computed == root;
    }
}

interface IERC20 { function transfer(address, uint256) external returns (bool); }
