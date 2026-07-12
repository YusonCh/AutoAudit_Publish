// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: TimelockVault — vulnerable tx.origin auth
contract TimelockVault_tx_origin_auth_02_027 {
    address public immutable beneficiary;
    uint256 public immutable unlockTime;
    bool public withdrawn;
    constructor(address _beneficiary, uint256 _lockSeconds) payable {
        beneficiary = _beneficiary;
        unlockTime = block.timestamp + _lockSeconds;
    }

    // [VULN]: uses tx.origin instead of msg.sender
    function withdraw() external {
        require(tx.origin == beneficiary, "not beneficiary");
        require(block.timestamp >= unlockTime, "locked");
        require(!withdrawn, "already withdrawn");
        withdrawn = true;
        (bool ok, ) = beneficiary.call{value: address(this).balance}("");
        require(ok, "transfer failed");
    }
}
