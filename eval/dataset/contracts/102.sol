// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// Archetype: GovernorBravo
// Vulnerability: access_control - no minimum proposal threshold

contract GovernorBravo_access_control_102 {
    uint256 public proposalCount;
    struct Proposal {
        address proposer;
        address target;
        bytes data;
        uint256 endTime;
        bool executed;
    }
    mapping(uint256 => Proposal) public proposals;
    // [VULN]: no token threshold - anyone can spam proposals
    function propose(address target, bytes calldata data, uint256 period) external returns (uint256) {
        uint256 pid = proposalCount++;
        proposals[pid] = Proposal(msg.sender, target, data, block.timestamp + period, false);
        return pid;
    }
    function execute(uint256 pid) external {
        Proposal storage p = proposals[pid];
        require(block.timestamp >= p.endTime);
        require(!p.executed);
        p.executed = true;
        (bool ok,) = p.target.call(p.data);
        require(ok);
    }
}