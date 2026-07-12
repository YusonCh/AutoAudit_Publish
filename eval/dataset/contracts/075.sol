// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: GovernanceDAO — vulnerable execution
contract GovernanceDAO_access_control_01_075 {
    address public governanceToken;
    uint256 public proposalCount;
    struct Proposal { address proposer; address target; bytes data; uint256 endTime; uint256 forVotes; uint256 againstVotes; bool executed; mapping(address => bool) voted; }
    mapping(uint256 => Proposal) public proposals;
    constructor(address _token) { governanceToken = _token; }

    function propose(address target, bytes calldata data, uint256 votingPeriod) external returns (uint256) {
        uint256 pid = proposalCount++;
        Proposal storage p = proposals[pid];
        p.proposer = msg.sender;
        p.target = target;
        p.data = data;
        p.endTime = block.timestamp + votingPeriod;
        return pid;
    }

    function vote(uint256 pid, bool support) external {
        Proposal storage p = proposals[pid];
        require(block.timestamp < p.endTime, "voting ended");
        require(!p.voted[msg.sender], "already voted");
        uint256 weight = IERC20(governanceToken).balanceOf(msg.sender);
        require(weight > 0, "no votes");
        p.voted[msg.sender] = true;
        if (support) p.forVotes += weight;
        else p.againstVotes += weight;
    }

    // [VULN]: anyone can execute — no vote-count check, no quorum
    function execute(uint256 pid) external {
        Proposal storage p = proposals[pid];
        require(block.timestamp >= p.endTime, "voting active");
        require(!p.executed, "already executed");
        p.executed = true;
        (bool ok, ) = p.target.call(p.data);
        require(ok, "execution failed");
    }
}

interface IERC20 { function balanceOf(address) external view returns (uint256); }
