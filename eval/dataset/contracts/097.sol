// SPDX-License-Identifier: MIT
pragma solidity ^0.8.10;
// Archetype: OracleAggregator
// Vulnerability: oracle_staleness - Chainlink price without updatedAt check

interface IFeed { function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80); }

contract OracleAggregator_oracle_staleness_097 {
    IFeed public feed;
    constructor(address _f) { feed = IFeed(_f); }
    // [VULN]: no updatedAt check - stale price accepted
    function getPrice() external view returns (int256) {
        (, int256 answer, , , ) = feed.latestRoundData();
        return answer;
    }
}