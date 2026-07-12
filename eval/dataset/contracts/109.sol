// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: SimpleOracle - Chainlink feed with staleness check

interface IFeed { function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80); function decimals() external view returns (uint8); }

contract SimpleOracle_109 {
    IFeed public feed;
    uint256 public maxStaleness;
    address public owner;
    constructor(address _f, uint256 _m) {
        feed = IFeed(_f);
        maxStaleness = _m;
        owner = msg.sender;
    }
    function getPrice() external view returns (int256, uint8) {
        (uint80 r, int256 a, , uint256 u, uint80 ar) = feed.latestRoundData();
        require(ar >= r && u > 0 && block.timestamp - u <= maxStaleness, "stale");
        return (a, feed.decimals());
    }
}