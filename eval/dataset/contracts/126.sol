// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: PriceFeedRouter - multi-source price aggregator

interface IChainlinkFeed { function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80); function decimals() external view returns (uint8); }

contract PriceFeedRouter_126 {
    struct FeedConfig { IChainlinkFeed feed; uint256 maxStaleness; uint256 maxDeviationBps; }
    FeedConfig[] public feeds;
    uint256 public constant MAX_DEVIATION = 1000;
    function addFeed(address _feed, uint256 _maxStaleness, uint256 _maxDeviationBps) external {
        require(_maxDeviationBps <= MAX_DEVIATION);
        feeds.push(FeedConfig(IChainlinkFeed(_feed), _maxStaleness, _maxDeviationBps));
    }
    function getPrice() external view returns (int256 price, uint8 decimals) {
        require(feeds.length > 0, "no feeds");
        int256 sum;
        uint256 count;
        for (uint256 i = 0; i < feeds.length; i++) {
            (uint80 r, int256 a, , uint256 u, uint80 ar) = feeds[i].feed.latestRoundData();
            if (ar < r || u == 0 || block.timestamp - u > feeds[i].maxStaleness) continue;
            sum += a;
            count++;
        }
        require(count > 0, "all feeds stale");
        price = sum / int256(count);
        decimals = feeds[0].feed.decimals();
    }
}
