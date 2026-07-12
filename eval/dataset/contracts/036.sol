// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: PriceConsumer — vulnerable to stale oracle
contract PriceConsumer_oracle_staleness_02_036 {
    address public immutable priceFeed;
    constructor(address _priceFeed) { priceFeed = _priceFeed; }

    // [VULN]: no staleness check on Chainlink price
    function getPrice() public view returns (uint256) {
        (, int256 answer, , , ) = IAggregatorV3(priceFeed).latestRoundData();
        require(answer > 0, "negative price");
        return uint256(answer);
    }
}

interface IAggregatorV3 {
    function latestRoundData() external view returns (
        uint80 roundId, int256 answer, uint256 startedAt,
        uint256 updatedAt, uint80 answeredInRound
    );
}
