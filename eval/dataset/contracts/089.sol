// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;
// Archetype: LiquidityMigrator
// Vulnerability: flashloan_price - spot price from Uniswap pair without TWAP

interface IPair { function getReserves() external view returns (uint112 r0, uint112 r1, uint32 ts); }

contract LiquidityMigrator_flashloan_price_089 {
    address public pair;
    constructor(address _p) { pair = _p; }
    // [VULN]: spot price from getReserves() - manipulable via flashloan
    function getPrice() external view returns (uint256) {
        (uint112 r0, uint112 r1, ) = IPair(pair).getReserves();
        return (uint256(r1) * 1e18) / uint256(r0);
    }
}