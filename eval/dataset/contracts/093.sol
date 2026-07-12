// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// Archetype: YieldAggregator
// Vulnerability: slippage_zero - minAmountOut=0

interface IERC20 { function balanceOf(address) external view returns (uint256); function approve(address, uint256) external returns (bool); }
interface IRouter { function swapExactTokensForTokens(uint256, uint256, address[] calldata, address, uint256) external returns (uint256[] memory); }

contract YieldAggregator_slippage_zero_093 {
    address public want;
    constructor(address _w) { want = _w; }
    // [VULN]: minAmountOut hardcoded to 0 - no slippage protection
    function harvest(address router, address[] calldata path) external {
        uint256 bal = IERC20(want).balanceOf(address(this));
        IERC20(want).approve(router, bal);
        IRouter(router).swapExactTokensForTokens(bal, 0, path, address(this), block.timestamp + 300);
    }
}