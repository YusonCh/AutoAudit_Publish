// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: SwapRouter
// Vulnerability: slippage_zero - amountOutMinimum=0

interface IPair2 { function swap(uint256, uint256, address, bytes calldata) external; function getReserves() external view returns (uint112, uint112, uint32); function token0() external view returns (address); }
interface IERC20 { function transferFrom(address, address, uint256) external returns (bool); }

contract SwapRouter_slippage_zero_103 {
    // [VULN]: amountOutMinimum hardcoded to 0 - no slippage protection
    function swapExactTokensForTokens(address pair, uint256 amountIn, address to) external {
        IERC20(IPair2(pair).token0()).transferFrom(msg.sender, pair, amountIn);
        (uint112 r0, uint112 r1,) = IPair2(pair).getReserves();
        uint256 amountOut = (amountIn * uint256(r1)) / uint256(r0);
        IPair2(pair).swap(0, amountOut, to, new bytes(0));
    }
}