// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: TokenSwap — vulnerable: no slippage protection
contract TokenSwap_slippage_zero_02_068 {
    address public immutable token0;
    address public immutable token1;
    uint256 public reserve0;
    uint256 public reserve1;
    uint256 public constant FEE_BPS = 30;
    address public immutable owner;
    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }

    constructor(address _token0, address _token1) {
        token0 = _token0;
        token1 = _token1;
        owner = msg.sender;
    }

    function addLiquidity(uint256 amount0, uint256 amount1) external onlyOwner {
        IERC20(token0).transferFrom(msg.sender, address(this), amount0);
        IERC20(token1).transferFrom(msg.sender, address(this), amount1);
        reserve0 += amount0;
        reserve1 += amount1;
    }

    // [VULN]: no minimum output — sandwich attack possible
    function swap(address tokenIn, uint256 amountIn) external returns (uint256) {
        require(tokenIn == token0 || tokenIn == token1, "invalid token");
        bool isToken0 = tokenIn == token0;
        (uint256 reserveIn, uint256 reserveOut) = isToken0
            ? (reserve0, reserve1) : (reserve1, reserve0);
        uint256 amountInWithFee = amountIn * (10000 - FEE_BPS);
        uint256 amountOut = (amountInWithFee * reserveOut) / (reserveIn * 10000 + amountInWithFee);
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        IERC20(isToken0 ? token1 : token0).transfer(msg.sender, amountOut);
        if (isToken0) { reserve0 += amountIn; reserve1 -= amountOut; }
        else { reserve1 += amountIn; reserve0 -= amountOut; }
        return amountOut;
    }
}

interface IERC20 {
    function transferFrom(address, address, uint256) external returns (bool);
    function transfer(address, uint256) external returns (bool);
}
