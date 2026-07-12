// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
// Archetype: StableSwap - curve-style stable swap

interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); }

contract StableSwap_115 {
    uint256 public r0;
    uint256 public r1;
    uint256 public constant FEE = 5;
    address public immutable t0;
    address public immutable t1;
    constructor(address _t0, address _t1) { t0 = _t0; t1 = _t1; }
    function addLiquidity(uint256 a0, uint256 a1) external {
        IERC20(t0).transferFrom(msg.sender, address(this), a0);
        IERC20(t1).transferFrom(msg.sender, address(this), a1);
        r0 += a0;
        r1 += a1;
    }
    function swap(uint256 in_, bool z4o) external returns (uint256 out) {
        (uint256 ri, uint256 ro) = z4o ? (r0, r1) : (r1, r0);
        uint256 inF = in_ * (10000 - FEE);
        out = (inF * ro) / (ri * 10000 + inF);
        require(out > 0);
        if (z4o) {
            IERC20(t0).transferFrom(msg.sender, address(this), in_);
            IERC20(t1).transfer(msg.sender, out);
            r0 += in_;
            r1 -= out;
        } else {
            IERC20(t1).transferFrom(msg.sender, address(this), in_);
            IERC20(t0).transfer(msg.sender, out);
            r1 += in_;
            r0 -= out;
        }
    }
}