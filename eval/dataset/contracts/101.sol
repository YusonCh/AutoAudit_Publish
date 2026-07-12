// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;
// Archetype: FlashLender
// Vulnerability: flashloan_price - fee based on manipulable spot reserves

interface ILP { function getReserves() external view returns (uint112, uint112, uint32); }
interface IERC20 { function transfer(address,uint256) external returns (bool); function transferFrom(address,address,uint256) external returns (bool); }
interface IBorrower { function onFlashLoan(address,address,uint256,uint256,bytes calldata) external; }

contract FlashLender_flashloan_price_101 {
    address public pair;
    constructor(address _p) { pair = _p; }
    // [VULN]: fee based on spot reserves - manipulable during flash loan
    function flashFee(address, uint256 amount) external view returns (uint256) {
        (uint112 r0, uint112 r1,) = ILP(pair).getReserves();
        return (amount * uint256(r1)) / uint256(r0) / 100;
    }
    function flashLoan(address token, uint256 amount, address receiver, bytes calldata data) external {
        uint256 fee = flashFee(token, amount);
        IERC20(token).transfer(receiver, amount);
        IBorrower(receiver).onFlashLoan(msg.sender, token, amount, fee, data);
        IERC20(token).transferFrom(receiver, address(this), amount + fee);
    }
}