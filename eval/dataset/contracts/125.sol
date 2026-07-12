// SPDX-License-Identifier: MIT
pragma solidity ^0.8.15;
// Archetype: BatchTransfer - gas-optimized batch ERC20 transfer

interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); }

contract BatchTransfer_125 {
    function batchTransfer(address token, address[] calldata recipients, uint256[] calldata amounts)
        external returns (bool)
    {
        require(recipients.length == amounts.length, "length mismatch");
        uint256 total;
        for (uint256 i = 0; i < amounts.length; i++) {
            total += amounts[i];
        }
        require(IERC20(token).transferFrom(msg.sender, address(this), total));
        for (uint256 i = 0; i < recipients.length; i++) {
            require(IERC20(token).transfer(recipients[i], amounts[i]), "transfer failed");
        }
        return true;
    }
}
