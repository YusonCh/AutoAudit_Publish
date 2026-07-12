// SPDX-License-Identifier: MIT
pragma solidity ^0.8.11;
// Archetype: BondingCurve
// Vulnerability: arithmetic - multiplication overflow in price

contract BondingCurve_arithmetic_105 {
    uint256 public totalSupply;
    // [VULN]: totalSupply * totalSupply can overflow for large values
    function getPrice() public view returns (uint256) {
        return 1e15 + (totalSupply * totalSupply) / 1e18;
    }
    function buy() external payable {
        uint256 p = getPrice();
        require(msg.value >= p);
        totalSupply += 1e18;
    }
}