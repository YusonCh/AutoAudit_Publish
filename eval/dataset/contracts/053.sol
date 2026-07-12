// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: LendingPool — vulnerable unchecked transfer
contract LendingPool_unchecked_return_01_053 {
    address public immutable collateralToken;
    address public immutable loanToken;
    uint256 public constant COLLATERAL_RATIO = 150;
    address public immutable owner;
    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }

    struct Loan { uint256 collateral; uint256 debt; }
    mapping(address => Loan) public loans;

    constructor(address _collateral, address _loanToken) {
        collateralToken = _collateral;
        loanToken = _loanToken;
        owner = msg.sender;
    }

    function deposit(uint256 collateralAmount) external {
        // [VULN]: unchecked return value — transferFrom may silently fail
        IERC20(collateralToken).transferFrom(msg.sender, address(this), collateralAmount);
        loans[msg.sender].collateral += collateralAmount;
    }

    function borrow(uint256 amount) external {
        Loan storage loan = loans[msg.sender];
        uint256 maxBorrow = (loan.collateral * 100) / COLLATERAL_RATIO;
        require(loan.debt + amount <= maxBorrow, "over-collateralized");
        loan.debt += amount;
        IERC20(loanToken).transfer(msg.sender, amount);
    }

    function repay(uint256 amount) external {
        Loan storage loan = loans[msg.sender];
        uint256 repayAmt = amount > loan.debt ? loan.debt : amount;
        IERC20(loanToken).transferFrom(msg.sender, address(this), repayAmt);
        loan.debt -= repayAmt;
    }

    function withdrawCollateral(uint256 amount) external {
        Loan storage loan = loans[msg.sender];
        uint256 maxWithdraw = loan.collateral - (loan.debt * COLLATERAL_RATIO) / 100;
        require(amount <= maxWithdraw, "collateral needed");
        loan.collateral -= amount;
        IERC20(collateralToken).transfer(msg.sender, amount);
    }
}

interface IERC20 {
    function transferFrom(address, address, uint256) external returns (bool);
    function transfer(address, uint256) external returns (bool);
}
