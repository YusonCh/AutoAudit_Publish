// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: LendingPool — vulnerable stale price
contract LendingPool_oracle_staleness_01_014 {
    address public immutable collateralToken;
    address public immutable loanToken;
    address public priceFeed;
    uint256 public constant COLLATERAL_RATIO = 150;
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }

    struct Loan { uint256 collateral; uint256 debt; }
    mapping(address => Loan) public loans;

    constructor(address _collateral, address _loanToken, address _priceFeed) {
        collateralToken = _collateral;
        loanToken = _loanToken;
        priceFeed = _priceFeed;
        owner = msg.sender;
    }

    // [VULN]: no staleness check on oracle price
    function getCollateralPrice() public view returns (uint256) {
        (, int256 price, , , ) = IAggregatorV3(priceFeed).latestRoundData();
        require(price > 0, "bad price");
        return uint256(price);
    }

    function deposit(uint256 collateralAmount) external {
        IERC20(collateralToken).transferFrom(msg.sender, address(this), collateralAmount);
        loans[msg.sender].collateral += collateralAmount;
    }

    function borrow(uint256 amount) external {
        Loan storage loan = loans[msg.sender];
        uint256 collateralValue = (loan.collateral * getCollateralPrice()) / 1e8;
        uint256 maxBorrow = (collateralValue * 100) / COLLATERAL_RATIO;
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

    function liquidate(address borrower) external {
        Loan storage loan = loans[borrower];
        uint256 collateralValue = (loan.collateral * getCollateralPrice()) / 1e8;
        require(collateralValue * 100 < loan.debt * COLLATERAL_RATIO, "healthy");
        IERC20(loanToken).transferFrom(msg.sender, address(this), loan.debt);
        IERC20(collateralToken).transfer(msg.sender, loan.collateral);
        loan.collateral = 0;
        loan.debt = 0;
    }
}

interface IERC20 {
    function transferFrom(address, address, uint256) external returns (bool);
    function transfer(address, uint256) external returns (bool);
}

interface IAggregatorV3 {
    function latestRoundData() external view returns (
        uint80 roundId, int256 answer, uint256 startedAt,
        uint256 updatedAt, uint80 answeredInRound
    );
}
