// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: SafeVesting — linear token vesting with no timestamp manipulation risk
contract SafeVesting_084 {
    address public immutable token;
    address public immutable beneficiary;
    uint256 public immutable startTime;
    uint256 public immutable cliffDuration;
    uint256 public immutable vestingDuration;
    uint256 public totalAllocated;
    uint256 public released;

    constructor(address _token, address _beneficiary, uint256 _cliffDuration, uint256 _vestingDuration) {
        require(_token != address(0), "zero token");
        require(_beneficiary != address(0), "zero beneficiary");
        require(_vestingDuration > 0, "zero duration");
        token = _token;
        beneficiary = _beneficiary;
        startTime = block.timestamp;
        cliffDuration = _cliffDuration;
        vestingDuration = _vestingDuration;
    }

    function allocate(uint256 amount) external {
        require(msg.sender == beneficiary, "not beneficiary");
        IERC20(token).transferFrom(msg.sender, address(this), amount);
        totalAllocated += amount;
    }

    function release() external {
        uint256 vested = _vestedAmount();
        uint256 unreleased = vested - released;
        require(unreleased > 0, "nothing to release");
        released += unreleased;
        IERC20(token).transfer(beneficiary, unreleased);
    }

    function _vestedAmount() internal view returns (uint256) {
        if (block.timestamp < startTime + cliffDuration) {
            return 0;
        }
        if (block.timestamp >= startTime + vestingDuration) {
            return totalAllocated;
        }
        return (totalAllocated * (block.timestamp - startTime)) / vestingDuration;
    }

    function vestedAmount() external view returns (uint256) {
        return _vestedAmount();
    }
}

interface IERC20 {
    function transfer(address, uint256) external returns (bool);
    function transferFrom(address, address, uint256) external returns (bool);
}
