// SPDX-License-Identifier: MIT
pragma solidity ^0.8.10;
// Archetype: TimeLock - standard timelock with role-based access

contract TimeLock_111 {
    uint256 public delay;
    address public admin;
    mapping(bytes32 => bool) public executed;
    constructor(uint256 _d) { delay = _d; admin = msg.sender; }
    modifier onlyAdmin() { require(msg.sender == admin); _; }
    function setDelay(uint256 _d) external onlyAdmin {
        require(_d >= 1 days && _d <= 30 days);
        delay = _d;
    }
    function schedule(address t, uint256 v, bytes calldata d, uint256 eta)
        external onlyAdmin returns (bytes32 id)
    {
        require(eta >= block.timestamp + delay);
        id = keccak256(abi.encode(t, v, d, eta));
        require(!executed[id]);
    }
    function execute(address t, uint256 v, bytes calldata d, uint256 eta) external payable {
        bytes32 id = keccak256(abi.encode(t, v, d, eta));
        require(block.timestamp >= eta && !executed[id]);
        executed[id] = true;
        (bool ok,) = t.call{value: v}(d);
        require(ok);
    }
}