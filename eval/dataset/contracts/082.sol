// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: SafeMultisig — simple 2-of-3 multisig wallet
contract SafeMultisig_082 {
    address[] public owners;
    mapping(address => bool) public isOwner;
    uint256 public required;

    struct Transaction {
        address to;
        uint256 value;
        bytes data;
        bool executed;
        uint256 confirmations;
    }
    Transaction[] public transactions;
    mapping(uint256 => mapping(address => bool)) public confirmed;

    event Deposit(address indexed sender, uint256 value);
    event Submit(uint256 indexed txIndex);
    event Confirm(address indexed owner, uint256 indexed txIndex);
    event Execute(uint256 indexed txIndex);
    event Revoke(address indexed owner, uint256 indexed txIndex);

    modifier onlyOwner() {
        require(isOwner[msg.sender], "not owner");
        _;
    }
    modifier txExists(uint256 txIndex) {
        require(txIndex < transactions.length, "tx does not exist");
        _;
    }
    modifier notExecuted(uint256 txIndex) {
        require(!transactions[txIndex].executed, "tx already executed");
        _;
    }

    constructor(address[] memory _owners, uint256 _required) {
        require(_owners.length >= 3, "need at least 3 owners");
        require(_required >= 2 && _required <= _owners.length, "invalid required");
        for (uint256 i = 0; i < _owners.length; i++) {
            require(_owners[i] != address(0), "zero address owner");
            require(!isOwner[_owners[i]], "duplicate owner");
            isOwner[_owners[i]] = true;
            owners.push(_owners[i]);
        }
        required = _required;
    }

    receive() external payable {
        emit Deposit(msg.sender, msg.value);
    }

    function submit(address to, uint256 value, bytes calldata data) external onlyOwner returns (uint256) {
        transactions.push(Transaction({
            to: to,
            value: value,
            data: data,
            executed: false,
            confirmations: 0
        }));
        emit Submit(transactions.length - 1);
        return transactions.length - 1;
    }

    function confirm(uint256 txIndex) external onlyOwner txExists(txIndex) notExecuted(txIndex) {
        require(!confirmed[txIndex][msg.sender], "already confirmed");
        confirmed[txIndex][msg.sender] = true;
        transactions[txIndex].confirmations += 1;
        emit Confirm(msg.sender, txIndex);
        if (transactions[txIndex].confirmations >= required) {
            _execute(txIndex);
        }
    }

    function revoke(uint256 txIndex) external onlyOwner txExists(txIndex) notExecuted(txIndex) {
        require(confirmed[txIndex][msg.sender], "not confirmed");
        confirmed[txIndex][msg.sender] = false;
        transactions[txIndex].confirmations -= 1;
        emit Revoke(msg.sender, txIndex);
    }

    function _execute(uint256 txIndex) internal {
        Transaction storage t = transactions[txIndex];
        t.executed = true;
        (bool success,) = t.to.call{value: t.value}(t.data);
        require(success, "tx failed");
        emit Execute(txIndex);
    }
}
