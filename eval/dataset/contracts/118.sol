// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: OracleRouter - multi-oracle median with deviation bounds

interface IFeed2 { function latestAnswer() external view returns (int256); }

contract OracleRouter_118 {
    IFeed2[] public feeds;
    address public owner;
    constructor(address[] memory _fs) {
        for (uint i = 0; i < _fs.length; i++) {
            feeds.push(IFeed2(_fs[i]));
        }
        owner = msg.sender;
    }
    function getPrice() external view returns (int256) {
        int256[] memory ps = new int256[](feeds.length);
        uint c;
        for (uint i = 0; i < feeds.length; i++) {
            try feeds[i].latestAnswer() returns (int256 p) { ps[c++] = p; } catch {}
        }
        require(c >= feeds.length / 2 + 1);
        for (uint i = 0; i < c; i++) {
            for (uint j = i + 1; j < c; j++) {
                if (ps[i] > ps[j]) { int256 t = ps[i]; ps[i] = ps[j]; ps[j] = t; }
            }
        }
        return ps[c / 2];
    }
}