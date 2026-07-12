// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
// Archetype: NFTMarket — vulnerable reentrancy in buy
contract NFTMarket_reentrancy_02_044 {
    address public immutable owner;
    uint256 public nextListingId = 1;
    struct Listing { address seller; address nftContract; uint256 tokenId; uint256 price; bool active; }
    mapping(uint256 => Listing) public listings;
    constructor() { owner = msg.sender; }
    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }

    function list(address nftContract, uint256 tokenId, uint256 price) external returns (uint256) {
        require(price > 0, "zero price");
        IERC721(nftContract).transferFrom(msg.sender, address(this), tokenId);
        uint256 listingId = nextListingId++;
        listings[listingId] = Listing(msg.sender, nftContract, tokenId, price, true);
        return listingId;
    }

    function buy(uint256 listingId) external payable {
        Listing storage l = listings[listingId];
        require(l.active, "not active");
        require(msg.value >= l.price, "insufficient");
        // [VULN]: reentrancy — payment BEFORE state change
        uint256 fee = msg.value / 100;
        payable(owner).transfer(fee);
        payable(l.seller).transfer(msg.value - fee);
        l.active = false;
        IERC721(l.nftContract).transferFrom(address(this), msg.sender, l.tokenId);
    }

    function cancel(uint256 listingId) external {
        Listing storage l = listings[listingId];
        require(l.active, "not active");
        require(msg.sender == l.seller, "not seller");
        l.active = false;
        IERC721(l.nftContract).transferFrom(address(this), l.seller, l.tokenId);
    }
}

interface IERC721 {
    function transferFrom(address, address, uint256) external;
}
