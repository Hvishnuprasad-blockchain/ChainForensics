// SPDX-License-Identifier: MIT
pragma solidity 0.8.19;

/// @notice Disposable qualification fixture for NFT operator revocations.
contract V9NFTOperatorFixture {
    mapping(address => mapping(address => bool)) public isApprovedForAll;

    event ApprovalForAll(address indexed owner, address indexed operator, bool approved);

    function setApprovalForAll(address operator, bool approved) external {
        isApprovedForAll[msg.sender][operator] = approved;
        emit ApprovalForAll(msg.sender, operator, approved);
    }
}

/// @notice Disposable qualification fixture for token-specific ERC-721 approvals.
contract V9NFTFixture is V9NFTOperatorFixture {
    error Unauthorized();
    error UnknownToken();

    address private immutable fixtureOwner;
    mapping(uint256 => address) private approvals;

    event Approval(address indexed owner, address indexed approved, uint256 indexed tokenId);

    constructor() {
        fixtureOwner = msg.sender;
    }

    function ownerOf(uint256 tokenId) public view returns (address) {
        if (tokenId != 7 && tokenId != 8) revert UnknownToken();
        return fixtureOwner;
    }

    function getApproved(uint256 tokenId) external view returns (address) {
        ownerOf(tokenId);
        return approvals[tokenId];
    }

    function approve(address operator, uint256 tokenId) external {
        address owner = ownerOf(tokenId);
        if (msg.sender != owner && !isApprovedForAll[owner][msg.sender]) revert Unauthorized();
        approvals[tokenId] = operator;
        emit Approval(owner, operator, tokenId);
    }
}
