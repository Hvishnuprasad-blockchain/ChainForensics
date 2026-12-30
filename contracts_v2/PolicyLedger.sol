// SPDX-License-Identifier: MIT
pragma solidity 0.8.19;

/// @notice Ordered commitments to a single enrolled policy journal.
contract PolicyLedger {
    struct DigestRef {
        uint8 algoId;
        bytes32 hi;
        bytes32 lo;
    }

    error InvalidEnrollment();
    error Unauthorized();
    error InvalidDigest();
    error UnexpectedHead();
    error DuplicateIdentity();

    address public immutable admin;
    address public immutable writer;
    uint8 public immutable algorithm;
    uint64 public position;
    DigestRef public head;
    mapping(bytes32 => mapping(bytes32 => bool)) public recorded;

    event LedgerEnrolled(address indexed admin, address indexed writer, uint8 algorithm);
    event DecisionAnchored(
        uint64 indexed position,
        address indexed writer,
        DigestRef identity,
        DigestRef previous,
        DigestRef evidence
    );

    constructor(address admin_, address writer_, uint8 algorithm_) {
        if (admin_ == address(0) || writer_ == address(0) || admin_ == writer_ || algorithm_ < 1 || algorithm_ > 5) {
            revert InvalidEnrollment();
        }
        admin = admin_;
        writer = writer_;
        algorithm = algorithm_;
        emit LedgerEnrolled(admin_, writer_, algorithm_);
    }

    function anchor(uint64 next, DigestRef calldata identity, DigestRef calldata previous, DigestRef calldata evidence)
        external
    {
        if (msg.sender != writer) revert Unauthorized();
        _check(identity);
        _check(evidence);
        if (position >= uint64(type(int64).max) || next != position + 1 ||
            previous.algoId != head.algoId || previous.hi != head.hi || previous.lo != head.lo) {
            revert UnexpectedHead();
        }
        if (recorded[identity.hi][identity.lo]) revert DuplicateIdentity();
        recorded[identity.hi][identity.lo] = true;
        position = next;
        head = evidence;
        emit DecisionAnchored(next, msg.sender, identity, previous, evidence);
    }

    function _check(DigestRef calldata value) private view {
        if (value.algoId != algorithm || (algorithm != 1 && value.lo != bytes32(0))) revert InvalidDigest();
    }
}
