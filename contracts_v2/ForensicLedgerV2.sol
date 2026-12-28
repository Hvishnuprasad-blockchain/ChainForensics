// SPDX-License-Identifier: MIT
pragma solidity 0.8.19;

/// @notice Anchors ordered forensic commitments and verifies native Merkle proofs.
contract ForensicLedgerV2 {
    struct DigestRef {
        uint8 algoId;
        bytes32 hi;
        bytes32 lo;
    }

    struct Batch {
        uint64 number;
        uint64 leafCount;
        uint64 lastEvent;
    }

    error InvalidRoleAddresses();
    error AdminRequired();
    error GuardianRequired();
    error WriterRequired();
    error InvalidWriter();
    error WriterStatusUnchanged();
    error LedgerPaused();
    error LedgerNotPaused();
    error UnknownAlgorithm(uint8 algoId);
    error AlgorithmMismatch(uint8 expected, uint8 actual);
    error InvalidDigestLayout(uint8 algoId);
    error StaleEventHead();
    error StaleBatchHead();
    error DuplicateEvent();
    error DuplicateBatchRoot();
    error InvalidBatchSize(uint64 requested, uint64 available);
    error EventSequenceLimit();
    error BatchSequenceLimit();
    error UnsupportedProofAlgorithm(uint8 algoId);
    error UnanchoredRoot();
    error LeafTooLarge();
    error InvalidProofIndex();
    error InvalidProofLength();

    event LedgerConfigured(address indexed admin, address indexed guardian, uint8 eventAlgoId, uint8 batchAlgoId);
    event WriterStatusChanged(address indexed writer, bool enabled);
    event Paused(address indexed guardian);
    event Unpaused(address indexed admin);
    event EventAnchored(uint64 indexed position, address indexed writer, DigestRef digest, DigestRef previous);
    event BatchRootAnchored(
        uint64 indexed batchNumber,
        address indexed writer,
        uint64 firstEvent,
        uint64 lastEvent,
        uint64 leafCount,
        DigestRef root,
        DigestRef previous
    );

    uint8 private constant SHA512 = 1;
    uint8 private constant SHA256 = 2;
    uint8 private constant KECCAK256 = 4;
    uint8 private constant SHA512_256 = 5;
    uint64 private constant MAX_EVENT_POSITION = uint64(type(int64).max);
    uint256 private constant MAX_LEAF_BYTES = 1_048_576;
    bytes32 private constant DIGEST_DOMAIN = bytes32("ChainForensicsV2.digest");

    address public immutable admin;
    address public immutable guardian;
    uint8 public immutable eventAlgoId;
    uint8 public immutable batchAlgoId;

    bytes32 private eventHi;
    bytes32 private eventLo;
    bytes32 private batchHi;
    bytes32 private batchLo;
    uint64 private eventPosition;
    uint64 private batchNumber;
    uint64 private lastBatchedEvent;
    bool public paused;
    mapping(address => bool) public isWriter;
    mapping(bytes32 => bool) private seenEvents;
    mapping(bytes32 => Batch) private batches;

    constructor(address admin_, address guardian_, uint8 eventAlgoId_, uint8 batchAlgoId_) {
        if (admin_ == address(0) || guardian_ == address(0) || admin_ == guardian_) {
            revert InvalidRoleAddresses();
        }
        _checkAlgorithm(eventAlgoId_);
        _checkAlgorithm(batchAlgoId_);
        admin = admin_;
        guardian = guardian_;
        eventAlgoId = eventAlgoId_;
        batchAlgoId = batchAlgoId_;
        emit LedgerConfigured(admin_, guardian_, eventAlgoId_, batchAlgoId_);
    }

    modifier onlyActiveWriter() {
        if (!isWriter[msg.sender]) revert WriterRequired();
        if (paused) revert LedgerPaused();
        _;
    }

    function setWriter(address writer, bool enabled) external {
        if (msg.sender != admin) revert AdminRequired();
        if (writer == address(0) || writer == admin || writer == guardian) revert InvalidWriter();
        if (isWriter[writer] == enabled) revert WriterStatusUnchanged();
        isWriter[writer] = enabled;
        emit WriterStatusChanged(writer, enabled);
    }

    function pause() external {
        if (msg.sender != guardian) revert GuardianRequired();
        if (paused) revert LedgerPaused();
        paused = true;
        emit Paused(msg.sender);
    }

    function unpause() external {
        if (msg.sender != admin) revert AdminRequired();
        if (!paused) revert LedgerNotPaused();
        paused = false;
        emit Unpaused(msg.sender);
    }

    function eventHead() public view returns (DigestRef memory digest, uint64 position) {
        position = eventPosition;
        digest = DigestRef(position == 0 ? 0 : eventAlgoId, eventHi, eventLo);
    }

    function batchHead() public view returns (DigestRef memory root, uint64 number, uint64 lastEvent) {
        number = batchNumber;
        lastEvent = lastBatchedEvent;
        root = DigestRef(number == 0 ? 0 : batchAlgoId, batchHi, batchLo);
    }

    function anchorEvent(bytes32 digestHi, bytes32 digestLo, DigestRef calldata prevHash, uint8 algoId)
        external
        onlyActiveWriter
    {
        DigestRef memory digest = DigestRef(algoId, digestHi, digestLo);
        _checkNewDigest(digest, eventAlgoId);
        _checkPrevious(prevHash);
        (DigestRef memory current, uint64 position) = eventHead();
        if (!_equal(prevHash, current)) revert StaleEventHead();
        bytes32 key = _key(digest);
        if (seenEvents[key]) revert DuplicateEvent();
        if (position == MAX_EVENT_POSITION) revert EventSequenceLimit();
        position += 1;

        seenEvents[key] = true;
        eventHi = digestHi;
        eventLo = digestLo;
        eventPosition = position;
        emit EventAnchored(position, msg.sender, digest, prevHash);
    }

    function anchorBatchRoot(bytes32 rootHi, bytes32 rootLo, uint64 leafCount, uint8 algoId, DigestRef calldata prevRoot)
        external
        onlyActiveWriter
    {
        DigestRef memory root = DigestRef(algoId, rootHi, rootLo);
        _checkNewDigest(root, batchAlgoId);
        _checkPrevious(prevRoot);
        (DigestRef memory current, uint64 number, uint64 covered) = batchHead();
        if (!_equal(prevRoot, current)) revert StaleBatchHead();
        bytes32 key = _key(root);
        if (batches[key].leafCount != 0) revert DuplicateBatchRoot();
        uint64 available = eventPosition - covered;
        if (leafCount == 0 || leafCount > available) revert InvalidBatchSize(leafCount, available);
        if (number == type(uint64).max) revert BatchSequenceLimit();
        number += 1;
        uint64 last = covered + leafCount;

        batches[key] = Batch(number, leafCount, last);
        batchHi = rootHi;
        batchLo = rootLo;
        batchNumber = number;
        lastBatchedEvent = last;
        emit BatchRootAnchored(number, msg.sender, covered + 1, last, leafCount, root, prevRoot);
    }

    function verifyProof(bytes calldata canonicalLeaf, DigestRef calldata root, uint64 index, bytes32[] calldata siblings)
        external
        view
        returns (bool)
    {
        uint8 algoId = root.algoId;
        _checkAlgorithm(algoId);
        if (algoId != SHA256 && algoId != KECCAK256) revert UnsupportedProofAlgorithm(algoId);
        _checkLayout(root);
        uint64 leafCount = batches[_key(root)].leafCount;
        if (leafCount == 0) revert UnanchoredRoot();
        if (index >= leafCount) revert InvalidProofIndex();
        if (canonicalLeaf.length > MAX_LEAF_BYTES) revert LeafTooLarge();
        if (siblings.length > 64) revert InvalidProofLength();

        bytes32 current = _hash(0, algoId, canonicalLeaf);
        uint256 cursor;
        uint256 position = index;
        uint256 width = leafCount;
        while (width > 1) {
            if (position % 2 == 1 || position + 1 < width) {
                if (cursor == siblings.length) revert InvalidProofLength();
                bytes32 sibling = siblings[cursor++];
                current = position % 2 == 1
                    ? _hash(1, algoId, abi.encodePacked(sibling, current))
                    : _hash(1, algoId, abi.encodePacked(current, sibling));
            }
            position /= 2;
            width = (width + 1) / 2;
        }
        if (cursor != siblings.length) revert InvalidProofLength();
        return _hash(2, algoId, abi.encodePacked(leafCount, current)) == root.hi;
    }

    function _hash(uint8 tag, uint8 algoId, bytes memory payload) private pure returns (bytes32) {
        bytes memory framed = abi.encodePacked(tag, bytes4(0x43465632), uint8(1), algoId, uint64(payload.length), payload);
        return algoId == SHA256 ? sha256(framed) : keccak256(framed);
    }

    function _checkAlgorithm(uint8 algoId) private pure {
        if (algoId < SHA512 || algoId > SHA512_256) revert UnknownAlgorithm(algoId);
    }

    function _checkLayout(DigestRef memory digest) private pure {
        if (digest.algoId != SHA512 && digest.lo != 0) revert InvalidDigestLayout(digest.algoId);
        if (digest.algoId == 0 && digest.hi != 0) revert InvalidDigestLayout(0);
    }

    function _checkNewDigest(DigestRef memory digest, uint8 expected) private pure {
        _checkAlgorithm(digest.algoId);
        _checkLayout(digest);
        if (digest.algoId != expected) revert AlgorithmMismatch(expected, digest.algoId);
    }

    function _checkPrevious(DigestRef memory digest) private pure {
        if (digest.algoId != 0) _checkAlgorithm(digest.algoId);
        _checkLayout(digest);
    }

    function _equal(DigestRef memory a, DigestRef memory b) private pure returns (bool) {
        return a.algoId == b.algoId && a.hi == b.hi && a.lo == b.lo;
    }

    function _key(DigestRef memory digest) private pure returns (bytes32) {
        return keccak256(abi.encode(DIGEST_DOMAIN, digest.algoId, digest.hi, digest.lo));
    }
}
