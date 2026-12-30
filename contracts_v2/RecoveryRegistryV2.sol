// SPDX-License-Identifier: MIT
pragma solidity 0.8.19;

import {ForensicLedgerV2} from "./ForensicLedgerV2.sol";

/// @notice Append-only recovery commitments from authorized application writers.
/// @dev Verification of the underlying off-chain recovery is the writer's responsibility.
contract RecoveryRegistryV2 {
    error InvalidConfiguration();
    error AdminRequired();
    error GuardianRequired();
    error WriterRequired();
    error InvalidWriter();
    error WriterStatusUnchanged();
    error RegistryPaused();
    error RegistryNotPaused();
    error InvalidDigest();
    error RecoveryAlreadyConfirmed();

    event RegistryConfigured(address indexed ledger, address indexed admin, address indexed guardian,
                             uint8 identityAlgoId, uint8 evidenceAlgoId);
    event WriterStatusChanged(address indexed writer, bool enabled);
    event Paused(address indexed guardian);
    event Unpaused(address indexed admin);
    event RecoveryConfirmed(bytes32 indexed recoveryIdHi, address indexed writer,
                            ForensicLedgerV2.DigestRef recoveryId, ForensicLedgerV2.DigestRef evidence);

    ForensicLedgerV2 public immutable ledger;
    address public immutable admin;
    address public immutable guardian;
    uint8 public immutable identityAlgoId;
    uint8 public immutable evidenceAlgoId;
    bool public paused;
    mapping(address => bool) public isWriter;

    // The identity algorithm is immutable. Both digest words participate in the key.
    mapping(bytes32 => mapping(bytes32 => ForensicLedgerV2.DigestRef)) private confirmations;

    constructor(ForensicLedgerV2 ledger_, address admin_, address guardian_, uint8 identityAlgo, uint8 evidenceAlgo) {
        if (address(ledger_).code.length == 0 || admin_ == address(0) || guardian_ == address(0) || admin_ == guardian_
            || !_supported(identityAlgo) || !_supported(evidenceAlgo) || !_supported(ledger_.eventAlgoId())) {
            revert InvalidConfiguration();
        }
        ledger = ledger_;
        admin = admin_;
        guardian = guardian_;
        identityAlgoId = identityAlgo;
        evidenceAlgoId = evidenceAlgo;
        emit RegistryConfigured(address(ledger_), admin_, guardian_, identityAlgo, evidenceAlgo);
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
        if (paused) revert RegistryPaused();
        paused = true;
        emit Paused(msg.sender);
    }

    function unpause() external {
        if (msg.sender != admin) revert AdminRequired();
        if (!paused) revert RegistryNotPaused();
        paused = false;
        emit Unpaused(msg.sender);
    }

    function confirmRecovery(ForensicLedgerV2.DigestRef calldata recoveryId,
                             ForensicLedgerV2.DigestRef calldata evidence) external {
        if (!isWriter[msg.sender]) revert WriterRequired();
        if (paused) revert RegistryPaused();
        _check(recoveryId, identityAlgoId);
        _check(evidence, evidenceAlgoId);
        if (confirmations[recoveryId.hi][recoveryId.lo].algoId != 0) revert RecoveryAlreadyConfirmed();
        confirmations[recoveryId.hi][recoveryId.lo] = evidence;
        emit RecoveryConfirmed(recoveryId.hi, msg.sender, recoveryId, evidence);
    }

    function recoveryConfirmation(ForensicLedgerV2.DigestRef calldata recoveryId)
        external view returns (ForensicLedgerV2.DigestRef memory)
    {
        _check(recoveryId, identityAlgoId);
        return confirmations[recoveryId.hi][recoveryId.lo];
    }

    function _supported(uint8 algorithm) private pure returns (bool) {
        return algorithm >= 1 && algorithm <= 5;
    }

    function _check(ForensicLedgerV2.DigestRef calldata digest, uint8 expected) private pure {
        if (digest.algoId != expected || (digest.hi == bytes32(0) && digest.lo == bytes32(0))
            || (expected != 1 && digest.lo != bytes32(0))) revert InvalidDigest();
    }
}
