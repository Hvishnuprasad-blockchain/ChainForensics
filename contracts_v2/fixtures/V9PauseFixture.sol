// SPDX-License-Identifier: MIT
pragma solidity 0.8.19;

/// @notice Disposable qualification fixture for enrolled pause-only authority.
contract V9PauseFixture {
    error Unauthorized();
    error InvalidEnrollment();
    error InvalidState();

    address public immutable admin;
    address public immutable guardian;
    bool public paused;

    event PauseChanged(address indexed actor, bool paused);

    constructor(address admin_, address guardian_) {
        if (admin_ == address(0) || guardian_ == address(0) || admin_ == guardian_) revert InvalidEnrollment();
        admin = admin_;
        guardian = guardian_;
    }

    function pause() external {
        if (msg.sender != guardian) revert Unauthorized();
        if (paused) revert InvalidState();
        paused = true;
        emit PauseChanged(msg.sender, true);
    }

    function unpause() external {
        if (msg.sender != admin) revert Unauthorized();
        if (!paused) revert InvalidState();
        paused = false;
        emit PauseChanged(msg.sender, false);
    }
}

/// @notice Disposable allowance setup for read-only wallet authority qualification.
contract V9AllowanceFixture {
    mapping(address => mapping(address => uint256)) public allowance;

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }
}
