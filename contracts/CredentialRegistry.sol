// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";

contract CredentialRegistry is AccessControl, Pausable {

    // ===== Part 1: Roles =====

    bytes32 public constant ISSUER_ROLE = keccak256("ISSUER_ROLE");

    error InvalidAddress();
    error AlreadyAnIssuer();
    error NotAnIssuer();

    event IssuerAdded(address indexed issuer);
    event IssuerRemoved(address indexed issuer);

    constructor() {
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
    }

    function addIssuer(address issuer)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (issuer == address(0)) revert InvalidAddress();
        if (hasRole(ISSUER_ROLE, issuer)) revert AlreadyAnIssuer();

        _grantRole(ISSUER_ROLE, issuer);
        emit IssuerAdded(issuer);
    }

    function removeIssuer(address issuer)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (!hasRole(ISSUER_ROLE, issuer)) revert NotAnIssuer();

        _revokeRole(ISSUER_ROLE, issuer);
        emit IssuerRemoved(issuer);
    }

    function pause() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _unpause();
    }

    // ===== Part 2: Issuing =====

    enum Status {
        None,
        Active,
        Revoked,
        Expired
    }

    // Packed into one storage slot (31 bytes).
    struct Credential {
        address issuer;
        uint40 issuedAt;
        uint40 expiresAt;
        Status status;
    }

    mapping(bytes32 => Credential) internal _credentials;

    mapping(address => uint256) public issuedCount;

    error ZeroHash();
    error CredentialAlreadyExists(bytes32 credentialHash);
    error InvalidExpiry(uint256 expiresAt);
    error CredentialNotFound(bytes32 credentialHash);

    event CredentialIssued(
        bytes32 indexed credentialHash,
        address indexed issuer,
        uint40 issuedAt,
        uint40 expiresAt
    );

    event CredentialRevoked(
        bytes32 indexed credentialHash,
        address indexed issuer,
        bytes32 reasonHash
    );

    function issueCredential(bytes32 credentialHash, uint40 expiresAt)
        external
        onlyRole(ISSUER_ROLE)
        whenNotPaused
    {
        if (credentialHash == bytes32(0)) revert ZeroHash();

        if (_credentials[credentialHash].status != Status.None) {
            revert CredentialAlreadyExists(credentialHash);
        }

        if (expiresAt != 0 && expiresAt <= block.timestamp) {
            revert InvalidExpiry(expiresAt);
        }

        uint40 nowTs = uint40(block.timestamp);

        _credentials[credentialHash] = Credential({
            issuer: msg.sender,
            issuedAt: nowTs,
            expiresAt: expiresAt,
            status: Status.Active
        });

        unchecked {
            ++issuedCount[msg.sender];
        }

        emit CredentialIssued(
            credentialHash,
            msg.sender,
            nowTs,
            expiresAt
        );
    }

    function getCredential(bytes32 credentialHash)
        external
        view
        returns (Credential memory)
    {
        Credential memory c = _credentials[credentialHash];

        // Status.None is a fixed enum value used to identify an unknown credential.
        // slither-disable-next-line incorrect-equality
        if (c.status == Status.None) {
            revert CredentialNotFound(credentialHash);
        }

        return c;
    }

    // ===== Part 3: Revoke & Verify =====

    error NotOriginalIssuer(bytes32 credentialHash, address caller);
    error CredentialNotActive(bytes32 credentialHash);

    function revokeCredential(bytes32 credentialHash, bytes32 reasonHash)
        external
        onlyRole(ISSUER_ROLE)
        whenNotPaused
    {
        Credential storage c = _credentials[credentialHash];

        if (c.status == Status.None) {
            revert CredentialNotFound(credentialHash);
        }

        if (c.issuer != msg.sender) {
            revert NotOriginalIssuer(credentialHash, msg.sender);
        }

        if (c.status != Status.Active) {
            revert CredentialNotActive(credentialHash);
        }

        c.status = Status.Revoked;

        emit CredentialRevoked(
            credentialHash,
            msg.sender,
            reasonHash
        );
    }

    function verifyCredential(bytes32 credentialHash)
        external
        view
        returns (
            bool isValid,
            Status status,
            address issuer,
            uint40 expiresAt
        )
    {
        Credential memory c = _credentials[credentialHash];

        status = c.status;

        // The enum check is exact; the expiry comparison remains a time range check.
        // slither-disable-next-line incorrect-equality
        if (status == Status.Active && c.expiresAt != 0 && block.timestamp >= c.expiresAt) {
            status = Status.Expired;
        }

        // Only the fixed Active enum state indicates a valid credential.
        // slither-disable-next-line incorrect-equality
        return (status == Status.Active, status, c.issuer, c.expiresAt);
    }
}
