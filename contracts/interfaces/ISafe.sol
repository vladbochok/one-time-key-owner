// SPDX-License-Identifier: MIT

pragma solidity 0.8.28;

/// @title The part of the Safe interface that `OneTimeKeyOwner` uses
/// @author Matter Labs
/// @custom:security-contact security@matterlabs.dev
/// @dev Matches Safe 1.3.0 and later.
interface ISafe {
    /// @notice Marks `_hashToApprove` as approved by the caller, which must be an owner of the Safe.
    /// @param _hashToApprove The Safe transaction or message hash to approve.
    function approveHash(bytes32 _hashToApprove) external;

    /// @notice Returns the EIP-712 domain separator of the Safe.
    function domainSeparator() external view returns (bytes32);
}
