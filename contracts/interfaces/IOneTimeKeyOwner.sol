// SPDX-License-Identifier: MIT

pragma solidity 0.8.28;

/// @title OneTimeKeyOwner contract interface
/// @author Matter Labs
/// @custom:security-contact security@matterlabs.dev
interface IOneTimeKeyOwner {
    /// @notice Emitted when key `index` of the pool is burned to approve `hash` on the Safe.
    event KeyUsed(uint256 indexed index, bytes32 indexed hash);

    /// @notice Approves on the Safe the EIP-712 hash of `_structHash`, signed by key `_index` of the pool, and burns
    /// the key.
    /// @param _structHash The EIP-712 struct hash of a `SafeTx`, or of a `SafeMessage` for EIP-1271. The key signs the
    /// full hash, the same one Safe{Wallet} shows.
    /// @param _index The position of the key in the pool.
    /// @param _v The `v` value of the key's signature.
    /// @param _r The `r` value of the key's signature.
    /// @param _s The `s` value of the key's signature.
    /// @param _proof The Merkle proof of the key's leaf in the pool.
    /// @dev The hash is computed by the contract and never taken from the caller. Anyone who knows a key's public key
    /// can make signatures that recover to it for hashes they can't choose, and could burn the key with them if a hash
    /// were accepted as given.
    /// @dev The function has no access control: anyone can submit a signature.
    function approve(
        bytes32 _structHash,
        uint256 _index,
        uint8 _v,
        bytes32 _r,
        bytes32 _s,
        bytes32[] calldata _proof
    ) external;

    /// @notice Returns whether key `_index` of the pool was used.
    /// @param _index The position of the key in the pool.
    function isKeyUsed(uint256 _index) external view returns (bool);
}
