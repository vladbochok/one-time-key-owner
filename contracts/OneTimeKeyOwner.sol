// SPDX-License-Identifier: MIT

pragma solidity 0.8.28;

// 0x30bba1b8
error DomainSeparatorMismatch(bytes32 expected, bytes32 actual);
// 0x8baa579f
error InvalidSignature();
// 0x000d0aed
error KeyAlreadyUsed(address key);
// 0x6cc8aef9
error KeyNotInPool(address key);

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

/// @title OneTimeKeyOwner
/// @author Matter Labs
/// @custom:security-contact security@matterlabs.dev
/// @notice A Safe owner that approves each hash with a new key from a pool, and burns the key.
/// @dev The pool is the Merkle root of OpenZeppelin's `StandardMerkleTree.of(keys.map((key) => [key]), ["address"])`.
/// A pool key signs a Safe transaction or message off-chain, as EIP-712 typed data, and anyone submits the signature to
/// `approve`. It burns the key and approves the hash on the Safe. The Safe then accepts this owner's approved-hash
/// signature (`v = 1`), so the approvals and the Safe call can go in one transaction.
/// @dev The contract has no `isValidSignature` and no fallback function, so its approvals exist only on-chain, where
/// keys burn.
contract OneTimeKeyOwner {
    /// @dev The EIP-712 domain typehash of Safe 1.3.0 and later:
    /// `keccak256("EIP712Domain(uint256 chainId,address verifyingContract)")`.
    bytes32 internal constant SAFE_DOMAIN_TYPEHASH = 0x47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218;

    /// @notice The Safe this contract is an owner of.
    ISafe public immutable SAFE;

    /// @notice The Merkle root of the pool of keys.
    bytes32 public immutable KEYS_ROOT;

    /// @notice Whether a key of the pool was used.
    mapping(address key => bool used) public isKeyUsed;

    /// @notice Emitted when `key` is burned to approve `hash` on the Safe.
    event KeyUsed(address indexed key, bytes32 indexed hash);

    /// @param _safe The Safe this contract will be an owner of.
    /// @param _keysRoot The Merkle root of the pool of keys.
    constructor(ISafe _safe, bytes32 _keysRoot) {
        SAFE = _safe;
        KEYS_ROOT = _keysRoot;

        // The domain separator is computed locally, so make sure the Safe computes it the same way.
        bytes32 expectedDomainSeparator = _domainSeparator();
        bytes32 safeDomainSeparator = _safe.domainSeparator();
        if (safeDomainSeparator != expectedDomainSeparator) {
            revert DomainSeparatorMismatch(expectedDomainSeparator, safeDomainSeparator);
        }
    }

    /// @notice Approves on the Safe the EIP-712 hash of `_structHash`, signed by a key of the pool, and burns the key.
    /// @param _structHash The EIP-712 struct hash of a `SafeTx`, or of a `SafeMessage` for EIP-1271. The key signs the
    /// full hash, the same one Safe{Wallet} shows.
    /// @param _v The `v` value of the key's signature.
    /// @param _r The `r` value of the key's signature.
    /// @param _s The `s` value of the key's signature.
    /// @param _proof The Merkle proof of the key's leaf in the pool.
    /// @dev The hash is computed here and never taken from the caller. Anyone who knows a key's public key can make
    /// signatures that recover to it for hashes they can't choose, and could burn the key with them if a hash were
    /// accepted as given.
    /// @dev The function has no access control: anyone can submit a signature.
    function approve(bytes32 _structHash, uint8 _v, bytes32 _r, bytes32 _s, bytes32[] calldata _proof) external {
        bytes32 hash = keccak256(abi.encodePacked(bytes2(0x1901), _domainSeparator(), _structHash));
        // Malleable signatures are fine: both forms recover the same key, and a key approves only once.
        // forge-lint: disable-next-line(ecrecover)
        address key = ecrecover(hash, _v, _r, _s);
        if (key == address(0)) {
            revert InvalidSignature();
        }

        bytes32 node = keccak256(bytes.concat(keccak256(abi.encode(key))));
        uint256 proofLength = _proof.length;
        for (uint256 i = 0; i < proofLength; ++i) {
            bytes32 sibling = _proof[i];
            node = node < sibling ? keccak256(abi.encode(node, sibling)) : keccak256(abi.encode(sibling, node));
        }
        if (node != KEYS_ROOT) {
            revert KeyNotInPool(key);
        }
        if (isKeyUsed[key]) {
            revert KeyAlreadyUsed(key);
        }
        isKeyUsed[key] = true;

        emit KeyUsed(key, hash);
        SAFE.approveHash(hash);
    }

    /// @notice Returns the EIP-712 domain separator of `SAFE`.
    function _domainSeparator() internal view returns (bytes32) {
        return keccak256(abi.encode(SAFE_DOMAIN_TYPEHASH, block.chainid, SAFE));
    }
}
