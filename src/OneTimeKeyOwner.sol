// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title The part of the Safe interface that `OneTimeKeyOwner` uses
/// @author Matter Labs
/// @custom:security-contact security@matterlabs.dev
/// @dev Matches Safe 1.3.0 and later.
interface ISafe {
    /// @notice Marks `hashToApprove` as approved by the caller, which must be an owner of the Safe.
    /// @param hashToApprove The Safe transaction or message hash to approve.
    function approveHash(bytes32 hashToApprove) external;

    /// @notice Returns the EIP-712 domain separator of the Safe.
    function domainSeparator() external view returns (bytes32);
}

/// @title OneTimeKeyOwner
/// @author Matter Labs
/// @custom:security-contact security@matterlabs.dev
/// @notice A Safe owner that approves each hash with a new key from a pool, and burns the key.
/// @dev The pool is the Merkle root of one signer's key addresses, built like OpenZeppelin's
/// `StandardMerkleTree.of(keys.map(k => [k]), ["address"])`. A pool key signs a Safe transaction or message off-chain,
/// as EIP-712 typed data, and anyone submits the signature to `approve`. It burns the key and approves the hash on the
/// Safe. The Safe then accepts this owner's approved-hash signature (`v = 1`), so the approvals and the Safe call can
/// go in one transaction.
/// @dev The contract has no `isValidSignature` and no fallback function, so its approvals exist only on-chain, where
/// keys burn.
contract OneTimeKeyOwner {
    /// @notice The Safe this contract is an owner of.
    ISafe public immutable SAFE;

    /// @notice The Merkle root of the pool of keys.
    bytes32 public immutable KEYS_ROOT;

    /// @notice Whether a key of the pool was used.
    mapping(address key => bool) public isKeyUsed;

    /// @notice Emitted when `key` is burned to approve `hash` on the Safe.
    event KeyUsed(address indexed key, bytes32 indexed hash);

    /// @param safe The Safe this contract will be an owner of.
    /// @param keysRoot The Merkle root of the pool of keys.
    constructor(ISafe safe, bytes32 keysRoot) {
        SAFE = safe;
        KEYS_ROOT = keysRoot;
    }

    /// @notice Approves on the Safe the EIP-712 hash of `structHash`, signed by an unused key of the pool, and burns
    /// the key.
    /// @param structHash The EIP-712 struct hash of a `SafeTx`, or of a `SafeMessage` for EIP-1271. The key signs the
    /// full hash, the same one Safe{Wallet} shows.
    /// @param signature The key's 65-byte signature of the hash, packed as `abi.encodePacked(r, s, v)`.
    /// @param proof The Merkle proof of the key's leaf in the pool.
    /// @dev The hash is computed here and never taken from the caller. Anyone who knows a key's public key can make
    /// signatures that recover to it for hashes they can't choose, and could burn the key with them if a hash were
    /// accepted as given.
    /// @dev The function has no access control: anyone can submit a signature.
    function approve(bytes32 structHash, bytes calldata signature, bytes32[] calldata proof) external {
        bytes32 hash = keccak256(abi.encodePacked(bytes2(0x1901), SAFE.domainSeparator(), structHash));
        require(signature.length == 65, "Invalid signature");
        address key = ecrecover(hash, uint8(signature[64]), bytes32(signature[:32]), bytes32(signature[32:64]));
        require(key != address(0), "Invalid signature");
        require(!isKeyUsed[key], "Key already used");
        bytes32 node = keccak256(bytes.concat(keccak256(abi.encode(key))));
        for (uint256 i = 0; i < proof.length; ++i) {
            node = node < proof[i] ? keccak256(abi.encode(node, proof[i])) : keccak256(abi.encode(proof[i], node));
        }
        require(node == KEYS_ROOT, "Key not in pool");
        isKeyUsed[key] = true;
        emit KeyUsed(key, hash);
        SAFE.approveHash(hash);
    }
}
