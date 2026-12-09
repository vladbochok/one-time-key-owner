// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @author Matter Labs
/// @custom:security-contact security@matterlabs.dev
/// @notice The part of the Safe 1.3.0+ interface that `OneTimeKeyOwner` uses.
interface ISafe {
    function approveHash(bytes32 hashToApprove) external;
    function domainSeparator() external view returns (bytes32);
}

/// @author Matter Labs
/// @custom:security-contact security@matterlabs.dev
/// @notice A Safe owner that approves each hash with a new key from a pool and burns the key.
/// @dev Pool root: OpenZeppelin's `StandardMerkleTree.of(keys.map(k => [k]), ["address"])`.
/// @dev No `isValidSignature`: approvals exist only on-chain, where keys burn.
contract OneTimeKeyOwner {
    /// @notice The Safe this contract is an owner of.
    ISafe public immutable SAFE;

    /// @notice The Merkle root of the key pool.
    bytes32 public immutable KEYS_ROOT;

    /// @notice Whether a key was used.
    mapping(address key => bool) public isKeyUsed;

    /// @notice Emitted when `key` is burned to approve `hash`.
    event KeyUsed(address indexed key, bytes32 indexed hash);

    constructor(ISafe safe, bytes32 keysRoot) {
        SAFE = safe;
        KEYS_ROOT = keysRoot;
    }

    /// @notice Approves the Safe's EIP-712 hash of `structHash` with an unused pool key, and burns the key.
    /// @param structHash The struct hash of a `SafeTx` or `SafeMessage`.
    /// @param signature The key's signature, `abi.encodePacked(r, s, v)`.
    /// @param proof The key's Merkle proof.
    /// @dev The hash is computed here: a caller-given hash would let forged signatures burn keys.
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
