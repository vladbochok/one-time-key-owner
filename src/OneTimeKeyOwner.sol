// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ISafe {
    function approveHash(bytes32 hashToApprove) external;
    function domainSeparator() external view returns (bytes32);
}

/**
 * @title OneTimeKeyOwner - A Safe owner that approves each hash with a new key, and burns the key.
 * @notice Holds the Merkle root of one signer's pool of key addresses, built like OpenZeppelin's
 *         `StandardMerkleTree.of(keys.map(k => [k]), ["address"])`. A pool key signs a Safe transaction or message off-chain,
 *         as EIP-712 typed data; anyone submits it to {approve}, which burns the key and approves the hash on the Safe. The
 *         Safe then accepts this owner's approved-hash signature (`v = 1`), so approvals and the Safe call can go in one
 *         transaction.
 * @dev No `isValidSignature` and no fallback function, so this owner's approvals exist only on-chain, where keys burn.
 */
contract OneTimeKeyOwner {
    ISafe public immutable SAFE;
    bytes32 public immutable KEYS_ROOT;
    mapping(address key => bool) public isKeyUsed;

    event KeyUsed(address indexed key, bytes32 indexed hash);

    constructor(ISafe safe, bytes32 keysRoot) {
        SAFE = safe;
        KEYS_ROOT = keysRoot;
    }

    /**
     * @notice Approves on {SAFE} the EIP-712 hash of `structHash` with `signature` from an unused pool key, which can never
     *         approve again.
     * @param structHash EIP-712 struct hash of a `SafeTx`, or of a `SafeMessage` for EIP-1271. The key signs the full hash, the
     *        same one Safe{Wallet} shows.
     * @dev The hash is computed here, never taken from the caller: anyone who knows a key's public key can make signatures that
     *      recover to it for hashes they can't choose, and could burn the key with them if a hash were accepted as given.
     */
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
