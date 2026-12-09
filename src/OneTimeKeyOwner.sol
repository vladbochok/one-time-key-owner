// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ISafe {
    function approveHash(bytes32 hashToApprove) external;
}

/**
 * @title OneTimeKeyOwner - A Safe owner that approves each hash with a new key, and burns the key.
 * @notice Holds the Merkle root of one signer's pool of key addresses, built like OpenZeppelin's
 *         `StandardMerkleTree.of(keys.map(k => [k]), ["address"])`. A pool key signs the Safe's own hash off-chain; anyone
 *         submits it to {approveHash}, which burns the key and approves the hash on the Safe. The Safe then accepts this owner's
 *         approved-hash signature (`v = 1`), so approvals and the Safe call can go in one transaction.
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
     * @notice Approves `hash` on {SAFE} with `signature` from an unused pool key, which can never approve again.
     * @param hash The Safe's own hash: a Safe transaction hash, or a Safe message hash for EIP-1271. Keys sign it as EIP-712
     *        typed data, the same hash Safe{Wallet} shows.
     */
    function approveHash(bytes32 hash, bytes calldata signature, bytes32[] calldata proof) external {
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
