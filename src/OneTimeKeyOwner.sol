// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ISafe {
    function approveHash(bytes32 hashToApprove) external;
}

/**
 * @title OneTimeKeyOwner - A Safe owner that approves each hash with a new key, and burns the key.
 * @notice Holds the Merkle root of one signer's pool of key addresses, built like OpenZeppelin's
 *         `StandardMerkleTree.of(keys.map(k => [k]), ["address"])`. A pool key calls {approveHash} from its own address:
 *         the key is burned and the hash is approved on the Safe, which then accepts this owner's approved-hash signature
 *         (`v = 1`). A key reveals its public key only with that call. One owner can serve every Safe its signer signs for,
 *         and a key used on one of them is used on all.
 * @dev No `isValidSignature` and no fallback function, so off-chain signatures from this owner always fail.
 */
contract OneTimeKeyOwner {
    bytes32 public immutable KEYS_ROOT;
    mapping(address key => bool) public isKeyUsed;

    event KeyUsed(address indexed key, ISafe indexed safe, bytes32 indexed hash);

    constructor(bytes32 keysRoot) {
        KEYS_ROOT = keysRoot;
    }

    /// @notice Approves `hash` on `safe` with the calling key, which can never approve again.
    function approveHash(ISafe safe, bytes32 hash, bytes32[] calldata proof) external {
        require(!isKeyUsed[msg.sender], "Key already used");
        bytes32 node = keccak256(bytes.concat(keccak256(abi.encode(msg.sender))));
        for (uint256 i = 0; i < proof.length; ++i) {
            node = node < proof[i] ? keccak256(abi.encode(node, proof[i])) : keccak256(abi.encode(proof[i], node));
        }
        require(node == KEYS_ROOT, "Key not in pool");
        isKeyUsed[msg.sender] = true;
        emit KeyUsed(msg.sender, safe, hash);
        safe.approveHash(hash);
    }
}
