// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ISafe {
    function approveHash(bytes32 hashToApprove) external;
    function domainSeparator() external view returns (bytes32);
}

/**
 * @title OneTimeKeyOwner - A Safe owner that approves each hash with a new key, and burns the key.
 * @notice Holds the Merkle root of one signer's pool of keys, built like OpenZeppelin's
 *         `StandardMerkleTree.of(keys.map((key, index) => [index, key]), ["uint256", "address"])`. A pool key signs a Safe
 *         transaction or message off-chain, as EIP-712 typed data; anyone submits it to {approve}, which burns the key and
 *         approves the hash on the Safe. The Safe then accepts this owner's approved-hash signature (`v = 1`), so approvals and
 *         the Safe call can go in one transaction.
 * @dev No `isValidSignature` and no fallback function, so this owner's approvals exist only on-chain, where keys burn.
 */
contract OneTimeKeyOwner {
    // keccak256("EIP712Domain(uint256 chainId,address verifyingContract)"), the domain of Safe 1.3.0 and later.
    bytes32 private constant DOMAIN_TYPEHASH = 0x47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218;

    ISafe public immutable SAFE;
    bytes32 public immutable KEYS_ROOT;
    /// @notice Bit `index % 256` of word `index / 256` is set once key `index` of the pool is used.
    mapping(uint256 word => uint256 bits) public usedKeys;

    event KeyUsed(uint256 indexed index, bytes32 indexed hash);

    constructor(ISafe safe, bytes32 keysRoot) {
        SAFE = safe;
        KEYS_ROOT = keysRoot;
        require(safe.domainSeparator() == domainSeparator(), "Unsupported Safe");
    }

    /**
     * @notice Approves on {SAFE} the EIP-712 hash of `structHash`, signed by key `index` of the pool, which can never approve
     *         again.
     * @param structHash EIP-712 struct hash of a `SafeTx`, or of a `SafeMessage` for EIP-1271. The key signs the full hash, the
     *        same one Safe{Wallet} shows.
     * @dev The hash is computed here, never taken from the caller: anyone who knows a key's public key can make signatures that
     *      recover to it for hashes they can't choose, and could burn the key with them if a hash were accepted as given.
     */
    function approve(bytes32 structHash, uint256 index, uint8 v, bytes32 r, bytes32 s, bytes32[] calldata proof) external {
        bytes32 hash = keccak256(abi.encodePacked(bytes2(0x1901), domainSeparator(), structHash));
        address key = ecrecover(hash, v, r, s);
        require(key != address(0), "Invalid signature");
        bytes32 node = keccak256(bytes.concat(keccak256(abi.encode(index, key))));
        for (uint256 i = 0; i < proof.length; ++i) {
            node = node < proof[i] ? keccak256(abi.encode(node, proof[i])) : keccak256(abi.encode(proof[i], node));
        }
        require(node == KEYS_ROOT, "Key not in pool");
        uint256 bits = usedKeys[index >> 8];
        uint256 bit = 1 << (index & 0xff);
        require(bits & bit == 0, "Key already used");
        usedKeys[index >> 8] = bits | bit;
        emit KeyUsed(index, hash);
        SAFE.approveHash(hash);
    }

    function isKeyUsed(uint256 index) external view returns (bool) {
        return usedKeys[index >> 8] & (1 << (index & 0xff)) != 0;
    }

    function domainSeparator() private view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, block.chainid, SAFE));
    }
}
