// SPDX-License-Identifier: MIT

pragma solidity 0.8.28;

import {DomainSeparatorMismatch, InvalidSignature, KeyAlreadyUsed, KeyNotInPool} from "./OneTimeKeyOwnerErrors.sol";
import {IOneTimeKeyOwner} from "./interfaces/IOneTimeKeyOwner.sol";
import {ISafe} from "./interfaces/ISafe.sol";

/// @title OneTimeKeyOwner
/// @author Matter Labs
/// @custom:security-contact security@matterlabs.dev
/// @notice A Safe owner that approves each hash with a new key from a pool, and burns the key.
/// @dev The pool is the Merkle root of OpenZeppelin's
/// `StandardMerkleTree.of(keys.map((key, index) => [index, key]), ["uint256", "address"])`. A pool key signs a Safe
/// transaction or message off-chain, as EIP-712 typed data, and anyone submits the signature to `approve`. It burns the
/// key and approves the hash on the Safe. The Safe then accepts this owner's approved-hash signature (`v = 1`), so the
/// approvals and the Safe call can go in one transaction.
/// @dev The contract has no `isValidSignature` and no fallback function, so its approvals exist only on-chain, where
/// keys burn.
contract OneTimeKeyOwner is IOneTimeKeyOwner {
    /// @dev The EIP-712 domain typehash of Safe 1.3.0 and later:
    /// `keccak256("EIP712Domain(uint256 chainId,address verifyingContract)")`.
    bytes32 internal constant SAFE_DOMAIN_TYPEHASH = 0x47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218;

    /// @notice The Safe this contract is an owner of.
    ISafe public immutable SAFE;

    /// @notice The Merkle root of the pool of keys.
    bytes32 public immutable KEYS_ROOT;

    /// @notice Bit `index % 256` of word `index / 256` is set once key `index` of the pool is used.
    mapping(uint256 word => uint256 bits) public usedKeys;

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

    /// @inheritdoc IOneTimeKeyOwner
    function approve(
        bytes32 _structHash,
        uint256 _index,
        uint8 _v,
        bytes32 _r,
        bytes32 _s,
        bytes32[] calldata _proof
    ) external {
        bytes32 hash = keccak256(abi.encodePacked(bytes2(0x1901), _domainSeparator(), _structHash));
        // Malleable signatures are fine: both forms recover the same key, and a key approves only once.
        // forge-lint: disable-next-line(ecrecover)
        address key = ecrecover(hash, _v, _r, _s);
        if (key == address(0)) {
            revert InvalidSignature();
        }

        bytes32 node = keccak256(bytes.concat(keccak256(abi.encode(_index, key))));
        uint256 proofLength = _proof.length;
        for (uint256 i = 0; i < proofLength; ++i) {
            bytes32 sibling = _proof[i];
            node = node < sibling ? keccak256(abi.encode(node, sibling)) : keccak256(abi.encode(sibling, node));
        }
        if (node != KEYS_ROOT) {
            revert KeyNotInPool(_index, key);
        }

        uint256 word = _index >> 8;
        uint256 bit = 1 << (_index & 0xff);
        uint256 bits = usedKeys[word];
        if (bits & bit != 0) {
            revert KeyAlreadyUsed(_index);
        }
        usedKeys[word] = bits | bit;

        emit KeyUsed(_index, hash);
        SAFE.approveHash(hash);
    }

    /// @inheritdoc IOneTimeKeyOwner
    function isKeyUsed(uint256 _index) external view returns (bool) {
        return usedKeys[_index >> 8] & (1 << (_index & 0xff)) != 0;
    }

    /// @notice Returns the EIP-712 domain separator of `SAFE`.
    function _domainSeparator() internal view returns (bytes32) {
        return keccak256(abi.encode(SAFE_DOMAIN_TYPEHASH, block.chainid, SAFE));
    }
}
