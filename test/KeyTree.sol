// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title KeyTree
/// @notice The tree `StandardMerkleTree.of(keys.map((k, i) => [i, k]), ["uint256", "address"])` of OpenZeppelin's
/// merkle-tree package.
/// @dev Test helper. Leaves are sorted by hash and stored in a flat array, root first.
library KeyTree {
    struct Tree {
        bytes32[] nodes;
        // Position of each key's leaf in `nodes`, in input order.
        uint256[] leafIndex;
    }

    function build(address[] memory keys) internal pure returns (Tree memory tree) {
        uint256 n = keys.length;
        bytes32[] memory leaves = new bytes32[](n);
        uint256[] memory order = new uint256[](n);
        for (uint256 i = 0; i < n; ++i) {
            leaves[i] = keccak256(bytes.concat(keccak256(abi.encode(i, keys[i]))));
            order[i] = i;
        }
        for (uint256 i = 1; i < n; ++i) {
            for (uint256 j = i; j > 0 && leaves[order[j - 1]] > leaves[order[j]]; --j) {
                (order[j - 1], order[j]) = (order[j], order[j - 1]);
            }
        }
        tree.nodes = new bytes32[](2 * n - 1);
        tree.leafIndex = new uint256[](n);
        for (uint256 i = 0; i < n; ++i) {
            tree.nodes[tree.nodes.length - 1 - i] = leaves[order[i]];
            tree.leafIndex[order[i]] = tree.nodes.length - 1 - i;
        }
        for (uint256 i = tree.nodes.length - n; i > 0; --i) {
            (bytes32 a, bytes32 b) = (tree.nodes[2 * i - 1], tree.nodes[2 * i]);
            tree.nodes[i - 1] = a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
        }
    }

    function root(Tree memory tree) internal pure returns (bytes32) {
        return tree.nodes[0];
    }

    /// @notice Proof for the key at `keyIndex` in input order, like `getProof(keyIndex)` in the package.
    function proof(Tree memory tree, uint256 keyIndex) internal pure returns (bytes32[] memory path) {
        uint256 length = 0;
        for (uint256 i = tree.leafIndex[keyIndex]; i > 0; i = (i - 1) / 2) {
            ++length;
        }
        path = new bytes32[](length);
        uint256 index = tree.leafIndex[keyIndex];
        for (uint256 k = 0; index > 0; ++k) {
            path[k] = tree.nodes[index % 2 == 1 ? index + 1 : index - 1];
            index = (index - 1) / 2;
        }
    }
}
