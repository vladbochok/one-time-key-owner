# one-time-key-owner

A Safe owner that approves each Safe transaction with a new key and burns that key. It is one contract of about 30 lines and changes nothing in Safe itself.

## Why

An Ethereum address hides its public key until the key signs. An attacker who can break ECDSA, for example with a quantum computer, needs that public key. A key that signs once and is then retired leaves nothing to attack. Safe owners normally sign with the same key for years.

## How it works

1. Each signer derives a pool of addresses (say 256) on a hardware wallet and publishes the pool's Merkle root.
2. Anyone deploys `OneTimeKeyOwner(root)` for that signer.
3. The Safe swaps the signer's address for that contract, in an ordinary owner swap signed by today's owners in Safe{Wallet}. Nothing else changes: same Safe version, threshold and fallback handler, and no guard.
4. To approve a Safe transaction, the signer's next unused key calls `approveHash(safe, safeTxHash, proof)` from its own address. The contract burns the key and calls `safe.approveHash(safeTxHash)`.
5. Once enough owners have approved, anyone executes the transaction with approved-hash signatures. That is `abi.encodePacked(uint256(uint160(owner)), uint256(0), uint8(1))` for each approving owner, sorted by owner address.

Contracts that check a Safe through EIP-1271, such as a security council, work the same way. The keys approve the Safe's message hash, `safe.getMessageHash(abi.encode(digest))`, and the caller passes the same approved-hash signatures. Safe's stock CompatibilityFallbackHandler accepts them.

The root and proofs come from OpenZeppelin's merkle-tree package:

```js
import { StandardMerkleTree } from "@openzeppelin/merkle-tree";
const tree = StandardMerkleTree.of(keys.map((k) => [k]), ["address"]);
tree.root;        // constructor argument
tree.getProof(i); // proof for key i
```

## Properties

- A key reveals its public key only in its approval transaction, which burns it.
- An abandoned Safe transaction leaves only burned keys, so there is nothing to revoke.
- One contract can own several Safes, and a key used on one is used on all.
- The contract has no `isValidSignature` and no fallback function, so off-chain signatures from it always fail.
- It relies only on Safe's `approveHash` and approved-hash signatures, which every Safe from 1.3.0 on has.

## Operating it

- Send approvals through a private RPC, so a key's public key doesn't show in the public mempool before the key is burned.
- Derive keys on an offline machine, because the hardware wallet hands each public key to the computer. Don't open the seed in wallet apps that list accounts.
- Each key needs a little ETH for its approval, which costs about 105k gas.
- Keep the Safe free of modules, which act without owners, and monitor changes to owners, modules and the guard.

## Limits

It is still ECDSA: an attacker who recovers a key before its approval lands can use it. Not audited.

## Tests

```sh
MAINNET_RPC=<archive node> forge test
```

On a mainnet fork, the tests give every owner of the 10 ZKsync governance Safes on Ethereum (Safe 1.3.0 and 1.5.0) a OneTimeKeyOwner. Then they:

- check that only the owners changed, and that the old keys can't approve;
- soft-freeze the protocol through the Security Council with 3 member Safes;
- run an emergency upgrade through the Emergency Upgrade Board with 6 members and the ZK Foundation;
- act on the Era Chain Admin, and refuse a used key;
- refuse off-chain signatures, keys outside the pool, and a key reused on a second Safe.
