# one-time-key-owner

A Safe owner that approves each Safe transaction with a new key and burns that key. It is one contract of about 40 lines and changes nothing in Safe itself. Signatures are collected off-chain and submitted with the transaction in one go.

## Why

An Ethereum address hides its public key until the key signs. An attacker who can break ECDSA, for example with a quantum computer, needs that public key. A key that signs once and is then retired leaves nothing to attack. Safe owners normally sign with the same key for years.

## How it works

1. Each signer derives a pool of keys on a hardware wallet and publishes the Merkle root of their addresses (see [Making a pool](#making-a-pool)).
2. Anyone calls `OneTimeKeyOwnerFactory.deploy(safe, root)` for that signer and Safe. The address is known in advance from `computeAddress(safe, root)`, so the owner swap can be prepared before the deployment.
3. The Safe swaps the signer's address for that contract, in an ordinary owner swap signed by today's owners in Safe{Wallet}. Nothing else changes: same Safe version, threshold and fallback handler, and no guard.
4. For each Safe transaction, every signer signs its hash with their next unused key, as EIP-712 typed data. That is the same hash Safe{Wallet} shows and signers check today. They send the signature and the key's Merkle proof to whoever executes.
5. The executor submits everything in one transaction, for example with Multicall3's `aggregate3`:
   - `owner.approve(structHash, signature, proof)` for each signer, where `structHash` is the EIP-712 struct hash of the `SafeTx`. The contract computes the Safe transaction hash from it, checks the signature, burns the key and calls `safe.approveHash(safeTxHash)`;
   - then `safe.execTransaction(...)` with approved-hash signatures. That is `abi.encodePacked(uint256(uint160(owner)), uint256(0), uint8(1))` for each approving owner, sorted by owner address.

Contracts that check a Safe through EIP-1271, such as a security council, work the same way. The keys sign the Safe's message hash for the council's digest, `safe.getMessageHash(abi.encode(digest))`, and are submitted with the struct hash of that `SafeMessage`. The same transaction then calls the council with approved-hash signatures for each member Safe. Safe's stock CompatibilityFallbackHandler accepts them.

The root and proofs come from OpenZeppelin's merkle-tree package:

```js
import { StandardMerkleTree } from "@openzeppelin/merkle-tree";
const tree = StandardMerkleTree.of(keys.map((k) => [k]), ["address"]);
tree.root;        // constructor argument
tree.getProof(i); // proof for key i
```

## Properties

- A key is burned in the transaction that carries its signature.
- The contract computes the hash it checks from the Safe's domain and the struct hash, never takes it as given. Anyone who has seen one signature knows the key's public key and can make signatures that recover to it for hashes they can't choose; a hash taken as given would let them burn keys with those.
- Anyone can submit a signature, and keys need no ETH. A signer can also submit their own approval right away.
- If approvals are submitted with `allowFailure`, a failed execution still burns the keys and keeps the approvals, so the transaction can be retried without new signatures.
- Leftover signatures from an abandoned transaction can be submitted later, which burns their keys.
- The contract has no `isValidSignature` and no fallback function, so this owner's approvals exist only on-chain, where keys burn.
- It relies only on Safe's `approveHash` and approved-hash signatures, which every Safe from 1.3.0 on has.

## Making a pool

`scripts/pool.mjs` reads the public key and chain code of `m/44'/60'/<account>'/0` from a Ledger or Trezor once and derives the addresses `m/44'/60'/<account>'/0/<index>` from them. 65536 keys take about 30 seconds.

```sh
cd scripts && npm ci
node pool.mjs --ledger --account 42   # or --trezor (needs trezorctl: pip install trezor)
```

It checks three of the addresses against the device, prints the root and writes `pool-42.json`, which holds the addresses and the tree. `StandardMerkleTree.load(json).getProof(i)` gives the proof for key `i`, which signs with `m/44'/60'/42'/0/i`. Use a separate account, from 1 to 100, for each Safe. Trezor refuses higher accounts, and wallet apps read account 0.

The public key and chain code reveal every key's public key, so they must not reach an online machine. The script doesn't save them.

## Operating it

- A key is exposed from the moment its signature is shared until the transaction lands. Collect signatures privately, not through Safe's Transaction Service, and submit through a private RPC.
- Each owner contract serves one Safe. Give each Safe its own pool, for example a separate derivation range, so no key sits in two pools.
- Make the pool on an offline machine, and never open its account in wallet apps. Any software on a machine the unlocked device is plugged into can read the pool's public keys.
- Keep the Safe free of modules, which act without owners, and monitor changes to owners, modules and the guard.
- Check that each owner contract is genuine: `factory.computeAddress(owner.SAFE(), owner.KEYS_ROOT())` returns its address only if the factory deployed it, with the reviewed code.

## Deploying the factory

The factory is deployed once per chain:

```sh
forge create src/OneTimeKeyOwnerFactory.sol:OneTimeKeyOwnerFactory --rpc-url <node> --ledger --broadcast
```

## Cost

About 60k gas per approval. A 4-of-7 Safe transaction with four approvals uses about 350k gas, before the transaction's base and calldata costs.

## Limits

It is still ECDSA: an attacker who recovers a key before its transaction lands can use it. Not audited.

## Tests

```sh
MAINNET_RPC=<archive node> forge test
```

On a mainnet fork, the tests give every owner of the 10 ZKsync governance Safes on Ethereum (Safe 1.3.0 and 1.5.0) a OneTimeKeyOwner. Then they:

- check that only the owners changed, and that the old keys can't approve;
- soft-freeze the protocol through the Security Council with 3 member Safes;
- run an emergency upgrade through the Emergency Upgrade Board with 6 members and the ZK Foundation;
- act twice on the Era Chain Admin with fresh keys;
- burn the keys even when the Safe transaction fails;
- refuse a used key, a key outside the pool, a forged signature, and signatures that were never submitted;
- let a front-runner submit the signatures first without changing what executes.

Each governance action, approvals included, is one transaction.
