// Builds a OneTimeKeyOwner key pool on a Ledger or Trezor: the addresses of m/44'/60'/<account>'/0/<index> and their
// Merkle root. The device gives the public key and chain code of m/44'/60'/<account>'/0 once, and every address is
// derived from them here, so 65536 keys take seconds instead of hours of device calls.
//
// Run it on an offline machine. That public key and chain code reveal the public key of every key in the pool, so they
// must never reach an online machine; the script doesn't save them.
//
//   node pool.mjs --ledger --account 42 [--count 65536] [--out pool-42.json]
//   node pool.mjs --trezor --account 42 ...   (needs trezorctl: pip install trezor)

import { execFileSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { parseArgs } from "node:util";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { StandardMerkleTree } from "@openzeppelin/merkle-tree";
import { HDKey } from "@scure/bip32";

const HARDENED = 0x80000000;

const { values: opts } = parseArgs({
  options: {
    ledger: { type: "boolean" },
    trezor: { type: "boolean" },
    xpub: { type: "string" }, // The xpub of m/44'/60'/<account>'/0, instead of a device. For testing.
    account: { type: "string" },
    count: { type: "string", default: "65536" },
    out: { type: "string" },
  },
});

const account = Number(opts.account);
const count = Number(opts.count);
if ([opts.ledger, opts.trezor, opts.xpub].filter(Boolean).length !== 1) fail("Pass one of --ledger, --trezor, --xpub.");
// Wallet apps read the keys of account 0 (MetaMask reads its xpub with a Trezor), and Trezor refuses accounts over 100.
if (!Number.isInteger(account) || account < 1 || account > 100) fail("--account must be from 1 to 100.");
// Trezor refuses address indexes over 1,000,000.
if (!Number.isInteger(count) || count < 1 || count > 1_000_000) fail("--count must be from 1 to 1000000.");

const parentPath = `m/44'/60'/${account}'/0`;
const checks = [...new Set([0, 1, count - 1])].filter((i) => i < count);
const { parent, deviceAddresses } = opts.ledger ? await fromLedger() : opts.trezor ? fromTrezor() : fromXpub();

const addresses = [];
for (let i = 0; i < count; ++i) {
  addresses.push(toAddress(parent.deriveChild(i).publicKey));
}
for (const [i, address] of deviceAddresses) {
  if (address.toLowerCase() !== addresses[i]) fail(`Key ${i}: the device says ${address}, derived ${addresses[i]}.`);
}

const tree = StandardMerkleTree.of(
  addresses.map((address) => [address]),
  ["address"],
);
const out = opts.out ?? `pool-${account}.json`;
// StandardMerkleTree.load(JSON.parse(file)) reads it back, for tree.getProof(index).
writeFileSync(out, JSON.stringify({ derivationPath: `${parentPath}/<index>`, root: tree.root, ...tree.dump() }));

console.log(`Keys:  ${count}, at ${parentPath}/<index>`);
console.log(`Root:  ${tree.root}`);
console.log(deviceAddresses.size ? `Checked keys ${checks.join(", ")} against the device.` : "Not checked against a device.");
console.log(`Wrote ${out}. It holds addresses only.`);

async function fromLedger() {
  // The package's ES module build doesn't load in Node, so load the CommonJS one.
  const TransportNodeHid = createRequire(import.meta.url)("@ledgerhq/hw-transport-node-hid-noevents").default;
  const transport = await TransportNodeHid.open("").catch((error) => fail(`Ledger: ${error.message}. Connect and unlock it.`));
  try {
    // GET ETH PUBLIC ADDRESS, without confirmation on the device. Returns the public key, the address and, if
    // asked, the chain code.
    const ask = async (path, withChainCode) => {
      const data = Buffer.alloc(1 + 4 * path.length);
      data[0] = path.length;
      path.forEach((index, k) => data.writeUInt32BE(index, 1 + 4 * k));
      const response = await transport.send(0xe0, 0x02, 0x00, withChainCode ? 0x01 : 0x00, data);
      const publicKey = response.subarray(1, 1 + response[0]);
      const addressEnd = 2 + response[0] + response[1 + response[0]];
      return {
        publicKey,
        address: "0x" + response.subarray(2 + response[0], addressEnd).toString("ascii"),
        chainCode: response.subarray(addressEnd, addressEnd + 32),
      };
    };
    const path = [HARDENED + 44, HARDENED + 60, HARDENED + account, 0];
    const node = await ask(path, true);
    const deviceAddresses = new Map();
    for (const i of checks) {
      deviceAddresses.set(i, (await ask([...path, i], false)).address);
    }
    return { parent: new HDKey({ publicKey: node.publicKey, chainCode: node.chainCode }), deviceAddresses };
  } catch (error) {
    fail(`Ledger: ${error.message}. Unlock it and open the Ethereum app.`);
  } finally {
    await transport.close();
  }
}

function fromTrezor() {
  // trezorctl asks for the PIN and passphrase in this terminal or on the device.
  const trezorctl = (...args) => execFileSync("trezorctl", ["-j", ...args], { encoding: "utf8", stdio: ["inherit", "pipe", "inherit"] });
  const { node } = JSON.parse(trezorctl("ethereum", "get-public-node", "-n", parentPath));
  const deviceAddresses = new Map();
  for (const i of checks) {
    deviceAddresses.set(i, JSON.parse(trezorctl("ethereum", "get-address", "-n", `${parentPath}/${i}`)));
  }
  return { parent: new HDKey({ publicKey: hexToBytes(node.public_key), chainCode: hexToBytes(node.chain_code) }), deviceAddresses };
}

function fromXpub() {
  const parent = HDKey.fromExtendedKey(opts.xpub);
  if (parent.depth !== 4 || parent.index !== 0) fail(`Expected the xpub of ${parentPath}.`);
  return { parent, deviceAddresses: new Map() };
}

function toAddress(compressedPublicKey) {
  const publicKey = secp256k1.Point.fromBytes(compressedPublicKey).toBytes(false);
  return "0x" + bytesToHex(keccak_256(publicKey.subarray(1)).subarray(12));
}

function fail(message) {
  console.error(message);
  process.exit(1);
}
