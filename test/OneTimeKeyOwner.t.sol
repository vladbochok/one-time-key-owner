// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {OneTimeKeyOwner} from "contracts/OneTimeKeyOwner.sol";
import {KeyAlreadyUsed, KeyNotInPool} from "contracts/OneTimeKeyOwnerErrors.sol";
import {ISafe} from "contracts/interfaces/ISafe.sol";

import {KeyTree} from "./KeyTree.sol";

interface Safe is ISafe {
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
    function nonce() external view returns (uint256);
    function approvedHashes(address owner, bytes32 hash) external view returns (uint256);
    function swapOwner(address prevOwner, address oldOwner, address newOwner) external;
    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 nonce
    ) external view returns (bytes32);
    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        bytes calldata signatures
    ) external returns (bool);
    // CompatibilityFallbackHandler, through the Safe's fallback.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

struct Call3 {
    address target;
    bool allowFailure;
    bytes callData;
}

struct Result {
    bool success;
    bytes returnData;
}

interface IMulticall3 {
    function aggregate3(Call3[] calldata calls) external returns (Result[] memory);
}

struct Call {
    address target;
    uint256 value;
    bytes data;
}

struct UpgradeProposal {
    Call[] calls;
    address executor;
    bytes32 salt;
}

interface ISecurityCouncil {
    function members(uint256 index) external view returns (address);
    function softFreezeNonce() external view returns (uint256);
    function softFreeze(uint256 validUntil, address[] calldata signers, bytes[] calldata signatures) external;
}

interface IEmergencyUpgradeBoard {
    function executeEmergencyUpgrade(
        Call[] calldata calls,
        bytes32 salt,
        bytes calldata scSignatures,
        bytes calldata zkfSignatures
    ) external;
}

interface IProtocolUpgradeHandler {
    function protocolFrozenUntil() external view returns (uint256);
    function upgradeState(bytes32 id) external view returns (uint8);
}

interface IChainAdmin {
    function setUpgradeTimestamp(uint256 protocolVersion, uint256 upgradeTimestamp) external;
    function protocolVersionToUpgradeTimestamp(uint256 protocolVersion) external view returns (uint256);
}

/// @notice Fork tests for OneTimeKeyOwner.
/// @dev On a mainnet fork, gives every owner of the 10 ZKsync governance Safes on Ethereum a OneTimeKeyOwner, then
/// drives the real Security Council, Emergency Upgrade Board and Era Chain Admin with one-time keys. Signatures are
/// collected off-chain and submitted with the action in one Multicall3 transaction. The Safes stay as they are (1.3.0
/// and 1.5.0); only their owners change. Needs MAINNET_RPC (an archive node); skipped without it.
contract OneTimeKeyOwnerForkTest is Test {
    uint256 internal constant FORK_BLOCK = 26_556_705;
    uint256 internal constant POOL_SIZE = 16;
    uint256 internal constant COUNCIL_SIZE = 8;
    uint8 internal constant CALL = 0;
    uint8 internal constant DELEGATECALL = 1;
    address internal constant SENTINEL = address(0x1);
    address internal constant MULTI_SEND_CALL_ONLY = 0x40A2aCCbd92BCA938b02010E17A5b8929b49130D; // Safe 1.3.0
    IMulticall3 internal constant MULTICALL3 = IMulticall3(0xcA11bde05977b3631167028862bE2a173976CA11);
    // keccak256("SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)")
    bytes32 internal constant SAFE_TX_TYPEHASH = 0xbb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8;
    // keccak256("SafeMessage(bytes message)")
    bytes32 internal constant SAFE_MSG_TYPEHASH = 0x60b3cbf8b4a223d68d641b3b6ddf9a298e7f33710cf3d3a9d1146b5a6150fbca;

    ISecurityCouncil internal constant SECURITY_COUNCIL = ISecurityCouncil(0x29D2e773A31C07D375c50F0110422832bd044d08);
    IEmergencyUpgradeBoard internal constant EMERGENCY_UPGRADE_BOARD =
        IEmergencyUpgradeBoard(0x3DBD9c38cc4A0D380fE9E32ACE0D2b147aD29FF1);
    IProtocolUpgradeHandler internal constant PROTOCOL_UPGRADE_HANDLER =
        IProtocolUpgradeHandler(0xE30Dca3047B37dc7d88849dE4A4Dc07937ad5Ab3);
    Safe internal constant ZK_FOUNDATION = Safe(0xbC1653bd3829dfEc575AfC3816D4899cd103B51c);
    Safe internal constant CHAIN_ADMIN_OWNER = Safe(0x4e4943346848c4867F81dFb37c4cA9C5715A7828);
    IChainAdmin internal constant ERA_CHAIN_ADMIN = IChainAdmin(0x2cf3bD6a9056b39999F3883955E183F655345063);

    mapping(OneTimeKeyOwner => address[]) internal pool;
    mapping(OneTimeKeyOwner => uint256[]) internal privateKeys;
    mapping(OneTimeKeyOwner => uint256) internal nextKey;
    mapping(Safe => address[]) internal ownersBefore;
    mapping(Safe => uint256) internal thresholdBefore;
    mapping(Safe => bytes32) internal singletonBefore;

    function setUp() public {
        string memory rpc = vm.envOr("MAINNET_RPC", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true);
            return;
        }
        vm.createSelectFork(rpc, FORK_BLOCK);
        Safe[] memory safes = governanceSafes();
        for (uint256 i = 0; i < safes.length; ++i) {
            migrate(safes[i]);
        }
    }

    // ============ Signers ============

    /// @dev Stands in for a signer who derives `POOL_SIZE` keys on a hardware wallet and publishes the root of their addresses.
    function newKeyOwner(Safe safe, string memory label) internal returns (OneTimeKeyOwner owner) {
        address[] memory keys = new address[](POOL_SIZE);
        uint256[] memory secrets = new uint256[](POOL_SIZE);
        for (uint256 i = 0; i < POOL_SIZE; ++i) {
            (keys[i], secrets[i]) = makeAddrAndKey(string.concat(label, "/key", vm.toString(i)));
        }
        owner = new OneTimeKeyOwner(safe, KeyTree.root(KeyTree.build(keys)));
        pool[owner] = keys;
        privateKeys[owner] = secrets;
    }

    /// @dev The signer signs off-chain with their next key; returns the call anyone can submit.
    function signWithNextKey(OneTimeKeyOwner owner, bytes32 structHash) internal returns (Call3 memory) {
        uint256 index = nextKey[owner]++;
        (uint8 v, bytes32 r, bytes32 s) = sign(owner, index, structHash);
        bytes32[] memory proof = KeyTree.proof(KeyTree.build(pool[owner]), index);
        return Call3(address(owner), true, abi.encodeCall(OneTimeKeyOwner.approve, (structHash, index, v, r, s, proof)));
    }

    /// @dev Key `index` signs the Safe's EIP-712 hash of `structHash`, as a hardware wallet signs typed data.
    function sign(
        OneTimeKeyOwner owner,
        uint256 index,
        bytes32 structHash
    ) internal view returns (uint8, bytes32, bytes32) {
        bytes32 hash = keccak256(
            abi.encodePacked(bytes2(0x1901), Safe(address(owner.SAFE())).domainSeparator(), structHash)
        );
        return vm.sign(privateKeys[owner][index], hash);
    }

    /// @dev Replaces each owner with a OneTimeKeyOwner, in one transaction that today's owners approve.
    function migrate(Safe safe) internal {
        address[] memory current = safe.getOwners();
        ownersBefore[safe] = current;
        thresholdBefore[safe] = safe.getThreshold();
        singletonBefore[safe] = vm.load(address(safe), 0);

        bytes memory batch;
        address prev = SENTINEL;
        for (uint256 i = 0; i < current.length; ++i) {
            OneTimeKeyOwner owner = newKeyOwner(safe, string.concat(vm.toString(address(safe)), "/", vm.toString(i)));
            bytes memory swap = abi.encodeCall(Safe.swapOwner, (prev, current[i], address(owner)));
            batch = abi.encodePacked(batch, CALL, address(safe), uint256(0), swap.length, swap);
            prev = address(owner);
        }
        bytes memory data = abi.encodeWithSignature("multiSend(bytes)", batch);
        bytes32 hash = safeTxHash(safe, MULTI_SEND_CALL_ONLY, data, DELEGATECALL);

        // Stands in for today's owners signing in Safe{Wallet}.
        address[] memory approvers = new address[](thresholdBefore[safe]);
        for (uint256 i = 0; i < approvers.length; ++i) {
            approvers[i] = current[i];
            vm.prank(current[i]);
            safe.approveHash(hash);
        }
        safe.execTransaction(
            MULTI_SEND_CALL_ONLY, 0, data, DELEGATECALL, 0, 0, 0, address(0), address(0), approvedSignatures(approvers)
        );
    }

    // ============ Safe transactions and messages ============

    function safeTxHash(Safe safe, address to, bytes memory data, uint8 operation) internal view returns (bytes32) {
        return safe.getTransactionHash(to, 0, data, operation, 0, 0, 0, address(0), address(0), safe.nonce());
    }

    function safeTxStructHash(
        Safe safe,
        address to,
        bytes memory data,
        uint8 operation
    ) internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                SAFE_TX_TYPEHASH,
                to,
                uint256(0),
                keccak256(data),
                operation,
                uint256(0),
                uint256(0),
                uint256(0),
                address(0),
                address(0),
                safe.nonce()
            )
        );
    }

    /// @dev Struct hash of the `SafeMessage` an EIP-1271 verifier asks a Safe about, for `digest`.
    function messageStructHash(bytes32 digest) internal pure returns (bytes32) {
        return keccak256(abi.encode(SAFE_MSG_TYPEHASH, keccak256(abi.encode(digest))));
    }

    function firstOwners(Safe safe) internal view returns (address[] memory approvers) {
        address[] memory owners = safe.getOwners();
        approvers = new address[](safe.getThreshold());
        for (uint256 i = 0; i < approvers.length; ++i) {
            approvers[i] = owners[i];
        }
    }

    function sorted(address[] memory owners) internal pure returns (address[] memory) {
        for (uint256 i = 1; i < owners.length; ++i) {
            for (uint256 j = i; j > 0 && owners[j - 1] > owners[j]; --j) {
                (owners[j - 1], owners[j]) = (owners[j], owners[j - 1]);
            }
        }
        return owners;
    }

    /// @dev Approved-hash signatures (r = owner, s = 0, v = 1), sorted by owner as the Safe requires.
    function approvedSignatures(address[] memory approvers) internal pure returns (bytes memory signatures) {
        approvers = sorted(approvers);
        for (uint256 i = 0; i < approvers.length; ++i) {
            signatures = abi.encodePacked(signatures, uint256(uint160(approvers[i])), uint256(0), uint8(1));
        }
    }

    /// @dev Off-chain: the first `threshold` signers of `safe` sign `structHash`. Returns their approval calls and the signatures
    ///      the Safe will accept once those calls ran.
    function approvals(Safe safe, bytes32 structHash) internal returns (Call3[] memory calls, bytes memory signatures) {
        address[] memory approvers = firstOwners(safe);
        calls = new Call3[](approvers.length);
        for (uint256 i = 0; i < approvers.length; ++i) {
            calls[i] = signWithNextKey(OneTimeKeyOwner(approvers[i]), structHash);
        }
        signatures = approvedSignatures(approvers);
    }

    function execCall(
        Safe safe,
        address to,
        bytes memory data,
        bytes memory signatures,
        bool allowFailure
    ) internal pure returns (Call3 memory) {
        bytes memory exec = abi.encodeCall(
            Safe.execTransaction, (to, 0, data, CALL, 0, 0, 0, address(0), address(0), signatures)
        );
        return Call3(address(safe), allowFailure, exec);
    }

    /// @dev One transaction: every approval, then the Safe call.
    function execInOneGo(Safe safe, address to, bytes memory data) internal {
        (Call3[] memory calls, bytes memory signatures) = approvals(safe, safeTxStructHash(safe, to, data, CALL));
        MULTICALL3.aggregate3(append(calls, execCall(safe, to, data, signatures, false)));
    }

    function append(Call3[] memory calls, Call3 memory last) internal pure returns (Call3[] memory all) {
        all = new Call3[](calls.length + 1);
        for (uint256 i = 0; i < calls.length; ++i) {
            all[i] = calls[i];
        }
        all[calls.length] = last;
    }

    function concat(Call3[] memory a, Call3[] memory b) internal pure returns (Call3[] memory all) {
        all = a;
        for (uint256 i = 0; i < b.length; ++i) {
            all = append(all, b[i]);
        }
    }

    // ============ Governance ============

    function governanceSafes() internal view returns (Safe[] memory safes) {
        safes = new Safe[](COUNCIL_SIZE + 2);
        for (uint256 i = 0; i < COUNCIL_SIZE; ++i) {
            safes[i] = Safe(SECURITY_COUNCIL.members(i));
        }
        safes[COUNCIL_SIZE] = ZK_FOUNDATION;
        safes[COUNCIL_SIZE + 1] = CHAIN_ADMIN_OWNER;
    }

    /// @dev Off-chain approvals of `digest` by member Safes `[0, count)` of the Council, for its EIP-1271 checks.
    function councilApprovals(
        bytes32 digest,
        uint256 count
    ) internal returns (Call3[] memory calls, address[] memory members, bytes[] memory signatures) {
        members = new address[](count);
        signatures = new bytes[](count);
        for (uint256 i = 0; i < count; ++i) {
            members[i] = SECURITY_COUNCIL.members(i);
            Call3[] memory memberCalls;
            (memberCalls, signatures[i]) = approvals(Safe(members[i]), messageStructHash(digest));
            calls = concat(calls, memberCalls);
        }
    }

    function typedDataHash(
        string memory name,
        address verifyingContract,
        bytes32 structHash
    ) internal view returns (bytes32) {
        bytes32 domainSeparator = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256("1"),
                block.chainid,
                verifyingContract
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
    }

    function softFreezeDigest(uint256 validUntil) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                keccak256("SoftFreeze(uint256 nonce,uint256 validUntil)"),
                SECURITY_COUNCIL.softFreezeNonce(),
                validUntil
            )
        );
        return typedDataHash("SecurityCouncil", address(SECURITY_COUNCIL), structHash);
    }

    // ============ Tests ============

    function test_migration_changesOnlyTheOwners() public {
        Safe[] memory safes = governanceSafes();
        for (uint256 s = 0; s < safes.length; ++s) {
            Safe safe = safes[s];
            address[] memory owners = safe.getOwners();
            assertEq(owners.length, ownersBefore[safe].length, "one owner contract per owner");
            assertEq(safe.getThreshold(), thresholdBefore[safe], "threshold kept");
            assertEq(vm.load(address(safe), 0), singletonBefore[safe], "Safe version kept");
            for (uint256 i = 0; i < owners.length; ++i) {
                assertEq(address(OneTimeKeyOwner(owners[i]).SAFE()), address(safe), "owner contract of this Safe");
            }
            // The old keys can't approve anything any more.
            vm.expectRevert(bytes("GS030"));
            vm.prank(ownersBefore[safe][0]);
            safe.approveHash(keccak256("anything"));
        }
    }

    function test_chainAdminOwner_actsInOneTransaction() public {
        execInOneGo(
            CHAIN_ADMIN_OWNER,
            address(ERA_CHAIN_ADMIN),
            abi.encodeCall(IChainAdmin.setUpgradeTimestamp, (31, 1_800_000_000))
        );
        assertEq(ERA_CHAIN_ADMIN.protocolVersionToUpgradeTimestamp(31), 1_800_000_000);

        // The next keys act again; the used ones can't.
        execInOneGo(
            CHAIN_ADMIN_OWNER,
            address(ERA_CHAIN_ADMIN),
            abi.encodeCall(IChainAdmin.setUpgradeTimestamp, (31, 1_900_000_000))
        );
        assertEq(ERA_CHAIN_ADMIN.protocolVersionToUpgradeTimestamp(31), 1_900_000_000);
    }

    function test_RevertWhen_KeyAlreadyUsed() public {
        execInOneGo(
            CHAIN_ADMIN_OWNER,
            address(ERA_CHAIN_ADMIN),
            abi.encodeCall(IChainAdmin.setUpgradeTimestamp, (31, 1_800_000_000))
        );
        OneTimeKeyOwner owner = OneTimeKeyOwner(CHAIN_ADMIN_OWNER.getOwners()[0]);
        assertTrue(owner.isKeyUsed(0));

        bytes32 structHash = keccak256("anything");
        (uint8 v, bytes32 r, bytes32 s) = sign(owner, 0, structHash);
        bytes32[] memory proof = KeyTree.proof(KeyTree.build(pool[owner]), 0);
        vm.expectRevert(abi.encodeWithSelector(KeyAlreadyUsed.selector, 0));
        owner.approve(structHash, 0, v, r, s, proof);
    }

    function test_frontRunApprovals_doNoHarm() public {
        bytes memory data = abi.encodeCall(IChainAdmin.setUpgradeTimestamp, (31, 1_800_000_000));
        (Call3[] memory calls, bytes memory signatures) =
            approvals(CHAIN_ADMIN_OWNER, safeTxStructHash(CHAIN_ADMIN_OWNER, address(ERA_CHAIN_ADMIN), data, CALL));

        // Someone who saw the signatures submits them first: it only approves the hash the keys signed.
        address frontRunner = makeAddr("front-runner");
        vm.startPrank(frontRunner);
        for (uint256 i = 0; i < calls.length; ++i) {
            (bool success,) = calls[i].target.call(calls[i].callData);
            assertTrue(success);
        }
        vm.stopPrank();

        // The executor's transaction skips the used keys and executes the transaction as signed.
        MULTICALL3.aggregate3(
            append(calls, execCall(CHAIN_ADMIN_OWNER, address(ERA_CHAIN_ADMIN), data, signatures, false))
        );
        assertEq(ERA_CHAIN_ADMIN.protocolVersionToUpgradeTimestamp(31), 1_800_000_000);
    }

    function test_RevertWhen_KeyNotInPool() public {
        OneTimeKeyOwner owner = OneTimeKeyOwner(CHAIN_ADMIN_OWNER.getOwners()[0]);
        bytes32 structHash = keccak256("anything");
        bytes32 hash = keccak256(abi.encodePacked(bytes2(0x1901), CHAIN_ADMIN_OWNER.domainSeparator(), structHash));
        (address stranger, uint256 strangerKey) = makeAddrAndKey("stranger");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(strangerKey, hash);
        bytes32[] memory proof = KeyTree.proof(KeyTree.build(pool[owner]), 0);
        vm.expectRevert(abi.encodeWithSelector(KeyNotInPool.selector, 0, stranger));
        owner.approve(structHash, 0, v, r, s, proof);
    }

    function test_RevertWhen_SignatureIsForged() public {
        // Anyone who knows a key's public key Q, e.g. from one signature, can pick a and b, set R = aG + bQ, r = R.x,
        // s = r / b and hash = a * r / b, and get a signature that recovers to the key for a hash nobody chose.
        // These values were made that way from the public key of `victim` alone.
        (address victim,) = makeAddrAndKey("victim");
        bytes32 forgedHash = 0x7880807b50a28d8e8c21cfe05d8fb7166fa604e843ed80f21c378380a527723c;
        bytes32 r = 0x036538cd46b3cd4fbdf0088b138ce1674b33c1a0189f41b68cdf4a65d7aedcc8;
        bytes32 s = 0x6c3aa1fa10a77b93be07d31dfb6a7d5d871c6fae2604c78b889ea4a330675d1f;
        assertEq(ecrecover(forgedHash, 27, r, s), victim, "forgery recovers to the key");

        // The owner hashes what it is given, so the forgery recovers to some other address and can't burn the key.
        address[] memory keys = new address[](1);
        keys[0] = victim;
        OneTimeKeyOwner owner = new OneTimeKeyOwner(CHAIN_ADMIN_OWNER, KeyTree.root(KeyTree.build(keys)));
        bytes32 hash = keccak256(abi.encodePacked(bytes2(0x1901), CHAIN_ADMIN_OWNER.domainSeparator(), forgedHash));
        vm.expectRevert(abi.encodeWithSelector(KeyNotInPool.selector, 0, ecrecover(hash, 27, r, s)));
        owner.approve(forgedHash, 0, 27, r, s, new bytes32[](0));
        assertFalse(owner.isKeyUsed(0));
    }

    function test_failedExecution_stillBurnsKeys() public {
        // A Safe call that reverts: swapping an address that isn't an owner.
        bytes memory failing = abi.encodeCall(Safe.swapOwner, (SENTINEL, address(0xdead), address(0xbeef)));
        bytes32 hash = safeTxHash(CHAIN_ADMIN_OWNER, address(CHAIN_ADMIN_OWNER), failing, CALL);
        (Call3[] memory calls, bytes memory signatures) =
            approvals(CHAIN_ADMIN_OWNER, safeTxStructHash(CHAIN_ADMIN_OWNER, address(CHAIN_ADMIN_OWNER), failing, CALL));
        Result[] memory results = MULTICALL3.aggregate3(
            append(calls, execCall(CHAIN_ADMIN_OWNER, address(CHAIN_ADMIN_OWNER), failing, signatures, true))
        );

        assertFalse(results[results.length - 1].success, "execution failed");
        address[] memory approvers = firstOwners(CHAIN_ADMIN_OWNER);
        for (uint256 i = 0; i < approvers.length; ++i) {
            OneTimeKeyOwner owner = OneTimeKeyOwner(approvers[i]);
            assertTrue(owner.isKeyUsed(0), "key burned");
            assertEq(CHAIN_ADMIN_OWNER.approvedHashes(address(owner), hash), 1, "approval kept");
        }
    }

    function test_securityCouncil_softFreezesInOneTransaction() public {
        uint256 validUntil = block.timestamp + 1 days;
        (Call3[] memory calls, address[] memory members, bytes[] memory signatures) =
            councilApprovals(softFreezeDigest(validUntil), 3);
        bytes memory freeze = abi.encodeCall(ISecurityCouncil.softFreeze, (validUntil, members, signatures));
        MULTICALL3.aggregate3(append(calls, Call3(address(SECURITY_COUNCIL), false, freeze)));
        assertEq(PROTOCOL_UPGRADE_HANDLER.protocolFrozenUntil(), block.timestamp + 12 hours);
    }

    function test_emergencyUpgradeBoard_executesInOneTransaction() public {
        Call[] memory upgradeCalls = new Call[](0);
        bytes32 salt = keccak256("one-time keys drill");
        bytes32 id = keccak256(abi.encode(UpgradeProposal(upgradeCalls, address(EMERGENCY_UPGRADE_BOARD), salt)));
        bytes32 councilDigest = typedDataHash(
            "EmergencyUpgradeBoard",
            address(EMERGENCY_UPGRADE_BOARD),
            keccak256(abi.encode(keccak256("ExecuteEmergencyUpgradeSecurityCouncil(bytes32 id)"), id))
        );
        bytes32 foundationDigest = typedDataHash(
            "EmergencyUpgradeBoard",
            address(EMERGENCY_UPGRADE_BOARD),
            keccak256(abi.encode(keccak256("ExecuteEmergencyUpgradeZKFoundation(bytes32 id)"), id))
        );

        (Call3[] memory calls, address[] memory members, bytes[] memory signatures) = councilApprovals(councilDigest, 6);
        (Call3[] memory foundationCalls, bytes memory foundationSignatures) =
            approvals(ZK_FOUNDATION, messageStructHash(foundationDigest));
        bytes memory execute = abi.encodeCall(
            IEmergencyUpgradeBoard.executeEmergencyUpgrade,
            (upgradeCalls, salt, abi.encode(members, signatures), foundationSignatures)
        );
        MULTICALL3.aggregate3(
            append(concat(calls, foundationCalls), Call3(address(EMERGENCY_UPGRADE_BOARD), false, execute))
        );
        assertEq(PROTOCOL_UPGRADE_HANDLER.upgradeState(id), 6, "upgrade done");
    }

    function test_RevertWhen_SignaturesAreNotSubmitted() public {
        Safe member = Safe(SECURITY_COUNCIL.members(0));
        bytes32 digest = softFreezeDigest(block.timestamp + 1 days);
        address[] memory approvers = sorted(firstOwners(member));

        // Approved-hash signatures count only once the keys' approvals ran on-chain.
        vm.expectRevert(bytes("GS025"));
        member.isValidSignature(digest, approvedSignatures(approvers));

        // Contract signatures make the Safe ask the owner, which has no isValidSignature.
        bytes memory staticPart;
        bytes memory dynamicPart;
        for (uint256 i = 0; i < approvers.length; ++i) {
            staticPart = abi.encodePacked(
                staticPart, uint256(uint160(approvers[i])), approvers.length * 65 + dynamicPart.length, uint8(0)
            );
            dynamicPart = abi.encodePacked(dynamicPart, uint256(0));
        }
        vm.expectRevert();
        member.isValidSignature(digest, abi.encodePacked(staticPart, dynamicPart));
    }
}
