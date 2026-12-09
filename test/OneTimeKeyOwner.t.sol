// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ISafe, OneTimeKeyOwner} from "../src/OneTimeKeyOwner.sol";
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
    function getMessageHash(bytes calldata message) external view returns (bytes32);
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
    function executeEmergencyUpgrade(Call[] calldata calls, bytes32 salt, bytes calldata scSignatures, bytes calldata zkfSignatures)
        external;
}

interface IProtocolUpgradeHandler {
    function protocolFrozenUntil() external view returns (uint256);
    function upgradeState(bytes32 id) external view returns (uint8);
}

interface IChainAdmin {
    function setUpgradeTimestamp(uint256 protocolVersion, uint256 upgradeTimestamp) external;
    function protocolVersionToUpgradeTimestamp(uint256 protocolVersion) external view returns (uint256);
}

/**
 * @dev On a mainnet fork, gives every owner of the 10 ZKsync governance Safes on Ethereum a OneTimeKeyOwner, then drives the
 *      real Security Council, Emergency Upgrade Board and Era Chain Admin with one-time keys. Signatures are collected off-chain
 *      and submitted with the action in one Multicall3 transaction. The Safes stay as they are (1.3.0 and 1.5.0); only their
 *      owners change. Needs MAINNET_RPC (an archive node); skipped without it.
 */
contract OneTimeKeyOwnerForkTest is Test {
    uint256 internal constant FORK_BLOCK = 26_556_705;
    uint256 internal constant POOL_SIZE = 16;
    uint256 internal constant COUNCIL_SIZE = 8;
    uint8 internal constant CALL = 0;
    uint8 internal constant DELEGATECALL = 1;
    address internal constant SENTINEL = address(0x1);
    address internal constant MULTI_SEND_CALL_ONLY = 0x40A2aCCbd92BCA938b02010E17A5b8929b49130D; // Safe 1.3.0
    IMulticall3 internal constant MULTICALL3 = IMulticall3(0xcA11bde05977b3631167028862bE2a173976CA11);

    ISecurityCouncil internal constant SECURITY_COUNCIL = ISecurityCouncil(0x29D2e773A31C07D375c50F0110422832bd044d08);
    IEmergencyUpgradeBoard internal constant EMERGENCY_UPGRADE_BOARD = IEmergencyUpgradeBoard(0x3DBD9c38cc4A0D380fE9E32ACE0D2b147aD29FF1);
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

    // --- Signers ---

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

    /// @dev The signer signs `hash` off-chain with their next key; returns the call anyone can submit.
    function signWithNextKey(OneTimeKeyOwner owner, bytes32 hash) internal returns (Call3 memory) {
        uint256 index = nextKey[owner]++;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKeys[owner][index], hash);
        bytes32[] memory proof = KeyTree.proof(KeyTree.build(pool[owner]), index);
        return Call3(address(owner), true, abi.encodeCall(OneTimeKeyOwner.approveHash, (hash, abi.encodePacked(r, s, v), proof)));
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
        safe.execTransaction(MULTI_SEND_CALL_ONLY, 0, data, DELEGATECALL, 0, 0, 0, address(0), address(0), approvedSignatures(approvers));
    }

    // --- Safe transactions and messages ---

    function safeTxHash(Safe safe, address to, bytes memory data, uint8 operation) internal view returns (bytes32) {
        return safe.getTransactionHash(to, 0, data, operation, 0, 0, 0, address(0), address(0), safe.nonce());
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

    /// @dev Off-chain: the first `threshold` signers of `safe` sign `hash`. Returns their approval calls and the signatures
    ///      the Safe will accept once those calls ran.
    function approvals(Safe safe, bytes32 hash) internal returns (Call3[] memory calls, bytes memory signatures) {
        address[] memory approvers = firstOwners(safe);
        calls = new Call3[](approvers.length);
        for (uint256 i = 0; i < approvers.length; ++i) {
            calls[i] = signWithNextKey(OneTimeKeyOwner(approvers[i]), hash);
        }
        signatures = approvedSignatures(approvers);
    }

    function execCall(Safe safe, address to, bytes memory data, bytes memory signatures, bool allowFailure)
        internal
        pure
        returns (Call3 memory)
    {
        bytes memory exec = abi.encodeCall(Safe.execTransaction, (to, 0, data, CALL, 0, 0, 0, address(0), address(0), signatures));
        return Call3(address(safe), allowFailure, exec);
    }

    /// @dev One transaction: every approval, then the Safe call.
    function execInOneGo(Safe safe, address to, bytes memory data) internal {
        (Call3[] memory calls, bytes memory signatures) = approvals(safe, safeTxHash(safe, to, data, CALL));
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

    // --- Governance ---

    function governanceSafes() internal view returns (Safe[] memory safes) {
        safes = new Safe[](COUNCIL_SIZE + 2);
        for (uint256 i = 0; i < COUNCIL_SIZE; ++i) {
            safes[i] = Safe(SECURITY_COUNCIL.members(i));
        }
        safes[COUNCIL_SIZE] = ZK_FOUNDATION;
        safes[COUNCIL_SIZE + 1] = CHAIN_ADMIN_OWNER;
    }

    /// @dev Off-chain approvals of `digest` by member Safes `[0, count)` of the Council, for its EIP-1271 checks.
    function councilApprovals(bytes32 digest, uint256 count)
        internal
        returns (Call3[] memory calls, address[] memory members, bytes[] memory signatures)
    {
        members = new address[](count);
        signatures = new bytes[](count);
        for (uint256 i = 0; i < count; ++i) {
            members[i] = SECURITY_COUNCIL.members(i);
            Call3[] memory memberCalls;
            (memberCalls, signatures[i]) = approvals(Safe(members[i]), Safe(members[i]).getMessageHash(abi.encode(digest)));
            calls = concat(calls, memberCalls);
        }
    }

    function typedDataHash(string memory name, address verifyingContract, bytes32 structHash) internal view returns (bytes32) {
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
            abi.encode(keccak256("SoftFreeze(uint256 nonce,uint256 validUntil)"), SECURITY_COUNCIL.softFreezeNonce(), validUntil)
        );
        return typedDataHash("SecurityCouncil", address(SECURITY_COUNCIL), structHash);
    }

    // --- Tests ---

    function test_migration_ChangesOnlyTheOwners() public {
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

    function test_chainAdminOwner_ActsInOneTransaction() public {
        execInOneGo(CHAIN_ADMIN_OWNER, address(ERA_CHAIN_ADMIN), abi.encodeCall(IChainAdmin.setUpgradeTimestamp, (31, 1_800_000_000)));
        assertEq(ERA_CHAIN_ADMIN.protocolVersionToUpgradeTimestamp(31), 1_800_000_000);

        // The next keys act again; the used ones can't.
        execInOneGo(CHAIN_ADMIN_OWNER, address(ERA_CHAIN_ADMIN), abi.encodeCall(IChainAdmin.setUpgradeTimestamp, (31, 1_900_000_000)));
        assertEq(ERA_CHAIN_ADMIN.protocolVersionToUpgradeTimestamp(31), 1_900_000_000);
    }

    function test_usedKey_Reverts() public {
        execInOneGo(CHAIN_ADMIN_OWNER, address(ERA_CHAIN_ADMIN), abi.encodeCall(IChainAdmin.setUpgradeTimestamp, (31, 1_800_000_000)));
        OneTimeKeyOwner owner = OneTimeKeyOwner(CHAIN_ADMIN_OWNER.getOwners()[0]);
        assertTrue(owner.isKeyUsed(pool[owner][0]));

        bytes32 hash = keccak256("anything");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKeys[owner][0], hash);
        bytes32[] memory proof = KeyTree.proof(KeyTree.build(pool[owner]), 0);
        vm.expectRevert(bytes("Key already used"));
        owner.approveHash(hash, abi.encodePacked(r, s, v), proof);
    }

    function test_keyOutsidePool_Reverts() public {
        OneTimeKeyOwner owner = OneTimeKeyOwner(CHAIN_ADMIN_OWNER.getOwners()[0]);
        bytes32 hash = keccak256("anything");
        (, uint256 stranger) = makeAddrAndKey("stranger");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(stranger, hash);
        bytes32[] memory proof = KeyTree.proof(KeyTree.build(pool[owner]), 0);
        vm.expectRevert(bytes("Key not in pool"));
        owner.approveHash(hash, abi.encodePacked(r, s, v), proof);
    }

    function test_failedExecution_StillBurnsKeys() public {
        // A Safe call that reverts: swapping an address that isn't an owner.
        bytes memory failing = abi.encodeCall(Safe.swapOwner, (SENTINEL, address(0xdead), address(0xbeef)));
        bytes32 hash = safeTxHash(CHAIN_ADMIN_OWNER, address(CHAIN_ADMIN_OWNER), failing, CALL);
        (Call3[] memory calls, bytes memory signatures) = approvals(CHAIN_ADMIN_OWNER, hash);
        Result[] memory results =
            MULTICALL3.aggregate3(append(calls, execCall(CHAIN_ADMIN_OWNER, address(CHAIN_ADMIN_OWNER), failing, signatures, true)));

        assertFalse(results[results.length - 1].success, "execution failed");
        address[] memory approvers = firstOwners(CHAIN_ADMIN_OWNER);
        for (uint256 i = 0; i < approvers.length; ++i) {
            OneTimeKeyOwner owner = OneTimeKeyOwner(approvers[i]);
            assertTrue(owner.isKeyUsed(pool[owner][0]), "key burned");
            assertEq(CHAIN_ADMIN_OWNER.approvedHashes(address(owner), hash), 1, "approval kept");
        }
    }

    function test_securityCouncil_SoftFreezesInOneTransaction() public {
        uint256 validUntil = block.timestamp + 1 days;
        (Call3[] memory calls, address[] memory members, bytes[] memory signatures) = councilApprovals(softFreezeDigest(validUntil), 3);
        bytes memory freeze = abi.encodeCall(ISecurityCouncil.softFreeze, (validUntil, members, signatures));
        MULTICALL3.aggregate3(append(calls, Call3(address(SECURITY_COUNCIL), false, freeze)));
        assertEq(PROTOCOL_UPGRADE_HANDLER.protocolFrozenUntil(), block.timestamp + 12 hours);
    }

    function test_emergencyUpgradeBoard_ExecutesInOneTransaction() public {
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
            approvals(ZK_FOUNDATION, ZK_FOUNDATION.getMessageHash(abi.encode(foundationDigest)));
        bytes memory execute = abi.encodeCall(
            IEmergencyUpgradeBoard.executeEmergencyUpgrade, (upgradeCalls, salt, abi.encode(members, signatures), foundationSignatures)
        );
        MULTICALL3.aggregate3(append(concat(calls, foundationCalls), Call3(address(EMERGENCY_UPGRADE_BOARD), false, execute)));
        assertEq(PROTOCOL_UPGRADE_HANDLER.upgradeState(id), 6, "upgrade done");
    }

    function test_unsubmittedSignatures_DontCount() public {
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
            staticPart = abi.encodePacked(staticPart, uint256(uint160(approvers[i])), approvers.length * 65 + dynamicPart.length, uint8(0));
            dynamicPart = abi.encodePacked(dynamicPart, uint256(0));
        }
        vm.expectRevert();
        member.isValidSignature(digest, abi.encodePacked(staticPart, dynamicPart));
    }
}
