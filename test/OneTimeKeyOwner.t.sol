// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ISafe, OneTimeKeyOwner} from "../src/OneTimeKeyOwner.sol";
import {KeyTree} from "./KeyTree.sol";

interface Safe is ISafe {
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
    function nonce() external view returns (uint256);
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
 *      real Security Council, Emergency Upgrade Board and Era Chain Admin with one-time keys. The Safes stay as they are
 *      (1.3.0 and 1.5.0); only their owners change. Needs MAINNET_RPC (an archive node); skipped without it.
 */
contract OneTimeKeyOwnerForkTest is Test {
    uint256 internal constant FORK_BLOCK = 26_556_705;
    uint256 internal constant POOL_SIZE = 16;
    uint256 internal constant COUNCIL_SIZE = 8;
    uint8 internal constant CALL = 0;
    uint8 internal constant DELEGATECALL = 1;
    address internal constant SENTINEL = address(0x1);
    address internal constant MULTI_SEND_CALL_ONLY = 0x40A2aCCbd92BCA938b02010E17A5b8929b49130D; // Safe 1.3.0

    ISecurityCouncil internal constant SECURITY_COUNCIL = ISecurityCouncil(0x29D2e773A31C07D375c50F0110422832bd044d08);
    IEmergencyUpgradeBoard internal constant EMERGENCY_UPGRADE_BOARD = IEmergencyUpgradeBoard(0x3DBD9c38cc4A0D380fE9E32ACE0D2b147aD29FF1);
    IProtocolUpgradeHandler internal constant PROTOCOL_UPGRADE_HANDLER =
        IProtocolUpgradeHandler(0xE30Dca3047B37dc7d88849dE4A4Dc07937ad5Ab3);
    Safe internal constant ZK_FOUNDATION = Safe(0xbC1653bd3829dfEc575AfC3816D4899cd103B51c);
    Safe internal constant CHAIN_ADMIN_OWNER = Safe(0x4e4943346848c4867F81dFb37c4cA9C5715A7828);
    IChainAdmin internal constant ERA_CHAIN_ADMIN = IChainAdmin(0x2cf3bD6a9056b39999F3883955E183F655345063);

    mapping(OneTimeKeyOwner => address[]) internal pool;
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

    /// @dev Stands in for a signer who derives `POOL_SIZE` addresses on a hardware wallet and publishes their root.
    function newKeyOwner(string memory label) internal returns (OneTimeKeyOwner owner) {
        address[] memory keys = new address[](POOL_SIZE);
        for (uint256 i = 0; i < POOL_SIZE; ++i) {
            keys[i] = makeAddr(string.concat(label, "/key", vm.toString(i)));
        }
        owner = new OneTimeKeyOwner(KeyTree.root(KeyTree.build(keys)));
        pool[owner] = keys;
    }

    /// @dev The signer's next key sends the approval itself.
    function approve(OneTimeKeyOwner owner, Safe safe, bytes32 hash) internal {
        uint256 index = nextKey[owner]++;
        bytes32[] memory proof = KeyTree.proof(KeyTree.build(pool[owner]), index);
        vm.prank(pool[owner][index]);
        owner.approveHash(safe, hash, proof);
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
            OneTimeKeyOwner owner = newKeyOwner(string.concat(vm.toString(address(safe)), "/", vm.toString(i)));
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
        exec(safe, MULTI_SEND_CALL_ONLY, data, DELEGATECALL, approvedSignatures(approvers));
    }

    // --- Safe transactions and messages ---

    function safeTxHash(Safe safe, address to, bytes memory data, uint8 operation) internal view returns (bytes32) {
        return safe.getTransactionHash(to, 0, data, operation, 0, 0, 0, address(0), address(0), safe.nonce());
    }

    function exec(Safe safe, address to, bytes memory data, uint8 operation, bytes memory signatures) internal {
        safe.execTransaction(to, 0, data, operation, 0, 0, 0, address(0), address(0), signatures);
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

    /// @dev Each signer of `safe` approves its transaction with their next key, then anyone executes it.
    function execWithKeys(Safe safe, address to, bytes memory data, uint8 operation) internal {
        bytes32 hash = safeTxHash(safe, to, data, operation);
        address[] memory approvers = firstOwners(safe);
        for (uint256 i = 0; i < approvers.length; ++i) {
            approve(OneTimeKeyOwner(approvers[i]), safe, hash);
        }
        exec(safe, to, data, operation, approvedSignatures(approvers));
    }

    /// @dev EIP-1271 for `safe`: signers approve the Safe's message hash of `digest`; returns the signatures for the verifier.
    function approveMessage(Safe safe, bytes32 digest) internal returns (bytes memory) {
        bytes32 messageHash = safe.getMessageHash(abi.encode(digest));
        address[] memory approvers = firstOwners(safe);
        for (uint256 i = 0; i < approvers.length; ++i) {
            approve(OneTimeKeyOwner(approvers[i]), safe, messageHash);
        }
        return approvedSignatures(approvers);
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
                assertEq(pool[OneTimeKeyOwner(owners[i])].length, POOL_SIZE, "owner is a OneTimeKeyOwner");
            }
            // The old keys can't approve anything any more.
            vm.expectRevert(bytes("GS030"));
            vm.prank(ownersBefore[safe][0]);
            safe.approveHash(keccak256("anything"));
        }
    }

    function test_chainAdminOwner_ActsOnceWithEachKey() public {
        execWithKeys(
            CHAIN_ADMIN_OWNER, address(ERA_CHAIN_ADMIN), abi.encodeCall(IChainAdmin.setUpgradeTimestamp, (31, 1_800_000_000)), CALL
        );
        assertEq(ERA_CHAIN_ADMIN.protocolVersionToUpgradeTimestamp(31), 1_800_000_000);

        OneTimeKeyOwner owner = OneTimeKeyOwner(CHAIN_ADMIN_OWNER.getOwners()[0]);
        address usedKey = pool[owner][0];
        bytes32[] memory proof = KeyTree.proof(KeyTree.build(pool[owner]), 0);
        assertTrue(owner.isKeyUsed(usedKey));
        vm.expectRevert(bytes("Key already used"));
        vm.prank(usedKey);
        owner.approveHash(CHAIN_ADMIN_OWNER, keccak256("anything"), proof);

        // The next keys work.
        execWithKeys(
            CHAIN_ADMIN_OWNER, address(ERA_CHAIN_ADMIN), abi.encodeCall(IChainAdmin.setUpgradeTimestamp, (31, 1_900_000_000)), CALL
        );
        assertEq(ERA_CHAIN_ADMIN.protocolVersionToUpgradeTimestamp(31), 1_900_000_000);
    }

    function test_securityCouncil_SoftFreezesWithApprovedHashes() public {
        uint256 validUntil = block.timestamp + 1 days;
        bytes32 digest = softFreezeDigest(validUntil);
        address[] memory members = new address[](3);
        bytes[] memory signatures = new bytes[](3);
        for (uint256 i = 0; i < members.length; ++i) {
            members[i] = SECURITY_COUNCIL.members(i);
            signatures[i] = approveMessage(Safe(members[i]), digest);
        }
        SECURITY_COUNCIL.softFreeze(validUntil, members, signatures);
        assertEq(PROTOCOL_UPGRADE_HANDLER.protocolFrozenUntil(), block.timestamp + 12 hours);
    }

    function test_emergencyUpgradeBoard_ExecutesWithApprovedHashes() public {
        Call[] memory calls = new Call[](0);
        bytes32 salt = keccak256("one-time keys drill");
        bytes32 id = keccak256(abi.encode(UpgradeProposal(calls, address(EMERGENCY_UPGRADE_BOARD), salt)));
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

        address[] memory members = new address[](6);
        bytes[] memory signatures = new bytes[](6);
        for (uint256 i = 0; i < members.length; ++i) {
            members[i] = SECURITY_COUNCIL.members(i);
            signatures[i] = approveMessage(Safe(members[i]), councilDigest);
        }
        bytes memory foundationSignatures = approveMessage(ZK_FOUNDATION, foundationDigest);

        EMERGENCY_UPGRADE_BOARD.executeEmergencyUpgrade(calls, salt, abi.encode(members, signatures), foundationSignatures);
        assertEq(PROTOCOL_UPGRADE_HANDLER.upgradeState(id), 6, "upgrade done");
    }

    function test_offChainSignatures_Fail() public {
        Safe member = Safe(SECURITY_COUNCIL.members(0));
        bytes32 digest = softFreezeDigest(block.timestamp + 1 days);
        address[] memory approvers = sorted(firstOwners(member));

        // Approved-hash signatures count only after the keys approved on-chain.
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

    function test_keyOutsidePool_Reverts() public {
        OneTimeKeyOwner owner = OneTimeKeyOwner(CHAIN_ADMIN_OWNER.getOwners()[0]);
        bytes32[] memory proof = KeyTree.proof(KeyTree.build(pool[owner]), 0);
        address stranger = makeAddr("stranger");
        vm.expectRevert(bytes("Key not in pool"));
        vm.prank(stranger);
        owner.approveHash(CHAIN_ADMIN_OWNER, keccak256("anything"), proof);
    }

    function test_oneOwnerForTwoSafes_UsesEachKeyOnce() public {
        OneTimeKeyOwner shared = newKeyOwner("shared");
        Safe[2] memory safes = [CHAIN_ADMIN_OWNER, ZK_FOUNDATION];
        for (uint256 s = 0; s < safes.length; ++s) {
            address replaced = safes[s].getOwners()[0];
            execWithKeys(safes[s], address(safes[s]), abi.encodeCall(Safe.swapOwner, (SENTINEL, replaced, address(shared))), CALL);
        }

        // Key 0 approves on the Chain Admin owner, and can't approve on the Foundation.
        execWithKeys(
            CHAIN_ADMIN_OWNER, address(ERA_CHAIN_ADMIN), abi.encodeCall(IChainAdmin.setUpgradeTimestamp, (31, 1_800_000_000)), CALL
        );
        bytes32[] memory proof = KeyTree.proof(KeyTree.build(pool[shared]), 0);
        vm.expectRevert(bytes("Key already used"));
        vm.prank(pool[shared][0]);
        shared.approveHash(ZK_FOUNDATION, keccak256("anything"), proof);

        // Its next key does.
        uint256 nonce = ZK_FOUNDATION.nonce();
        execWithKeys(ZK_FOUNDATION, address(ZK_FOUNDATION), "", CALL);
        assertEq(ZK_FOUNDATION.nonce(), nonce + 1);
    }
}
