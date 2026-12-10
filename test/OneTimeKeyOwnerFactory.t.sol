// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ISafe, OneTimeKeyOwner} from "../src/OneTimeKeyOwner.sol";
import {OneTimeKeyOwnerFactory} from "../src/OneTimeKeyOwnerFactory.sol";

contract OneTimeKeyOwnerFactoryTest is Test {
    OneTimeKeyOwnerFactory internal factory = new OneTimeKeyOwnerFactory();
    ISafe internal constant SAFE = ISafe(0x4e4943346848c4867F81dFb37c4cA9C5715A7828);
    bytes32 internal constant KEYS_ROOT = keccak256("keys root");

    function test_deploy_DeploysAtComputedAddress() public {
        address expected = factory.computeAddress(SAFE, KEYS_ROOT);
        assertEq(expected.code.length, 0);

        vm.expectEmit(address(factory));
        emit OneTimeKeyOwnerFactory.OwnerDeployed(OneTimeKeyOwner(expected), SAFE, KEYS_ROOT);
        OneTimeKeyOwner owner = factory.deploy(SAFE, KEYS_ROOT);

        assertEq(address(owner), expected);
        assertEq(address(owner.SAFE()), address(SAFE));
        assertEq(owner.KEYS_ROOT(), KEYS_ROOT);
        assertEq(keccak256(address(owner).code), keccak256(address(new OneTimeKeyOwner(SAFE, KEYS_ROOT)).code));
    }

    function test_deploy_ReturnsTheDeployedOwner() public {
        OneTimeKeyOwner first = factory.deploy(SAFE, KEYS_ROOT);

        // Someone deployed it first: a second deploy returns it, without failing or emitting again.
        vm.recordLogs();
        assertEq(address(factory.deploy(SAFE, KEYS_ROOT)), address(first));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    function test_deploy_SameResultWhoeverDeploys() public {
        address expected = factory.computeAddress(SAFE, KEYS_ROOT);
        vm.prank(makeAddr("anyone"));
        assertEq(address(factory.deploy(SAFE, KEYS_ROOT)), expected);
    }

    function test_computeAddress_DependsOnSafeAndRoot() public view {
        address owner = factory.computeAddress(SAFE, KEYS_ROOT);
        assertTrue(owner != factory.computeAddress(SAFE, keccak256("another root")));
        assertTrue(owner != factory.computeAddress(ISafe(address(0xbeef)), KEYS_ROOT));
    }
}
