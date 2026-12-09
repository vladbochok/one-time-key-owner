// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

// 0x30bba1b8
error DomainSeparatorMismatch(bytes32 expected, bytes32 actual);
// 0x8baa579f
error InvalidSignature();
// 0xc3004dfb
error KeyAlreadyUsed(uint256 index);
// 0x2b79887c
error KeyNotInPool(uint256 index, address key);
