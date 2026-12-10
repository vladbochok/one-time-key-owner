// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ISafe, OneTimeKeyOwner} from "./OneTimeKeyOwner.sol";

/// @author Matter Labs
/// @custom:security-contact security@matterlabs.dev
/// @notice Deploys `OneTimeKeyOwner` contracts with CREATE2, at addresses that depend only on the Safe and the key pool.
/// @dev Anyone can deploy any owner contract: the result is the same whoever deploys it. A Safe owner is a genuine
/// `OneTimeKeyOwner` if `computeAddress(owner.SAFE(), owner.KEYS_ROOT())` returns its address.
contract OneTimeKeyOwnerFactory {
    /// @notice Emitted when the owner contract of `safe` for the pool `keysRoot` is deployed.
    event OwnerDeployed(OneTimeKeyOwner indexed owner, ISafe indexed safe, bytes32 keysRoot);

    /// @notice Deploys the owner contract of `safe` for the pool `keysRoot`, or returns it if it's already deployed.
    /// @dev Returning the existing contract keeps a batch that deploys it from failing when someone deployed it first.
    function deploy(ISafe safe, bytes32 keysRoot) external returns (OneTimeKeyOwner owner) {
        owner = OneTimeKeyOwner(computeAddress(safe, keysRoot));
        if (address(owner).code.length == 0) {
            emit OwnerDeployed(owner, safe, keysRoot);
            new OneTimeKeyOwner{salt: bytes32(0)}(safe, keysRoot);
        }
    }

    /// @notice Returns the address of the owner contract of `safe` for the pool `keysRoot`, deployed or not.
    function computeAddress(ISafe safe, bytes32 keysRoot) public view returns (address) {
        bytes32 initCodeHash = keccak256(bytes.concat(type(OneTimeKeyOwner).creationCode, abi.encode(safe, keysRoot)));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), bytes32(0), initCodeHash)))));
    }
}
