// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Script} from "forge-std/Script.sol";
import {console} from "forge-std/console.sol";
import {MultiSigWallet} from "../src/MultiSigWallet.sol";

contract DeployMultiSig is Script {
    function run() external {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        vm.startBroadcast(deployerKey);

        address owner1 = vm.envAddress("OWNER1");
        address owner2 = vm.envAddress("OWNER2");
        address owner3 = vm.envAddress("OWNER3");

        address[] memory owners = new address[](3);
        owners[0] = owner1; owners[1] = owner2; owners[2] = owner3;

        MultiSigWallet wallet = new MultiSigWallet(
            owners,
            2,          // threshold
            1 hours,    // timelock delay
            0.5 ether,  // spending limit
            1 days      // spending period
        );

        vm.stopBroadcast();

        console.log("MultiSigWallet deployed to:", address(wallet));
        console.log("Add to .env: CONTRACT_ADDRESS=", address(wallet));
    }
}
