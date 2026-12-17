// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../../src/MultiSigWallet.sol";
import "../mocks/MockERC20.sol";

/**
 * @title MultiSigTestBase
 * @dev Shared setup, helpers, and EIP-712 utilities for all test contracts.
 *
 * Splitting tests across multiple files keeps each focused and readable.
 * This base contract is inherited by all test files.
 */
abstract contract MultiSigTestBase is Test {

    // ── Contracts ─────────────────────────────────────────────
    MultiSigWallet internal wallet;
    MockERC20 internal token;
    FailingERC20 internal failToken;

    // ── Owner keypairs ────────────────────────────────────────
    // vm.addr(privateKey) derives the address from a private key.
    // We need the private key to sign EIP-712 messages in tests.
    uint256 internal constant PK1 = 0xA11CE;
    uint256 internal constant PK2 = 0xB0B;
    uint256 internal constant PK3 = 0xCAFE;
    uint256 internal constant PK4 = 0xDEAD; // not an owner by default

    address internal owner1;
    address internal owner2;
    address internal owner3;
    address internal nonOwner;
    address internal recipient;

    // ── Default config ────────────────────────────────────────
    uint256 internal constant THRESHOLD = 2;
    uint256 internal constant TIMELOCK  = 1 hours;
    uint256 internal constant SPEND_LIM = 1 ether;
    uint256 internal constant SPEND_PER = 1 days;
    uint256 internal constant DEADLINE_OFFSET = 1 days; // deadline = now + this

    function setUp() public virtual {
        owner1   = vm.addr(PK1);
        owner2   = vm.addr(PK2);
        owner3   = vm.addr(PK3);
        nonOwner = vm.addr(PK4);
        recipient = makeAddr("recipient");

        address[] memory owners = new address[](3);
        owners[0] = owner1;
        owners[1] = owner2;
        owners[2] = owner3;

        wallet = new MultiSigWallet(
            owners,
            THRESHOLD,
            TIMELOCK,
            SPEND_LIM,
            SPEND_PER
        );

        // Fund the wallet
        vm.deal(address(wallet), 100 ether);

        // Deploy mock token and give wallet a balance
        token = new MockERC20("Mock USDC", "mUSDC");
        token.mint(address(wallet), 100_000e18);

        failToken = new FailingERC20();
    }


    // =========================================================
    // HELPERS
    // =========================================================

    /// @dev Propose a simple ETH transfer as owner1, return txIndex
    function _proposeETH(address to, uint256 value) internal returns (uint256) {
        vm.prank(owner1);
        return wallet.proposeTransaction(
            to, value, "", address(0), block.timestamp + DEADLINE_OFFSET
        );
    }

    /// @dev Propose an ERC-20 transfer as owner1, return txIndex
    function _proposeToken(address to, uint256 amount, address tkn) internal returns (uint256) {
        vm.prank(owner1);
        return wallet.proposeTransaction(
            to, amount, "", tkn, block.timestamp + DEADLINE_OFFSET
        );
    }

    /// @dev Have owner sign a tx on-chain
    function _sign(address owner, uint256 txIndex) internal {
        vm.prank(owner);
        wallet.signTransaction(txIndex);
    }

    /// @dev Sign and reach threshold with owner1 + owner2, then advance time past timelock
    function _reachThresholdAndTimelock(uint256 txIndex) internal {
        _sign(owner1, txIndex);
        _sign(owner2, txIndex);
        vm.warp(block.timestamp + TIMELOCK + 1);
    }

    /**
     * @dev Sign a transaction hash using a private key (for EIP-712 tests).
     *
     * vm.sign(privateKey, hash) returns (v, r, s).
     * We pack them into a 65-byte signature: r ++ s ++ v
     *
     * Note: Foundry's vm.sign produces v=27 or v=28 compatible sigs.
     */
    function _signHash(uint256 privateKey, bytes32 hash) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, hash);
        return abi.encodePacked(r, s, v);
    }

    /// @dev Build EIP-712 sigs for a transaction from two owners
    function _buildSigs(uint256 txIndex) internal view returns (bytes[] memory sigs) {
        bytes32 hash = wallet.getTransactionHash(txIndex);
        sigs = new bytes[](2);
        sigs[0] = _signHash(PK1, hash);
        sigs[1] = _signHash(PK2, hash);
    }

    /// @dev Build sigs from all three owners
    function _buildSigs3(uint256 txIndex) internal view returns (bytes[] memory sigs) {
        bytes32 hash = wallet.getTransactionHash(txIndex);
        sigs = new bytes[](3);
        sigs[0] = _signHash(PK1, hash);
        sigs[1] = _signHash(PK2, hash);
        sigs[2] = _signHash(PK3, hash);
    }
}
