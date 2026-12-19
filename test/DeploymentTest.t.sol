// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./helpers/MultiSigTestBase.sol";

/**
 * @title DeploymentTest
 * @dev Tests for constructor logic and initial state.
 */
contract DeploymentTest is MultiSigTestBase {

    event Deposit(address indexed sender, uint256 amount, uint256 balance);

    function test_Deploy_OwnersSetCorrectly() public view {
        address[] memory owners = wallet.getOwners();
        assertEq(owners.length, 3);
        assertEq(owners[0], owner1);
        assertEq(owners[1], owner2);
        assertEq(owners[2], owner3);
    }

    function test_Deploy_IsOwnerMapping() public view {
        assertTrue(wallet.isOwner(owner1));
        assertTrue(wallet.isOwner(owner2));
        assertTrue(wallet.isOwner(owner3));
        assertFalse(wallet.isOwner(nonOwner));
    }

    function test_Deploy_ThresholdSetCorrectly() public view {
        assertEq(wallet.threshold(), THRESHOLD);
    }

    function test_Deploy_TimelockSetCorrectly() public view {
        assertEq(wallet.timelockDelay(), TIMELOCK);
    }

    function test_Deploy_SpendingLimitSetCorrectly() public view {
        assertEq(wallet.spendingLimit(), SPEND_LIM);
        assertEq(wallet.spendingLimitPeriod(), SPEND_PER);
    }

    function test_Deploy_DomainSeparatorNonZero() public view {
        // Domain separator should be set (non-zero)
        assertTrue(wallet.DOMAIN_SEPARATOR() != bytes32(0));
    }

    function test_Deploy_NoncesStartAtZero() public view {
        assertEq(wallet.nonce(), 0);
    }

    // ── Revert cases ──────────────────────────────────────────

    function test_Deploy_Revert_NoOwners() public {
        address[] memory owners = new address[](0);
        vm.expectRevert(MultiSigWallet.InvalidOwner.selector);
        new MultiSigWallet(owners, 1, 0, 0, 0);
    }

    function test_Deploy_Revert_ThresholdZero() public {
        address[] memory owners = new address[](2);
        owners[0] = owner1; owners[1] = owner2;
        vm.expectRevert(
            abi.encodeWithSelector(MultiSigWallet.InvalidThreshold.selector, 0, 2)
        );
        new MultiSigWallet(owners, 0, 0, 0, 0);
    }

    function test_Deploy_Revert_ThresholdTooHigh() public {
        address[] memory owners = new address[](2);
        owners[0] = owner1; owners[1] = owner2;
        vm.expectRevert(
            abi.encodeWithSelector(MultiSigWallet.InvalidThreshold.selector, 5, 2)
        );
        new MultiSigWallet(owners, 5, 0, 0, 0);
    }

    function test_Deploy_Revert_ZeroAddressOwner() public {
        address[] memory owners = new address[](2);
        owners[0] = owner1;
        owners[1] = address(0); // invalid
        vm.expectRevert(MultiSigWallet.ZeroAddress.selector);
        new MultiSigWallet(owners, 1, 0, 0, 0);
    }

    function test_Deploy_Revert_DuplicateOwner() public {
        address[] memory owners = new address[](2);
        owners[0] = owner1;
        owners[1] = owner1; // duplicate
        vm.expectRevert(
            abi.encodeWithSelector(MultiSigWallet.AlreadyOwner.selector, owner1)
        );
        new MultiSigWallet(owners, 1, 0, 0, 0);
    }

    function test_Deploy_AcceptsETH_ViaReceive() public {
        vm.deal(address(this), 5 ether);
        uint256 before = address(wallet).balance;

        vm.expectEmit(true, false, false, true, address(wallet));
        emit Deposit(address(this), 1 ether, before + 1 ether);

        (bool ok,) = address(wallet).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(wallet).balance, before + 1 ether);
    }
    // ── Fuzz ──────────────────────────────────────────────────

    /// @dev Any valid threshold between 1 and 3 should deploy fine
    function testFuzz_Deploy_ValidThresholds(uint256 t) public {
        t = bound(t, 1, 3);
        address[] memory owners = new address[](3);
        owners[0] = owner1; owners[1] = owner2; owners[2] = owner3;
        MultiSigWallet w = new MultiSigWallet(owners, t, 0, 0, 0);
        assertEq(w.threshold(), t);
    }
}