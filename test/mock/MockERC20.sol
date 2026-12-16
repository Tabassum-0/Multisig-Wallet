// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @dev Minimal ERC-20 mock for testing.
 * Allows minting to any address — only for use in tests.
 */
contract MockERC20 {
    string public name;
    string public symbol;
    uint8 public decimals = 18;
    uint256 public totalSupply;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    constructor(string memory _name, string memory _symbol) {
        name = _name;
        symbol = _symbol;
    }

    function mint(address _to, uint256 _amount) external {
        balanceOf[_to] += _amount;
        totalSupply += _amount;
        emit Transfer(address(0), _to, _amount);
    }

    function transfer(address _to, uint256 _amount) external returns (bool) {
        require(balanceOf[msg.sender] >= _amount, "ERC20: insufficient balance");
        balanceOf[msg.sender] -= _amount;
        balanceOf[_to] += _amount;
        emit Transfer(msg.sender, _to, _amount);
        return true;
    }

    function approve(address _spender, uint256 _amount) external returns (bool) {
        allowance[msg.sender][_spender] = _amount;
        emit Approval(msg.sender, _spender, _amount);
        return true;
    }

    function transferFrom(address _from, address _to, uint256 _amount) external returns (bool) {
        require(balanceOf[_from] >= _amount, "ERC20: insufficient balance");
        require(allowance[_from][msg.sender] >= _amount, "ERC20: insufficient allowance");
        allowance[_from][msg.sender] -= _amount;
        balanceOf[_from] -= _amount;
        balanceOf[_to] += _amount;
        emit Transfer(_from, _to, _amount);
        return true;
    }
}

/**
 * @dev A mock ERC-20 that always returns false on transfer.
 * Used to test the TokenTransferFailed error path.
 */
contract FailingERC20 {
    function transfer(address, uint256) external pure returns (bool) {
        return false;
    }
    function balanceOf(address) external pure returns (uint256) {
        return 1000 ether;
    }
}

/**
 * @dev A contract that tries to re-enter the wallet on receive().
 * Used to test the reentrancy guard.
 */
contract ReentrantAttacker {
    address public target;
    uint256 public txIndex;
    bool public attacked;

    constructor(address _target) {
        target = _target;
    }

    function setTxIndex(uint256 _txIndex) external {
        txIndex = _txIndex;
    }

    receive() external payable {
        if (!attacked) {
            attacked = true;
            // Try to re-enter executeOnChainSigned — should revert with Reentrancy()
            (bool success,) = target.call(
                abi.encodeWithSignature("executeOnChainSigned(uint256)", txIndex)
            );
            // We don't care if it fails — we just want to confirm it does
            (success); // suppress unused variable warning
        }
    }
}
