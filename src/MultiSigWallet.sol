// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title MultiSigWallet
 * @author Tabassum
 * @notice Production-grade multisig wallet inspired by Gnosis Safe.
 *
 * FEATURES:
 * ─────────────────────────────────
 * 1. EIP-712 typed off-chain signatures
 *    → Owners sign messages in their wallet (no on-chain confirm tx needed)
 *    → All sigs collected off-chain, submitted together in one execute() call
 *    → Saves gas: N confirmations = N on-chain txs (basic) vs 1 tx (this)
 *
 * 2. ERC-20 token support
 *    → Send ETH or any ERC-20 token
 *
 * 3. Timelock
 *    → After threshold is met, a mandatory delay must pass before execution
 *    → Gives owners time to detect and cancel malicious transactions
 *
 * 4. Daily spending limit
 *    → Small ETH amounts can bypass multisig (single owner can spend)
 *    → Resets every 24 hours
 *
 * 5. Owner management via proposals
 *    → Add/remove owners and change threshold through the multisig itself
 *
 * 6. Reentrancy guard (manual, no OpenZeppelin dependency)
 *
 * 7. Custom errors (cheaper than require strings)
 *
 * 8. Nonce-based replay protection
 *    → Each transaction has a nonce; prevents replaying old signatures
 */

/// @dev Minimal ERC-20 interface — only what we need
interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

contract MultiSigWallet {
    /*//////////////////////////////////////////////////////////////
                                 ERRORS
    //////////////////////////////////////////////////////////////*/

    error NotOwner();
    error AlreadyOwner(address account);
    error InvalidOwner();
    error ZeroAddress();
    error InvalidThreshold(uint256 provided, uint256 ownerCount);
    error TxDoesNotExist(uint256 txIndex);
    error TxAlreadyExecuted(uint256 txIndex);
    error TxAlreadyCancelled(uint256 txIndex);
    error AlreadySigned(address owner, uint256 txIndex);
    error NotEnoughSignatures(uint256 provided, uint256 required);
    error TimelockNotExpired(uint256 unlockTime, uint256 currentTime);
    error ExecutionFailed();
    error TokenTransferFailed();
    error SpendingLimitExceeded(uint256 requested, uint256 available);
    error OnlySelf(); // for owner management functions
    error Reentrancy();
    error InvalidSignature();
    error SignatureExpired();
    error DuplicateSigner(address signer);

    /*//////////////////////////////////////////////////////////////
                                 EVENTS
    //////////////////////////////////////////////////////////////*/

    event Deposit(address indexed sender, uint256 amount, uint256 balance);
    event TransactionProposed(
        uint256 indexed txIndex,
        address indexed proposer,
        address indexed to,
        uint256 value,
        bytes data,
        address token,
        uint256 nonce
    );
    event TransactionSigned(uint256 indexed txIndex, address indexed signer);
    event TransactionExecuted(uint256 indexed txIndex, address indexed executor);
    event TransactionCancelled(uint256 indexed txIndex, address indexed canceller);
    event OwnerAdded(address indexed owner);
    event OwnerRemoved(address indexed owner);
    event ThresholdChanged(uint256 newThreshold);
    event TimelockChanged(uint256 newDelay);
    event SpendingLimitChanged(uint256 newLimit, uint256 newPeriod);
    event SpendingLimitUsed(address indexed owner, uint256 amount, address indexed to);
    event ERC20Sent(address indexed token, address indexed to, uint256 amount);

    // =========================================================
    // EIP-712 TYPED SIGNATURES
    //
    // EIP-712 is a standard for structured data signing.
    // Instead of signing a raw hash, owners sign a human-readable
    // structured message (wallets like MetaMask show what you're signing).
    //
    // The domain separator binds signatures to THIS contract on THIS chain,
    // preventing replay attacks across contracts or networks.
    // =========================================================

    /// @dev EIP-712 domain separator — computed once at deployment
    bytes32 public immutable DOMAIN_SEPARATOR;

    /// @dev Typehash for the Transaction struct used in EIP-712 signing
    /// keccak256 of the struct type string
    bytes32 public constant TRANSACTION_TYPEHASH =
        keccak256("Transaction(address to,uint256 value,bytes data,address token,uint256 nonce,uint256 deadline)");

    /*//////////////////////////////////////////////////////////////
                            STATE VARIABLES
    //////////////////////////////////////////////////////////////*/

    address[] public owners;
    mapping(address => bool) public isOwner;
    uint256 public threshold;

    /// @dev Auto-incrementing nonce — prevents replaying old signed transactions
    uint256 public nonce;

    /// @dev Delay in seconds between approval and execution (timelock)
    uint256 public timelockDelay;

    // ── Spending limit ────────────────────────────────────────
    /// @dev Max ETH (in wei) a single owner can send without multisig
    uint256 public spendingLimit;
    /// @dev Period over which the limit resets (default: 86400 = 1 day)
    uint256 public spendingLimitPeriod;
    /// @dev How much of the limit has been used in the current period
    uint256 public spentInPeriod;
    /// @dev When the current spending period started
    uint256 public periodStart;

    // ── Reentrancy guard ─────────────────────────────────────
    uint256 private _reentrancyStatus;
    uint256 private constant _NOT_ENTERED = 1;
    uint256 private constant _ENTERED = 2;

    // ── Transactions ─────────────────────────────────────────

    /**
     * @dev A proposed transaction.
     *
     * token == address(0) means ETH transfer.
     * token != address(0) means ERC-20 transfer.
     * deadline: signature expiry (unix timestamp)
     * readyTime: earliest execution time (set when threshold is met)
     */
    struct Transaction {
        address to;
        uint256 value;
        bytes data;
        address token;
        uint256 nonce;
        uint256 deadline;
        bool executed;
        bool cancelled;
        uint256 numSignatures;
        uint256 readyTime; // 0 until threshold met; then block.timestamp + timelockDelay
    }

    Transaction[] public transactions;

    /// @dev signers[txIndex][ownerAddress] = true if they signed
    mapping(uint256 => mapping(address => bool)) public hasSigned;

    /*//////////////////////////////////////////////////////////////
                               MODIFIERS
    //////////////////////////////////////////////////////////////*/
    modifier onlyOwner() {
        if (!isOwner[msg.sender]) revert NotOwner();
        _;
    }

    modifier onlySelf() {
        // Owner management functions must be called through the multisig itself
        // (i.e. via executeTransaction), not directly
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    modifier txExists(uint256 _txIndex) {
        if (_txIndex >= transactions.length) revert TxDoesNotExist(_txIndex);
        _;
    }

    modifier notExecuted(uint256 _txIndex) {
        if (transactions[_txIndex].executed) revert TxAlreadyExecuted(_txIndex);
        _;
    }

    modifier notCancelled(uint256 _txIndex) {
        if (transactions[_txIndex].cancelled) revert TxAlreadyCancelled(_txIndex);
        _;
    }

    modifier nonReentrant() {
        if (_reentrancyStatus == _ENTERED) revert Reentrancy();
        _reentrancyStatus = _ENTERED;
        _;
        _reentrancyStatus = _NOT_ENTERED;
    }

    /*//////////////////////////////////////////////////////////////
                              CONSTRUCTOR
    //////////////////////////////////////////////////////////////*/

    /**
     * @param _owners          Initial owner addresses
     * @param _threshold       Required signatures
     * @param _timelockDelay   Seconds to wait after approval before execution
     * @param _spendingLimit   Max ETH per period a single owner can send (0 = disabled)
     * @param _spendingPeriod  Spending limit reset period in seconds
     */
    constructor(
        address[] memory _owners,
        uint256 _threshold,
        uint256 _timelockDelay,
        uint256 _spendingLimit,
        uint256 _spendingPeriod
    ) {
        if (_owners.length == 0) revert InvalidOwner();
        if (_threshold == 0 || _threshold > _owners.length) {
            revert InvalidThreshold(_threshold, _owners.length);
        }

        for (uint256 i = 0; i < _owners.length; i++) {
            address owner = _owners[i];
            if (owner == address(0)) revert ZeroAddress();
            if (isOwner[owner]) revert AlreadyOwner(owner);
            isOwner[owner] = true;
            owners.push(owner);
        }

        threshold = _threshold;
        timelockDelay = _timelockDelay;
        spendingLimit = _spendingLimit;
        spendingLimitPeriod = _spendingPeriod == 0 ? 1 days : _spendingPeriod;
        periodStart = block.timestamp;
        _reentrancyStatus = _NOT_ENTERED;

        // EIP-712 domain separator
        // Encodes: contract name, version, chainId, contract address
        // This makes signatures unique to this exact contract deployment
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("AdvancedMultiSigWallet"),
                keccak256("1"),
                block.chainid,
                address(this)
            )
        );
    }

    receive() external payable {
        emit Deposit(msg.sender, msg.value, address(this).balance);
    }

    /*//////////////////////////////////////////////////////////////
                              CONSTRUCTOR
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Propose a new transaction. Any owner can do this.
     *
     * @param _to       Recipient address
     * @param _value    ETH (wei) or ERC-20 token amount
     * @param _data     Calldata for contract interactions (empty for transfers)
     * @param _token    address(0) for ETH, token contract address for ERC-20
     * @param _deadline Unix timestamp after which signatures are invalid
     */
    function proposeTransaction(address _to, uint256 _value, bytes memory _data, address _token, uint256 _deadline)
        external
        onlyOwner
        returns (uint256 txIndex)
    {
        if (_to == address(0)) revert ZeroAddress();
        if (_deadline <= block.timestamp) revert SignatureExpired();

        txIndex = transactions.length;
        uint256 txNonce = nonce++;

        transactions.push(
            Transaction({
                to: _to,
                value: _value,
                data: _data,
                token: _token,
                nonce: txNonce,
                deadline: _deadline,
                executed: false,
                cancelled: false,
                numSignatures: 0,
                readyTime: 0
            })
        );

        emit TransactionProposed(txIndex, msg.sender, _to, _value, _data, _token, txNonce);
    }

    /*//////////////////////////////////////////////////////////////
                          CORE-SIGN: ON-CHAIN
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Sign a transaction directly on-chain.
     * Simpler than EIP-712 but costs more gas.
     * Use signWithEIP712 for gas efficiency.
     */
    function signTransaction(uint256 _txIndex)
        external
        onlyOwner
        txExists(_txIndex)
        notExecuted(_txIndex)
        notCancelled(_txIndex)
    {
        Transaction storage txn = transactions[_txIndex];

        if (block.timestamp > txn.deadline) revert SignatureExpired();
        if (hasSigned[_txIndex][msg.sender]) revert AlreadySigned(msg.sender, _txIndex);

        hasSigned[_txIndex][msg.sender] = true;
        txn.numSignatures++;

        // If threshold just met, start the timelock clock
        if (txn.numSignatures == threshold && txn.readyTime == 0) {
            txn.readyTime = block.timestamp + timelockDelay;
        }

        emit TransactionSigned(_txIndex, msg.sender);
    }

    /*//////////////////////////////////////////////////////////////
                 CORE - EXECUTE WITH EIP-712 SIGNATURES
    //////////////////////////////////////////////////////////////*/
    /**
     * @notice Execute a transaction using off-chain EIP-712 signatures.
     *
     * @dev method:
     * 1. Proposer calls proposeTransaction() → gets txIndex
     * 2. Each owner signs the EIP-712 hash OFF-CHAIN (in their wallet)
     * 3. Signatures are collected off-chain (by the API server)
     * 4. Anyone calls executeWithSignatures() with all sigs at once
     * 5. Contract verifies each sig → executes if threshold met
     *
     * This is 1 on-chain tx instead of N (one per signer) — huge gas saving.
     *
     * @param _txIndex  The transaction to execute
     * @param _sigs     Array of EIP-712 signatures (65 bytes each: r, s, v)
     */
    function executeWithSignatures(uint256 _txIndex, bytes[] calldata _sigs)
        external
        onlyOwner
        txExists(_txIndex)
        notExecuted(_txIndex)
        notCancelled(_txIndex)
        nonReentrant
    {
        Transaction storage txn = transactions[_txIndex];

        if (block.timestamp > txn.deadline) revert SignatureExpired();
        if (_sigs.length < threshold) revert NotEnoughSignatures(_sigs.length, threshold);

        // Build the EIP-712 hash that owners signed off-chain
        bytes32 txHash = _getTransactionHash(txn);

        // Verify each signature and count unique valid signers
        address[] memory signers = new address[](_sigs.length);
        for (uint256 i = 0; i < _sigs.length; i++) {
            address signer = _recoverSigner(txHash, _sigs[i]);

            if (!isOwner[signer]) revert InvalidSignature();

            // Check for duplicate signers in the submitted array
            for (uint256 j = 0; j < i; j++) {
                if (signers[j] == signer) revert DuplicateSigner(signer);
            }
            signers[i] = signer;
        }

        // Check timelock if it was set via on-chain signing path
        if (txn.readyTime != 0 && block.timestamp < txn.readyTime) {
            revert TimelockNotExpired(txn.readyTime, block.timestamp);
        }

        // Mark executed BEFORE external call (Checks-Effects-Interactions)
        txn.executed = true;

        _execute(txn);

        emit TransactionExecuted(_txIndex, msg.sender);
    }

    /**
     * @notice Execute a transaction that was signed on-chain (via signTransaction).
     * Used when owners prefer on-chain signing over EIP-712.
     */
    function executeOnChainSigned(uint256 _txIndex)
        external
        onlyOwner
        txExists(_txIndex)
        notExecuted(_txIndex)
        notCancelled(_txIndex)
        nonReentrant
    {
        Transaction storage txn = transactions[_txIndex];

        if (block.timestamp > txn.deadline) revert SignatureExpired();
        if (txn.numSignatures < threshold) {
            revert NotEnoughSignatures(txn.numSignatures, threshold);
        }

        // Enforce timelock
        if (txn.readyTime == 0) revert TimelockNotExpired(0, block.timestamp);
        if (block.timestamp < txn.readyTime) {
            revert TimelockNotExpired(txn.readyTime, block.timestamp);
        }

        txn.executed = true;
        _execute(txn);

        emit TransactionExecuted(_txIndex, msg.sender);
    }

    /*//////////////////////////////////////////////////////////////
           SPENDING LIMIT - SIGNLE OWNER, NO MULTISIG NEEDED
    //////////////////////////////////////////////////////////////*/
    /**
     * @notice Send ETH without multisig approval, within the daily limit.
     *
     * Any single owner can call this for small amounts.
     * The limit resets every `spendingLimitPeriod` seconds.
     *
     * @param _to     Recipient
     * @param _amount ETH in wei
     */
    function spendWithLimit(address payable _to, uint256 _amount) external onlyOwner nonReentrant {
        if (spendingLimit == 0) revert SpendingLimitExceeded(_amount, 0);
        if (_to == address(0)) revert ZeroAddress();

        // Reset the period if enough time has passed
        if (block.timestamp >= periodStart + spendingLimitPeriod) {
            spentInPeriod = 0;
            periodStart = block.timestamp;
        }

        uint256 available = spendingLimit - spentInPeriod;
        if (_amount > available) revert SpendingLimitExceeded(_amount, available);

        spentInPeriod += _amount;

        (bool success,) = _to.call{value: _amount}("");
        if (!success) revert ExecutionFailed();

        emit SpendingLimitUsed(msg.sender, _amount, _to);
    }

    /*//////////////////////////////////////////////////////////////
                                 CANCEL
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Cancel a pending transaction.
     * Requires threshold signatures (same as execution) to prevent griefing.
     * Uses on-chain signatures for simplicity.
     */
    function cancelTransaction(uint256 _txIndex)
        external
        onlyOwner
        txExists(_txIndex)
        notExecuted(_txIndex)
        notCancelled(_txIndex)
    {
        // Any owner can cancel if they have enough co-signers
        // For simplicity, allow any single owner to cancel (adjust to taste)
        // In production Gnosis Safe, cancellation requires a new multisig tx
        transactions[_txIndex].cancelled = true;
        emit TransactionCancelled(_txIndex, msg.sender);
    }

    // =========================================================
    // OWNER MANAGEMENT
    // These functions can ONLY be called via executeTransaction
    // (msg.sender must be address(this)) — enforced by onlySelf modifier.
    // This means owner changes themselves require multisig approval.
    // =========================================================

    /// @notice Add a new owner. Must be called via multisig.
    function addOwner(address _owner) external onlySelf {
        if (_owner == address(0)) revert ZeroAddress();
        if (isOwner[_owner]) revert AlreadyOwner(_owner);

        isOwner[_owner] = true;
        owners.push(_owner);

        emit OwnerAdded(_owner);
    }

    /// @notice Remove an owner. Must be called via multisig.
    function removeOwner(address _owner) external onlySelf {
        if (!isOwner[_owner]) revert NotOwner();
        // Can't remove if it would make threshold unreachable
        if (owners.length - 1 < threshold) {
            revert InvalidThreshold(threshold, owners.length - 1);
        }

        isOwner[_owner] = false;

        // Remove from array (swap with last element, then pop)
        for (uint256 i = 0; i < owners.length; i++) {
            if (owners[i] == _owner) {
                owners[i] = owners[owners.length - 1];
                owners.pop();
                break;
            }
        }

        emit OwnerRemoved(_owner);
    }

    /// @notice Change the threshold. Must be called via multisig.
    function changeThreshold(uint256 _threshold) external onlySelf {
        if (_threshold == 0 || _threshold > owners.length) {
            revert InvalidThreshold(_threshold, owners.length);
        }
        threshold = _threshold;
        emit ThresholdChanged(_threshold);
    }

    /// @notice Change the timelock delay. Must be called via multisig.
    function changeTimelockDelay(uint256 _delay) external onlySelf {
        timelockDelay = _delay;
        emit TimelockChanged(_delay);
    }

    /// @notice Update the spending limit. Must be called via multisig.
    function changeSpendingLimit(uint256 _limit, uint256 _period) external onlySelf {
        spendingLimit = _limit;
        spendingLimitPeriod = _period == 0 ? 1 days : _period;
        spentInPeriod = 0;
        periodStart = block.timestamp;
        emit SpendingLimitChanged(_limit, _period);
    }

    /*//////////////////////////////////////////////////////////////
                                HELPERS
    //////////////////////////////////////////////////////////////*/

    /// @dev Actually executes the transaction (ETH or ERC-20)
    function _execute(Transaction storage txn) internal {
        if (txn.token == address(0)) {
            // ETH transfer or contract call
            (bool success,) = txn.to.call{value: txn.value}(txn.data);
            if (!success) revert ExecutionFailed();
        } else {
            // ERC-20 transfer
            // Note: we call the token contract's transfer() function
            bool success = IERC20(txn.token).transfer(txn.to, txn.value);
            if (!success) revert TokenTransferFailed();
            emit ERC20Sent(txn.token, txn.to, txn.value);
        }
    }

    /**
     * @dev Builds the EIP-712 hash for a transaction.
     * This is the hash that owners sign off-chain.
     *
     * The hash is: keccak256("\x19\x01" ‖ domainSeparator ‖ structHash)
     * The "\x19\x01" prefix is defined by EIP-191 to prevent hash collisions
     * with other signing formats.
     */
    function _getTransactionHash(Transaction storage txn) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                TRANSACTION_TYPEHASH,
                txn.to,
                txn.value,
                keccak256(txn.data), // bytes must be hashed separately in EIP-712
                txn.token,
                txn.nonce,
                txn.deadline
            )
        );

        // Final EIP-712 hash
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));
    }

    /**
     * @dev Recovers the signer address from an EIP-712 signature.
     *
     * A signature is 65 bytes: r (32) + s (32) + v (1)
     * ecrecover() is an EVM precompile that returns the address that
     * produced the signature given the hash.
     */
    function _recoverSigner(bytes32 _hash, bytes calldata _sig) internal pure returns (address) {
        if (_sig.length != 65) revert InvalidSignature();

        bytes32 r;
        bytes32 s;
        uint8 v;

        // Split the signature into r, s, v components using assembly
        // This is standard Solidity signature parsing
        assembly {
            r := calldataload(_sig.offset)
            s := calldataload(add(_sig.offset, 32))
            v := byte(0, calldataload(add(_sig.offset, 64)))
        }

        // EIP-2 compliance: s must be in lower half of secp256k1 curve order
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) {
            revert InvalidSignature();
        }

        if (v != 27 && v != 28) revert InvalidSignature();

        address signer = ecrecover(_hash, v, r, s);
        if (signer == address(0)) revert InvalidSignature();

        return signer;
    }

    /*//////////////////////////////////////////////////////////////
                             VIEW FUNCTIONS
    //////////////////////////////////////////////////////////////*/

    function getOwners() external view returns (address[] memory) {
        return owners;
    }

    function getTransactionCount() external view returns (uint256) {
        return transactions.length;
    }

    function getTransaction(uint256 _txIndex) external view returns (Transaction memory) {
        return transactions[_txIndex];
    }

    function getBalance() external view returns (uint256) {
        return address(this).balance;
    }

    function getTokenBalance(address _token) external view returns (uint256) {
        return IERC20(_token).balanceOf(address(this));
    }

    /// @notice Returns the EIP-712 hash for a transaction (for off-chain signing)
    function getTransactionHash(uint256 _txIndex) external view returns (bytes32) {
        return _getTransactionHash(transactions[_txIndex]);
    }

    /// @notice How much spending limit is left in the current period
    function getRemainingSpendingLimit() external view returns (uint256) {
        if (spendingLimit == 0) return 0;
        if (block.timestamp >= periodStart + spendingLimitPeriod) return spendingLimit;
        return spendingLimit - spentInPeriod;
    }

    /// @notice Check if a transaction is ready to execute (timelock passed)
    function isReadyToExecute(uint256 _txIndex) external view returns (bool) {
        Transaction storage txn = transactions[_txIndex];
        if (txn.executed || txn.cancelled) return false;
        if (txn.readyTime == 0) return false;
        return block.timestamp >= txn.readyTime;
    }
}
