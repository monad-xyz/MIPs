---
mip: 11
title: Automatic Priority Fee Distribution
description: Automatically distribute priority fees to delegators.
author: Category Labs (@category-labs)
discussions-to: https://forum.monad.xyz/t/mip-11-automatic-priority-fee-distribution/419
status: Review
type: Standards Track
category: Core
created: 2026-04-01
---

## Abstract

This MIP automatically distributes priority fees and other transfers accumulated in the distribution account to delegators rather than crediting them solely to the validator's beneficiary address.

## Motivation

Currently, priority fees are credited directly to a validator's beneficiary address. In principle, a validator could forward these fees to its delegators by calling `external_reward` on the staking contract. But doing so is operationally cumbersome — it requires each validator to run additional infrastructure to sweep the beneficiary balance, manage gas for the forwarding transaction, and handle the `DUST_THRESHOLD` minimum. In practice, most validators do not do this today, so priority fees accrue to the beneficiary rather than flowing through to delegators.

To ensure consistent compensation for all stakers without relying on per-validator tooling, this proposal introduces a mechanism that automatically distributes priority fees to delegators at the protocol level.

## Specification

### Constants

| Name | Value | Notes |
| --- | --- | --- |
| `STAKING_CA` | `0x0000000000000000000000000000000000001000` | Existing staking precompile. |
| `DISTRIBUTION_ACCOUNT` | `0x0000000000000000000000000000000000001003` | Plain account: no code, no private key. |
| `SYSTEM_SENDER` | `0x6f49a8F621353f12378d0046E7d7e4b9B249DC9e` | Existing system transaction sender. |
| `SYSCALL_REWARD` | `0x791bdcf3` | derived from `bytes4(keccak256("syscallReward(address)"))`. |
| `SYSCALL_DISTRIBUTE` | `0x2fafeb17` | derived from `bytes4(keccak256("syscallDistribute()"))`. |
| `DUST_THRESHOLD` | `10**9` wei (1 gwei) | Existing staking constant; the same minimum `external_reward` enforces. |

### Overview

Automated priority fee distribution has two components:

1. A new account, the `distribution account` at `DISTRIBUTION_ACCOUNT`, that captures priority fees and arbitrary user transfers. It has no code and no private key; it is a container for fees awaiting distribution.
2. A system transaction to the staking contract, inserted by consensus as the last transaction of every block and validated by execution. It calls `syscall_distribute` on the staking contract, which moves the balance accumulated in the distribution account into the corresponding validator pool, net of the validator's commission.

Responsibilities are split as follows:

- **Consensus** inserts the distribution system transaction.
- **Execution** validates it and credits priority fees to the distribution account.
- **Staking** holds the distribution logic (`syscall_distribute`).

The `beneficiary` remains settable by the block proposer, and within the execution context, `block.coinbase` continues to refer to the beneficiary address. This does not affect distribution: the validator pool credited by the system transaction is determined by the block's proposer, not by the beneficiary. The proposer is not configurable. Consensus sets `block_leader` in the block's `syscall_reward` to the current proposer, and all nodes verify that it matches when validating the block; `syscall_distribute` credits that same validator. A proposer therefore cannot redirect delegators' priority fees by changing the beneficiary.

### Execution Flow

The following changes are applied during block execution:

1. The beneficiary is still set by the block proposer and is still represented by `block.coinbase` in the execution context.
2. For each transaction, the priority fee is credited to the distribution account rather than to the beneficiary balance. The credit happens at the same point the beneficiary is credited today: at the end of each user transaction, after execution and refunds.
3. Every block ends with exactly one distribution system transaction (see [System Transaction](#system-transaction)).
4. The system transaction calls `syscall_distribute` on the staking contract. This function moves the distribution account's balance into the staking contract, credits the validator's commission, and distributes the remainder to the validator pool if it is at least `DUST_THRESHOLD`.
5. If the remainder is below `DUST_THRESHOLD`, it is burned. If the distribution account's balance is zero, the call is a no-op.

### System Transaction

The distribution is performed by a system transaction. Consensus inserts it and execution validates it. It follows the existing system transaction rules (see `syscall_reward`, `syscall_snapshot`, `syscall_on_epoch_change`), with the changes noted below.

**Insertion (consensus).** When constructing a block proposal, consensus appends exactly one distribution system transaction as the final transaction in the block, with `tx.to = STAKING_CA` and calldata encoding `syscallDistribute()`. It takes no arguments: the validator to credit is the proposer recorded by the block's `syscall_reward`. Because consensus and execution are decoupled, consensus does not know the post-execution balance of the distribution account when the block is proposed. Priority fees can be determined statically, but the account can also receive arbitrary transfers during execution. The system transaction is therefore included unconditionally, and zero or below-`DUST_THRESHOLD` balances are handled by `syscall_distribute` at execution time.

**Calldata.** The calldata is exactly 4 bytes: `tx.data == SYSCALL_DISTRIBUTE`. Any additional bytes are invalid.

**Block limits.** Like existing system transactions, the distribution system transaction counts toward the block's transaction limit (`tx_limit`) and byte limit; consensus reserves space for it before selecting user transactions. Since it has `gasLimit = 0`, it does not consume block gas.

**Position.** Existing system transactions must precede all user transactions. The distribution system transaction is the single exception: it must be the last transaction in the block, so that it observes every priority fee and transfer credited to the distribution account during the block.

**Reward dependency.** The distribution system transaction credits the same validator pool as the block's `syscall_reward`. A block that contains the distribution system transaction must therefore also contain a `syscall_reward` system transaction among its leading system transactions. Since every block ends with the distribution system transaction, `syscall_reward` is mandatory in every block.

**Gas accounting.** Like all system transactions, the distribution system transaction has `gasLimit = 0` and `gasUsed = 0`, and pays no fees. Its effect on block gas accounting is therefore fully determined at proposal time, so consensus can construct it, and execution can validate it, before any state transitions are computed. It always succeeds; it cannot revert.

**Validation (execution).** Before executing the block, execution validates the system transactions in it. A block that fails validation is invalid.

```python
def selector(tx):
    return tx.data[0:4]

def valid_distribute_calldata(tx):
    return tx.data == SYSCALL_DISTRIBUTE      # selector only, no arguments

# Per-transaction checks shared by all system transactions.
def static_validate_system_tx(tx, sender):
    assert sender == SYSTEM_SENDER
    assert tx.type == LEGACY                    # type 0x0, chain-id protected
    assert tx.to == STAKING_CA                  # all system txs, including syscall_distribute
    assert tx.gas_limit == 0
    assert tx.max_fee_per_gas == 0
    assert tx.max_priority_fee_per_gas == 0
    assert tx.authorization_list == []
    assert tx.nonce == state.get_nonce(SYSTEM_SENDER)

# Block-level ordering.
def static_validate_block_body(txs, senders):
    # 1. The block must end with exactly one distribution system tx.
    assert len(txs) >= 1
    last = txs[-1]
    assert senders[-1] == SYSTEM_SENDER
    assert valid_distribute_calldata(last)
    assert last.value == 0

    # 2. All other system txs form a prefix of the block (existing rule).
    body = txs[:-1]
    body_senders = senders[:-1]
    n = count_leading(body_senders, SYSTEM_SENDER)
    assert SYSTEM_SENDER not in body_senders[n:]

    # 3. syscall_distribute appears nowhere else.
    assert all(selector(tx) != SYSCALL_DISTRIBUTE for tx in body[:n])

    # 4. syscall_distribute credits the validator rewarded by syscall_reward,
    #    so the block must also include a reward system tx.
    assert any(selector(tx) == SYSCALL_REWARD for tx in body[:n])

    # 5. Existing rules for the leading system txs are unchanged
    #    (at most one reward, reward value <= 25 MON, ...).
```

**Calls from other senders.** `syscall_distribute` is not part of the staking contract's public interface, in the same way as `syscall_reward`, `syscall_snapshot` and `syscall_on_epoch_change`. A call with the `SYSCALL_DISTRIBUTE` selector from any sender other than `SYSTEM_SENDER`, whether a top-level transaction or a `*CALL` from a contract, hits the staking contract's fallback and reverts. The staking contract's existing call restrictions are unchanged: only `CALL` is accepted, and `STATICCALL`, `DELEGATECALL` and `CALLCODE` fail.

**Required changes to existing system transaction logic:**

1. Block validation currently rejects any system transaction after the first user transaction (`SystemTransactionNotFirstInBlock`). It must allow exactly one trailing `syscall_distribute` transaction.
2. System transaction dispatch must route the `SYSCALL_DISTRIBUTE` selector to `syscall_distribute` on the staking contract.
3. Block validation currently allows a block without a `syscall_reward` transaction. It must reject a block that contains `syscall_distribute` but no `syscall_reward`.

### Distribution Account

The distribution account has no code and no private key. It is a container for fees awaiting distribution; it exposes no functions and is never the target of the system transaction.

- **Credits.** Priority fees are credited to it by the protocol. Anyone can also send it MON: a `CALL` with value, a value-bearing transaction, or a `SELFDESTRUCT` naming it as beneficiary. Because it has no code, such calls behave as with any codeless account: the value is credited, any calldata is ignored, and `STATICCALL`, `DELEGATECALL` and `CALLCODE` to it execute no code.
- **Debits.** Its balance is debited only by `syscall_distribute`, inside the distribution system transaction (`tx.to = STAKING_CA`). This debit is a protocol-level state change, not an EVM transfer; the protocol is the authority for it, as with the block reward mint.
- **Reserve balance.** It is not subject to reserve balance checks: consensus applies them only to transaction senders, and execution does not apply them to system transactions.

### Staking Contract: `syscall_distribute`

`syscall_distribute` is added to the staking contract and is reachable only through the distribution system transaction (sender `SYSTEM_SENDER`):

```python
# On the staking contract (STAKING_CA).
def syscall_distribute():

    # 1. Move the distribution account's balance into the staking contract.
    total_balance = get_balance(DISTRIBUTION_ACCOUNT)
    if total_balance == 0:
        return
    set_balance(DISTRIBUTION_ACCOUNT, 0)

    # 2. The proposer recorded by this block's syscall_reward.
    val_id = proposer_val_id

    # 3. Load validator info. As in syscall_reward:
    #    - commission_rate comes from the consensus view (the snapshot active
    #      for this epoch), so the commission applied to a block cannot be
    #      changed mid-epoch;
    #    - auth_address comes from the execution view (the validator's current
    #      record), which is where the auth account's rewards are tracked.
    val_execution = val_execution(val_id)
    val_consensus = val_consensus(val_id)
    auth = delegator(val_id, val_execution.auth_address)

    # 4. Commission.
    commission_amount = (total_balance * val_consensus.commission_rate) // 10**18
    distribute_amount = total_balance - commission_amount

    # 5. Credit commission to the auth account (same path as syscall_reward).
    add_balance(STAKING_CA, commission_amount)
    apply_commission_to_auth_account(auth, commission_amount)

    # 6. Burn a remainder below DUST_THRESHOLD. It was already removed from
    #    the distribution account in step 1 and is not credited anywhere.
    if distribute_amount < DUST_THRESHOLD:
        return

    # 7. Distribute to the pool's reward accumulator and emit the event.
    add_balance(STAKING_CA, distribute_amount)
    distribute(val_id, distribute_amount)
    emit ValidatorRewarded(val_id, DISTRIBUTION_ACCOUNT, distribute_amount, current_epoch)
```

### Events

When `syscall_distribute` distributes to the pool, the staking contract emits the existing staking event:

```solidity
event ValidatorRewarded(uint64 indexed validatorId, address indexed from, uint256 amount, uint64 epoch);
```

- The emitting address is `STAKING_CA`.
- `from` is `DISTRIBUTION_ACCOUNT`. This lets consumers tell priority fee distributions apart from block rewards (`syscall_reward`) and `external_reward` calls without a separate event.
- `amount` is `distribute_amount`, the amount credited to the pool's delegators, net of commission. The commission is not included in the event.
- No event is emitted when the balance is zero or when the remainder is burned.

## Rationale

Priority fees are a component of validator revenue, and delegators should receive a share of this allocation in return for helping secure the network.

This design ensures:

1. Native inclusion of priority fees within staking rewards.
2. Elimination of any reliance on off-chain or external distribution logic.

**Why a system transaction.** An earlier design distributed the accumulated fees implicitly at the end of the block, with no transaction. It was rejected because it offered no place to emit `ValidatorRewarded`: distributions would have been invisible to existing reward-tracking code and inconsistent with how every other staking reward is reported. A system transaction gives the distribution a receipt, a call frame and an event, using infrastructure staking already has.

**Why the logic lives in staking.** The staking contract already implements system transactions, commission and the reward accumulator. Adding one system call to it changes the staking contract minimally, and avoids new infrastructure such as gas-free EVM execution for system transactions.

**Why a separate distribution account.** Accumulating fees in a dedicated account, rather than directly in the staking contract, keeps per-transaction fee credits out of staking state, and lets anyone contribute to the current block's distribution with a plain transfer.

**EIP-7708.** This MIP does not preclude emitting an [EIP-7708](https://eips.ethereum.org/EIPS/eip-7708) transfer log for the movement from `DISTRIBUTION_ACCOUNT` to `STAKING_CA`, if Monad adopts EIP-7708. Such a log would make the debit of the distribution account directly traceable.

## Backwards Compatibility

This change modifies the flow of priority fees: they will no longer appear in the balance of `block.coinbase` as a direct credit.

Because priority fees are now distributed to all delegators within a validator's pool, third-party delegation contracts may be affected. Such contracts will experience a dilution in their share of priority fees if users bypass the external contract and stake directly with the validator pool.

Every block now contains one more transaction and one more receipt.

## Security Considerations

**Accumulator precision.** `DUST_THRESHOLD` exists to guarantee a minimum decimal accuracy in the reward accumulator. Any distributable remainder below it is not distributed and is burned.


Edge cases to consider:

1. Blocks where the distribution account balance is zero still include the system transaction; `syscall_distribute` is a no-op, nothing is burned and no event is emitted.
2. Small fee amounts must be validated against `DUST_THRESHOLD`. Any distributable remainder below `DUST_THRESHOLD` is burned; the commission is still credited.

## Open Questions

1. **`tx.to` of the distribution system transaction.** This MIP sets `tx.to = STAKING_CA`, so the distribution account's balance is debited during a transaction that never calls it. The alternative is `tx.to = DISTRIBUTION_ACCOUNT`: the distribution account is "called" and in turn calls `STAKING_CA.distribute{value}`, which models the authority chain in ordinary EVM terms. The concern with the chosen design is that block explorers, tracers and balance-tracking tools may not expect an account's balance to decrease when it isn't touched. The cost of the alternative is a precompile-to-precompile call frame and a callable distribution account. Feedback from integrators is requested. Similar "pull" models for fees exist on other EVM chains.
2. **Burning vs. paying the validator.** A remainder below `DUST_THRESHOLD` is burned. An alternative is to send the whole amount to the validator's auth account in that case, which avoids reintroducing burning. Burning is kept here so that no new assumption is added to the accumulator math.
3. **Alternative implementations.** The distribution logic could live in an ordinary smart contract instead of the staking precompile, for example called by a scheduled transaction at the end of each block. That keeps the EVM's balance guarantees as a backstop, but needs gas-free EVM execution for system transactions or a finalized scheduled transaction spec.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
