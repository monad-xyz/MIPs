---
mip: 18
title: Call Stack Introspection Opcodes
description: Add extension opcodes to inspect the depth and caller chain of the current call stack
author: Category Labs (@category-labs)
discussions-to: https://forum.monad.xyz/t/mip-18-callstackdepth-and-callern-call-stack-introspection-opcodes/556
status: Review
type: Standards Track
category: Core
created: 2026-09-24
requires: 7
---

## Abstract

This MIP allocates two extension opcodes under the `EXTENSION` (`0xAE`) mechanism defined in [MIP-7](./MIP-7.md). `CALLSTACKDEPTH` pushes the depth of the current call frame in the EVM call stack. `CALLERN` generalizes `CALLER`: it pops an index `n` and pushes the caller address `n` frames above the current frame. Both opcodes take no immediate arguments and have constant-time implementations.

## Motivation

### Identifying Users Behind Routers

Applications such as AMMs, referral systems or trading venues with tiered fee models may wish to determine the user on whose behalf a router or transaction aggregator is acting. The `ORIGIN` of a transaction identifies the end user only when that user is an EOA that submitted the transaction directly; it cannot be used when the user is a smart account, or when the transaction is submitted by a relayer, bundler or sponsor on the user's behalf. As a result, current implementations must rely on the entire call stack forwarding the transaction's user through calldata. This requires every intermediate contract to cooperate, and the forwarded value is an unverified claim made by the router.

With `CALLERN`, an application can instead read the user directly: if its immediate caller (`CALLERN(0)`) is a known router, the router's own caller (`CALLERN(1)`) is the user, and this extends hop by hop through a contiguous chain of known routers and aggregators.

### Reentrancy Protection

In *read-only reentrancy*, a contract (the producer) makes an external call while its state is temporarily inconsistent, and during that window a third-party contract (the consumer) reads derived values such as a price or exchange rate from it. Several 2023 exploits of lending protocols that used liquidity-pool prices as oracles followed this pattern.

Existing mitigations, including locks held in transient storage ([EIP-1153](https://eips.ethereum.org/EIPS/eip-1153)), require the producer to set a lock and expose it. Producers that are already deployed and cannot be upgraded cannot add such a lock, which leaves their consumers without a defence.

`CALLERN` lets a consumer enforce this protection without the producer's help: it iterates `n` from `0` to `CALLSTACKDEPTH` and reverts if `CALLERN(n)` equals the producer's address. Any external call made by the producer creates a frame whose caller is the producer, so every frame created by that call has the producer among its ancestors' callers and the check cannot miss it. Because callers can add frames but cannot remove ancestors, an attacker cannot evade the check. This is the sound, "revert if contract X is an ancestor" form of check described in [Security Considerations](#security-considerations). As a consequence, the consumer also reverts when reached through a legitimate callback from the producer, while the producer's state may be inconsistent.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in [RFC 2119](https://www.ietf.org/rfc/rfc2119.html) and [RFC 8174](https://www.ietf.org/rfc/rfc8174.html).

### Parameters

| Name                      | Value  |
| ------------------------- | ------ |
| `CALLSTACKDEPTH_SELECTOR` | `0x00` |
| `CALLERN_SELECTOR`        | `0x01` |
| `G_CALLSTACKDEPTH`        | 2      |
| `G_CALLERN`               | 2      |

### Extension Selectors

| Extended Opcode | Mnemonic         | Immediates | Stack Input | Stack Output |
| --------------- | ---------------- | ---------- | ----------- | ------------ |
| `0xAE 0x00`     | `CALLSTACKDEPTH` | None       | —           | `depth`      |
| `0xAE 0x01`     | `CALLERN`        | None       | `n`         | `caller`     |

Neither extended opcode is followed by argument bytes. The byte following the selector is decoded as the next instruction.

### Call Frames

A **call frame** is created for each message executed by the EVM: the top-level message of a transaction, and each message created by `CALL`, `CALLCODE`, `DELEGATECALL`, `STATICCALL`, `CREATE` and `CREATE2`. Calls to precompiled contracts create a frame for the purpose of depth accounting, but no code in that frame can observe it.

Let the frames active during execution be `F_0, F_1, ..., F_d`, where `F_0` is the frame of the transaction's top-level message and `F_d` is the currently executing frame. `d` is the **depth** of the current frame.

Let `sender(F_i)` be the value that `CALLER` returns when executed in frame `F_i`. In particular, `sender(F_0)` is the transaction origin, and for a frame created by `DELEGATECALL` or `CALLCODE`, `sender(F_i)` follows the existing semantics of `CALLER` in those frames.

### Opcode Semantics

#### `CALLSTACKDEPTH`

`CALLSTACKDEPTH` pushes `d` onto the stack.

#### `CALLERN`

`CALLERN` pops a 256-bit unsigned integer `n` from the stack, then:

- If `n <= d`, it pushes `sender(F_{d - n})` onto the stack, zero-extended to 32 bytes.
- Otherwise, it pushes `0` onto the stack.

As a result:

- `CALLERN(0)` is equivalent to `CALLER`.
- `CALLERN(CALLSTACKDEPTH)` is equivalent to `ORIGIN`.

### Gas Costs

`CALLSTACKDEPTH` costs `G_CALLSTACKDEPTH` gas. `CALLERN` costs `G_CALLERN` gas, regardless of the value of `n`. These costs apply to the complete extended opcode; no additional gas is charged for the `EXTENSION` prefix.

### Exceptional Conditions

Both opcodes are subject to the standard exceptional halting conditions for stack underflow, stack overflow and insufficient gas. `CALLERN` MUST NOT halt exceptionally because `n` is out of range.

## Rationale

### Frame Indexing

`CALLERN` is indexed so that `CALLERN(0)` coincides with `CALLER`, which makes the new opcode a strict generalization of the existing one. `CALLSTACKDEPTH` is 0-based, so that `CALLERN(CALLSTACKDEPTH)` coincides with `ORIGIN`, and no index is wasted.

### Out-of-Range Indices

An index above the current depth returns `0` rather than halting, following the precedent of `BLOCKHASH` for out-of-range lookups. This lets contracts probe the call stack without first reading its depth.

### Delegated Frames

`CALLERN` reports the same value that `CALLER` would report in each ancestor frame. As a result, `DELEGATECALL` and `CALLCODE` frames can cause the same address to appear at consecutive indices. This definition is the simplest one to specify and implement, and it ensures that every value returned by `CALLERN` was also observable by `CALLER` in some ancestor frame.

### Gas Costs

Both opcodes read state that an implementation already holds in memory for the duration of the transaction, and they can be implemented in constant time. Their cost therefore matches `CALLER` and `ADDRESS`.

### Encoding

Neither opcode needs immediate arguments, so neither uses the argument encodings defined in MIP-7. `CALLERN` takes its index from the stack instead of an immediate so that it can be computed at runtime (for example, from `CALLSTACKDEPTH`).

## Backwards Compatibility

Under MIP-7, the extended opcodes `0xAE 0x00` and `0xAE 0x01` currently behave like `INVALID`. Existing code that executes either sequence halts exceptionally today and will execute successfully after this MIP. Such code is not expected to exist in practice, because the sequences have never had defined behavior on Monad or Ethereum.

A trailing `EXTENSION` byte has no selector and must halt exceptionally, as [MIP-7](./MIP-7.md) specifies.

`JUMPDEST` analysis is unaffected.

## Test Cases

"Halts" means an exceptional halt that consumes all remaining gas. `S0`, `S1`, ... stand for `sender(F_0)`, `sender(F_1)`, ..., so `S0` is the transaction origin.

### Single Frame

In S1 to S10 the code is followed by `5F 52 60 20 5F F3` (`PUSH0 MSTORE PUSH1 32 PUSH0 RETURN`), so the frame returns the top stack item.

| # | Depth `d` | Code (hex) | Disassembly | Returns |
| --- | --- | --- | --- | --- |
| S1 | 5 | `AE 00` | `CALLSTACKDEPTH` | 5 |
| S2 | 3 | `5F AE 01` | `PUSH0 CALLERN` | `S3`, the value of `CALLER` |
| S3 | 3 | `60 01 AE 01` | `PUSH1 1 CALLERN` | `S2` |
| S4 | 3 | `60 02 AE 01` | `PUSH1 2 CALLERN` | `S1` |
| S5 | 3 | `60 03 AE 01` | `PUSH1 3 CALLERN` | `S0`, the value of `ORIGIN` |
| S6 | 3 | `60 04 AE 01` | `PUSH1 4 CALLERN` | 0 |
| S7 | 3 | `68 01 00 00 00 00 00 00 00 00 AE 01` | `PUSH9 0x010000000000000000 CALLERN` | 0 |
| S8 | 3 | `7F`, 32 bytes of `FF`, `AE 01` | `PUSH32 0xFF...FF CALLERN` | 0 |
| S9 | 1024 | `AE 00` | `CALLSTACKDEPTH` | 1024 |
| S10 | 1024 | `61 04 00 AE 01` | `PUSH2 1024 CALLERN` | `S0` |

### Gas and Stack

| # | Code (hex) | Disassembly | Gas | Expected |
| --- | --- | --- | --- | --- |
| G1 | `AE 00` | `CALLSTACKDEPTH` | 2 | Succeeds with 0 gas left |
| G2 | `AE 00` | `CALLSTACKDEPTH` | 1 | Halts: out of gas |
| G3 | `5F AE 01` | `PUSH0 CALLERN` | 4 | Succeeds with 0 gas left |
| G4 | `5F AE 01` | `PUSH0 CALLERN` | 3 | Halts: out of gas |
| G5 | `AE 01` | `CALLERN` | 100,000 | Halts: stack underflow |
| G6 | 1024 bytes of `5A`, `AE 00` | `GAS` 1024 times, `CALLSTACKDEPTH` | 100,000 | Halts: stack overflow |
| G7 | 1024 bytes of `5A`, `AE 01` | `GAS` 1024 times, `CALLERN` | 100,000 | Succeeds |
| G8 | `AE` | `EXTENSION` | 100,000 | Halts: an `EXTENSION` byte at the end of code has no selector, so it is not `CALLSTACKDEPTH` |

### Call Frames

Account `O` sends a transaction to contract `A`. `A` then:

1. executes `DELEGATECALL` to `B`, whose code executes `CALL` to `D`;
2. executes `CREATE`, which runs the init code of a new contract `E`;
3. executes `CALL` to `C`.

The code of `C` and `D`, and the init code of `E`, record these values:

| Frame | `CALLSTACKDEPTH` | `CALLERN(0)` | `CALLERN(1)` | `CALLERN(2)` |
| --- | --- | --- | --- | --- |
| `D` | 2 | `A` | `O` | `O` |
| `E` | 1 | `A` | `O` | 0 |
| `C` | 1 | `A` | `O` | 0 |

`D` sees `O` twice because `B` runs in a `DELEGATECALL` frame, where `CALLER` is `O`. `C` is at the same depth as that earlier `DELEGATECALL` frame, but `CALLERN(0)` in `C` is `C`'s own caller `A`.

## Security Considerations

### Authorization

`CALLERN` makes the identity of every ancestor caller available to a contract, not just its immediate caller. Using `CALLERN` for authorization inherits the weaknesses of authorizing with `ORIGIN`: an attacker who persuades a privileged account to call an attacker-controlled contract can relay calls that appear to originate from that account. Contracts should not use `CALLERN(n)` for `n > 0` for authorization.

Contracts that nonetheless inspect ancestors should note that arbitrary-depth ancestor checks are *asymmetric*; callers can insert frames but cannot remove them. This means that checks of the form "revert if contract X is an ancestor" are sound (the worst case being a false-positive revert), but checks of the form "allow if contract X is an ancestor" are *unsound* (the worst case being a false-positive trust assumption).

### Context-Dependent Behavior

Both opcodes let a contract behave differently depending on how it was reached. Tools that assume a contract's behavior depends only on its immediate caller, calldata and state, such as transaction simulation, account abstraction validation and static analysis, may need to account for this.

### Call Depth

`CALLSTACKDEPTH` exposes information that was previously only observable indirectly, by approaching the call depth limit. The 63/64 gas forwarding rule already makes the depth limit unreachable in practice, so this is not expected to create new griefing vectors.

## References

- [MIP-7: Extension Opcodes](./MIP-7.md)

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
