---
mip: 27
title: ML-DSA Verification Precompiles
description: Add precompiles that verify FIPS 204 ML-DSA signatures at all three parameter sets
author: QEDK (@qedk)
discussions-to: https://forum.monad.xyz/t/mip-27-ml-dsa-verification-precompiles/677
status: Review
type: Standards Track
category: Core
created: 2026-12-04
---

## Abstract

This MIP adds three precompiles, `VERIFY_MLDSA44`, `VERIFY_MLDSA65` and `VERIFY_MLDSA87`, at addresses `0x1004`, `0x1005` and `0x1006`. Each verifies an ML-DSA (FIPS 204) post-quantum signature for the parameter set in its name.

The input is `pubkey ++ signature ++ message` in the standard FIPS 204 encodings, with no length fields. The output is a 32-byte word: 1 for a valid signature, 0 otherwise. The precompiles never revert. Gas is a base cost per parameter set plus a charge per 32-byte word of message.

The interface matches [MIP-24](MIP-24.md) (SLH-DSA), so the two post-quantum verifiers are called the same way.

## Motivation

Monad accounts and contracts authenticate with secp256k1 and, through the EIP-7951 precompile, secp256r1. Both rest on the elliptic-curve discrete logarithm problem, which a large enough quantum computer solves. Contracts have no protocol-level way to verify a post-quantum signature today.

MIP-24 proposes SLH-DSA-SHA2-128s. Its security depends only on SHA-256, which makes it the conservative choice, but signatures are 7,856 bytes and signing is slow. It fits recovery and rotation keys, not a key that signs every transaction.

ML-DSA is the general-purpose scheme. It is NIST's primary post-quantum signature standard, its signatures are 2,420 to 4,627 bytes, and it is what HSMs, cloud KMS products, TLS stacks and hardware wallets are shipping first. A smart account with a post-quantum day-to-day key will, in practice, hold an ML-DSA key.

Verifying ML-DSA in EVM bytecode is too expensive. The cheapest published Solidity verifier for ML-DSA-44, Fireblocks' `evm-ml-dsa-verifier`, measures about 1.23M gas of execution per verification. It also does not take the standard key: it reads a 20,545-byte pre-expanded key that must first be deployed as contract code, at about 4.1M gas per key. A native verifier takes 16 to 41 µs.

| Transaction gas | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- | --- |
| Key and signature (bytes) | 3,732 | 5,261 | 7,219 |
| With precompile, excluding calldata floor | 86,712 | 115,176 | 151,504 |
| With precompile, including calldata floor | 170,280 | 231,440 | 309,760 |
| Without precompile, excluding calldata floor | ~1.2M | n/a | n/a |
| Without precompile, including calldata floor | ~1.2M | n/a | n/a |

The table makes these assumptions:

- The message is empty, and the transaction is sent directly to the precompile, so the calldata is exactly the key and signature with no ABI encoding and no wrapper contract.
- Every calldata byte is counted as non-zero.
- The transaction pays 21,000 base gas and 16 gas per calldata byte.
- The EIP-7623 calldata floor is 21,000 gas plus 40 gas per non-zero byte.

Excluding the floor, a precompile row is `21,000 + 16 × bytes + GAS_BASE`. Including it, the row is the larger of that figure and `21,000 + 40 × bytes`. The floor is the larger of the two in all three columns.

The rows without the precompile add 21,000 gas and the calldata of the 2,420-byte signature alone (38,720 gas) to the 1.23M figure, because that verifier reads its key from code. They leave out the one-time key deployment. No comparable figure is published for ML-DSA-65 or ML-DSA-87.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

This MIP pertains to changes to the execution daemon only.

### FIPS 204

ML-DSA is specified in NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard*, published August 13, 2024 (doi:10.6028/NIST.FIPS.204). Every algorithm number in this document refers to that publication.

FIPS 204 here means the final standard. The initial public draft of August 2023 (FIPS 204 ipd) and CRYSTALS-Dilithium are different schemes. Among other changes, they hash the message without the `M'` prefix defined below.

### Definitions

This section explains the notation and the FIPS 204 terms and symbols used below.

- `a ++ b` is the concatenation of the byte arrays `a` and `b`.
- `SHAKE256(x, n)` is the first `n` bytes of the SHAKE256 output on the byte array `x` (FIPS 202).

A public key has two fields and a signature has three:

```
pubkey    = ρ ++ t1
signature = c̃ ++ z ++ h
```

ML-DSA works on polynomials. Here a polynomial is a block of 256 integers, called coefficients.

- **Pure mode**: the default ML-DSA mode, which signs the message itself. **HashML-DSA** is a separate mode that signs a digest of the message. Its signatures do not verify in pure mode.
- **Context** (`ctx`): an optional string of up to 255 bytes that signer and verifier must agree on, used to keep signatures for different purposes apart. These precompiles fix it to the empty string.
- **`M'`**: the message as it is hashed, behind a prefix: a mode byte (`0x00` for pure, `0x01` for HashML-DSA), the context length, and the context. Here `M' = 0x00 ++ 0x00 ++ message`.
- **`tr`**: a 64-byte hash of the public key, `tr = SHAKE256(pubkey, 64)`.
- **μ**: the 64-byte digest that is actually signed, `μ = SHAKE256(tr ++ M', 64)`. Through `tr` it commits to the public key as well as the message. An **externally computed μ** is one the caller hashes itself and passes in place of the message. These precompiles always compute μ from the message.
- **ρ**: a 32-byte seed. The verifier expands it into the scheme's public matrix, so the key does not carry the matrix.
- **t1**: the signer's public value, stored rounded to save space.
- **c̃**: a hash of μ and the signer's commitment. The verifier recomputes it from the public key, the message, z and h, and accepts only if the two match.
- **z**: the signer's response, a list of signed coefficients. The **z region** is the signature bytes that hold them, at 18 bits each for ML-DSA-44 and 20 bits each for the other two sets.
- **‖z‖∞ ≥ γ1 − β**: "some coefficient of z is too large". ‖z‖∞ is the largest absolute value among the coefficients of z. γ1 − β is a fixed limit per parameter set (γ1 bounds the signer's random mask, β the secret key's contribution) that an honest signer always stays below. Security depends on z being small.
- **h** (hint): a short list of coefficient positions that lets the verifier correct for the rounding in t1. It is stored as position bytes per polynomial, then a running count per polynomial. Unused position bytes are zero.
- **ω**: the maximum number of positions the hint may hold.
- **⊥**: FIPS 204's symbol for failure. A function that returns ⊥ found its input malformed.

|  | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- | --- |
| ρ (bytes) | 32 | 32 | 32 |
| t1 (bytes) | 1,280 | 1,920 | 2,560 |
| c̃ (bytes) | 32 | 48 | 64 |
| z region (bytes) | 2,304 | 3,200 | 4,480 |
| h (bytes) | 84 | 61 | 83 |
| ω | 80 | 55 | 75 |
| γ1 − β | 130,994 | 524,092 | 524,168 |

### Constants

| Name | `VERIFY_MLDSA44` | `VERIFY_MLDSA65` | `VERIFY_MLDSA87` |
| --- | --- | --- | --- |
| Address | `0x0000000000000000000000000000000000001004` | `0x0000000000000000000000000000000000001005` | `0x0000000000000000000000000000000000001006` |
| FIPS 204 parameter set | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| NIST security category | 2 | 3 | 5 |
| `PK_LEN` (bytes) | 1,312 | 1,952 | 2,592 |
| `SIG_LEN` (bytes) | 2,420 | 3,309 | 4,627 |
| `MIN_INPUT` = `PK_LEN + SIG_LEN` (bytes) | 3,732 | 5,261 | 7,219 |
| `GAS_BASE` | 6,000 | 10,000 | 15,000 |
| `GAS_PER_WORD` | 16 | 16 | 16 |

### Input

Let `L` be the input length in bytes. The input is the concatenation:

```
pubkey ++ signature ++ message
```

- `pubkey` is `input[0 : PK_LEN]`, the public key in the FIPS 204 encoding (`pkEncode`, Algorithm 22).
- `signature` is `input[PK_LEN : MIN_INPUT]`, the signature in the FIPS 204 encoding (`sigEncode`, Algorithm 26).
- `message` is `input[MIN_INPUT : L]`, the raw message. It MAY be empty.

There are no length fields, selectors or padding. The message length is `L - MIN_INPUT`.

### Output

A call has one of three outcomes:

| Result | Call status | Return data |
| --- | --- | --- |
| Failure | 1 | `0x0000000000000000000000000000000000000000000000000000000000000000` |
| Success | 1 | `0x0000000000000000000000000000000000000000000000000000000000000001` |
| Out of gas | 0 | empty (0 bytes) |

A call with enough gas succeeds and returns exactly 32 bytes, and only one of the two values above:

- If `L < MIN_INPUT`, it MUST return the failure value.
- Otherwise it MUST return the success value if verification, as defined below, accepts, and the failure value if it rejects.

The precompile MUST NOT revert for any input. The result MUST depend only on the input bytes.

The only abnormal outcome is running out of gas (see § Gas). It is not a failure value: the call itself fails, with call status 0, and returns no data. The failure value is a successful call that returns 32 zero bytes.

### Verification

The precompile computes `ML-DSA.Verify(pubkey, message, signature, ctx)` as specified in FIPS 204 Algorithm 3, with `ctx` the empty string and the parameter set of the called address. Equivalently, it computes `ML-DSA.Verify_internal(pubkey, M', signature)` (Algorithm 8) with

```
M' = 0x00 ++ 0x00 ++ message
```

FIPS 204 defines the message as a bit string. These precompiles use its byte-oriented interface: `message` and `M'` are byte arrays, and `tr` and μ are computed with byte-oriented SHAKE256 as given in § Definitions. A message that is not a whole number of bytes cannot be expressed.

Implementations MUST return the failure value when any of the following holds:

1. **Malformed hint.** `HintBitUnpack` (Algorithm 21) returns ⊥. This happens when the positions within a polynomial are not strictly increasing, when a running count decreases or exceeds ω, or when an unused position byte is non-zero.
2. **Response too large.** `‖z‖∞ ≥ γ1 − β`.
3. **Hash mismatch.** The recomputed hash differs from `c̃`.

The hint is the only field that can be malformed. Every `PK_LEN`-byte string decodes as a public key, so the key is not validated beyond its length, and every bit pattern in the z region decodes as a valid z.

The precompile does not accept a context string, a HashML-DSA signature or an externally computed μ. A signature made with a non-empty context returns the failure value.

### Gas

```python
words = (max(0, L - MIN_INPUT) + 31) // 32
gas   = GAS_BASE + GAS_PER_WORD * words
```

The cost depends only on the called address and `L`. It MUST be charged in full before any verification work, including the length check, so an input shorter than `MIN_INPUT` costs exactly `GAS_BASE`.

If the gas available to the call is less than this cost, the call fails as it does for any other precompile: the calling opcode pushes 0, all gas passed to the call is consumed, and the return data is empty (0 bytes).

### Call semantics

- Calls made with `CALL`, `CALLCODE`, `DELEGATECALL` and `STATICCALL` behave identically. The precompiles themselves read and write no state.
- Value does not affect the result, but the ordinary EVM value-transfer rules still apply to the call. A `CALL` with non-zero value credits that value to the precompile address, as it does for the precompiles at `0x01` to `0x11`. No code and no key controls the address, so the value is locked permanently.
- The three addresses are warm at the start of every transaction, as for other precompiles under EIP-2929.
- An EIP-7702 delegation to one of these addresses is treated as a delegation to empty code, as EIP-7702 specifies for precompiles.

### Activation

The precompiles activate on Monad Testnet and Monad Mainnet at the timestamps set by the Hardfork Meta MIP that includes this MIP.

## Rationale

### Same interface as MIP-24, byte-compatible with EIP-8355

The input layout, the 32-byte result and the never-revert rule are those of MIP-24. A contract that supports both schemes uses one call pattern and differs only in address and lengths.

The input and output are also byte-identical to EIP-8355, which proposes the same three verifiers for Ethereum, so a verifier contract ports by changing an address constant. This MIP differs from it in three ways:

- **Addresses.** `0x1004` to `0x1006` in place of `0x12` to `0x14`. [MIP-25](./MIP-25.md) places a precompile specified by a MIP in the Monad precompile range.
- **Gas constants.** The base is 6,000, 10,000 and 15,000 gas in place of 6,500, 9,000 and 13,500, and the per-word charge is 16 in place of 6. Both are set from measurements against Monad's `ECRECOVER` (see § Gas).
- **AVX2.** The Monad client requires AVX2, so the constants price a vectorised verifier. That is why the precompiles cost less here relative to `ECRECOVER`.

| 32-byte message | EIP-8355 (gas) | This MIP (gas) | EIP-8355, in Ethereum `ECRECOVER` calls | This MIP, in Monad `ECRECOVER` calls |
| --- | --- | --- | --- | --- |
| ML-DSA-44 | 6,506 | 6,016 | 2.17 | 1.00 |
| ML-DSA-65 | 9,006 | 10,016 | 3.00 | 1.67 |
| ML-DSA-87 | 13,506 | 15,016 | 4.50 | 2.50 |

Relative to `ECRECOVER` the precompiles cost about half as much. In absolute gas terms, the two schedules are within about 11% of each other, because Monad prices `ECRECOVER` at 6,000 gas, twice Ethereum's 3,000.

### Three parameter sets at three addresses

All three sets are included because the marginal cost is small and demand is split. ML-DSA-44 has the smallest signatures, ML-DSA-65 is the common general-purpose default, and ML-DSA-87 is what CNSA 2.0 requires. Ethereum-side proposals are split as well: EIP-8355 specifies all three sets, and EIP-8051 specifies ML-DSA-65 and ML-DSA-87 only. The verifier code is shared and differs only in constants.

Separate addresses give each set a fixed input shape and base cost. A selector byte at a single address would add a parsing branch and a new failure mode for no benefit.

### Variable-length message, placed last

FIPS 204 signs a message of any length. A precompile limited to a 32-byte digest, as in EIP-8051, cannot verify a signature an off-the-shelf signer produced over a longer message. With the message last, its length follows from `L` and no length field is needed.

### Empty context, pure mode only

The empty context is the FIPS 204 default and what signing APIs produce unless told otherwise. Supporting a context would need a length field and would break the shared layout with MIP-24 and EIP-8355. Callers that need domain separation put it in the message.

### No externally computed μ

FIPS 204 allows μ to be computed outside the module that signs or verifies. A precompile with the matching interface would take μ in place of the message and skip the hashing. These precompiles do not offer it, for two reasons.

- The EVM has no SHAKE256. The `KECCAK256` opcode shares the permutation but not the padding or the output length, so it cannot stand in. A contract would have to compute `tr` and `SHAKE256(tr ++ M', 64)` in bytecode, which is prohibitively expensive, or take μ from the transaction sender. A μ taken from the sender is not tied to the message the contract means to authorize.
- μ is where a signature is bound to its public key, through `tr`. A verifier that accepts μ as given no longer enforces that binding and leaves it to every caller.

Signers are not affected. A signer that computes μ externally produces an ordinary ML-DSA signature, which verifies here as long as μ was derived from `M'` with the empty context.

### Gas

The method is that of MIP-24: time the worst case on one pinned core, divide by the time of `ECRECOVER` on the same core, and multiply by the price of `ECRECOVER`. Monad prices `ECRECOVER` at 6,000 gas, twice Ethereum's 3,000, and every parity figure here uses 6,000. The result is the parity gas, the price at which the precompile costs as much per unit of time as `ECRECOVER`. `GAS_BASE` is the parity gas plus a margin.

Measurements are from the bare-metal AMD Ryzen 9 7950X3D, with an AVX2 verifier. They include public key decoding and matrix expansion.

|  | Time (µs) | Ratio to `ECRECOVER` | Parity gas | `GAS_BASE` | Margin |
| --- | --- | --- | --- | --- | --- |
| `ECRECOVER` | 26.87 | 1.00 | 6,000 |  |  |
| ML-DSA-44 verify | 15.70 | 0.584 | 3,505 | 6,000 | 1.71 |
| ML-DSA-65 verify | 26.66 | 0.992 | 5,953 | 10,000 | 1.68 |
| ML-DSA-87 verify | 41.05 | 1.527 | 9,164 | 15,000 | 1.64 |

Ratios and parity gas are computed from the unrounded timings. The times shown are rounded to 0.01 µs.

Any well-formed input is a worst case. Verification time does not depend on content, and only malformed inputs return early (see § Denial of service).

Each `GAS_BASE` is the smallest multiple of 1,000 gas at least 60% above parity, which leaves margins of 64% to 71%. This is wider than MIP-24, whose base is the smallest multiple of `ECRECOVER` at least 20% above its measured worst case and sits 29% to 38% above parity. At these prices that rule is too coarse: it gives 6,000, 12,000 and 12,000 gas, the same price for ML-DSA-65 and ML-DSA-87. A margin is kept because lowering a precompile's cost later breaks nothing, while raising it breaks callers that forward a fixed amount of gas.

The constants price an AVX2 verifier, not portable code. The client build requires AVX2, so every node has it. Non-vector code is 2.6 to 2.8 times slower, which would put the same constants at 0.60 to 0.65 of parity. This MIP places no requirement on how clients implement verification.

`GAS_PER_WORD` is 16 against a measured 10.6 gas per word at parity.

Neither constant is what users will feel. An ML-DSA-44 call carries at least 3,732 bytes of key and signature. That is 59,712 gas as calldata, and the EIP-7623 floor puts the transaction at about 170,000 gas.

## Backwards Compatibility

No backward incompatibility is introduced. Addresses `0x1004` to `0x1006` hold no code today, so a call to one currently succeeds with empty return data. After activation it returns 32 bytes and costs at least `GAS_BASE`. No contract is known to depend on these addresses being empty.

## Test Cases

The 81 vectors in [vectors.json](../assets/MIP-27/vectors.json) cover 27 cases for each precompile. Each entry gives the input, its SHA-256 digest, the gas available to the call, the call status, the return data and the gas consumed.

Keys are derived with `ML-DSA.KeyGen_internal` (Algorithm 6) from the seed `SHA-256("MIP ML-DSA test key ML-DSA-44")` (and `-65`, `-87`). Signatures use deterministic signing, with `rnd` all zero. The 32-byte message `m` is `SHA-256("monad")`. Cases that say "case 1 with" change the case 1 input and nothing else.

| # | Case | Result | Gas consumed (44 / 65 / 87) |
| --- | --- | --- | --- |
| 1 | Valid signature over `m` (32 bytes) | Success | 6,016 / 10,016 / 15,016 |
| 2 | Valid signature over the empty message | Success | 6,000 / 10,000 / 15,000 |
| 3 | Valid signature over a 100-byte message | Success | 6,064 / 10,064 / 15,064 |
| 4 | Valid signature over the first 31 bytes of `m` | Success | 6,016 / 10,016 / 15,016 |
| 5 | Valid signature over `m ++ 0x00` (33 bytes) | Success | 6,032 / 10,032 / 15,032 |
| 6 | Valid signature whose hint holds exactly ω positions | Success | 6,016 / 10,016 / 15,016 |
| 7 | Valid signature whose hint holds no positions, under the key `ρ ++ 0…0` | Success | 6,016 / 10,016 / 15,016 |
| 8 | Valid signature with `‖z‖∞ = γ1 − β − 1`, the largest accepted | Success | 6,016 / 10,016 / 15,016 |
| 9 | Case 1 with one bit flipped in `c̃` | Failure | 6,016 / 10,016 / 15,016 |
| 10 | Case 1 with one bit flipped in the message | Failure | 6,016 / 10,016 / 15,016 |
| 11 | Case 1 with the message extended by one zero byte | Failure | 6,032 / 10,032 / 15,032 |
| 12 | Case 1 with one bit flipped in `ρ` | Failure | 6,016 / 10,016 / 15,016 |
| 13 | Case 1 with one bit flipped in `t1` | Failure | 6,016 / 10,016 / 15,016 |
| 14 | The first `MIN_INPUT − 1` bytes of case 1 | Failure | 6,000 / 10,000 / 15,000 |
| 15 | Empty input | Failure | 6,000 / 10,000 / 15,000 |
| 16 | Signature over `m` with the non-empty context `"monad"` | Failure | 6,016 / 10,016 / 15,016 |
| 17 | HashML-DSA signature over `m` with SHA-512 pre-hash | Failure | 6,016 / 10,016 / 15,016 |
| 18 | One `z` coefficient equal to `+(γ1 − β)`, hash matches | Failure | 6,016 / 10,016 / 15,016 |
| 19 | One `z` coefficient equal to `−(γ1 − β)`, hash matches | Failure | 6,016 / 10,016 / 15,016 |
| 20 | Hint: non-zero unused position byte | Failure | 6,016 / 10,016 / 15,016 |
| 21 | Hint: two positions of one polynomial swapped | Failure | 6,016 / 10,016 / 15,016 |
| 22 | Hint: duplicate position | Failure | 6,016 / 10,016 / 15,016 |
| 23 | Hint: running count greater than ω | Failure | 6,016 / 10,016 / 15,016 |
| 24 | Hint: running count decreases | Failure | 6,016 / 10,016 / 15,016 |
| 25 | Case 1 input with gas available one below the cost | Out of gas | 6,015 / 10,015 / 15,015 |
| 26 | Case 1 input with gas available equal to the cost | Success | 6,016 / 10,016 / 15,016 |
| 27 | Empty input with gas available `GAS_BASE − 1` | Out of gas | 5,999 / 9,999 / 14,999 |

### Digests and cross-checks

SHA-256 digests of the case 1 inputs:

| Precompile | Input length | SHA-256 of input |
| --- | --- | --- |
| `VERIFY_MLDSA44` | 3,764 | `6bd8e8ad7a2a13b4454c398a73d84473adb0122717bae8b9c376f908ae2c85d1` |
| `VERIFY_MLDSA65` | 5,293 | `9be67ac18722aabe49af030080432e78e083874e2652a08eaa196d7d25d27e2c` |
| `VERIFY_MLDSA87` | 7,251 | `e16d2f98f74a22e8d782acaa8f9926620db99bfad49cfb3ec143e4891c25b75c` |

Three independent verifiers agree on every vector that reaches signature verification, 23 cases for each precompile: the reference implementation below, `dilithium-py` 1.5.1, and the Rust `backbone-ml-dsa` 0.2.0 crate. Cases 14, 15, 25 and 27 are decided by input length or gas before any verification, so only the reference implementation applies to them.

NIST ACVP `sigVer` vectors and Wycheproof ML-DSA vectors are not yet included and should be added before Review. Where one covers the same condition as a case above, it should be listed beside that case by its `tcId`, as MIP-24 does for SLH-DSA.

## Reference Implementation

[mldsa_precompile_ref.py](../assets/MIP-27/mldsa_precompile_ref.py) is a Python reference implementation of the three precompiles.

The precompile wrapper, with `verify` standing for FIPS 204 Algorithm 3 with the empty context. It returns the call status, the gas consumed and the return data:

```python
PARAMS = {  # address: (PK_LEN, SIG_LEN, GAS_BASE)
    0x1004: (1312, 2420, 6000),
    0x1005: (1952, 3309, 10000),
    0x1006: (2592, 4627, 15000),
}
GAS_PER_WORD = 16
FAILURE = bytes(32)
SUCCESS = (1).to_bytes(32, "big")

def precompile(addr, data, gas_available):
    """Returns (call_succeeded, gas_consumed, return_data)."""
    pk_len, sig_len, gas_base = PARAMS[addr]
    min_input = pk_len + sig_len
    words = (max(0, len(data) - min_input) + 31) // 32
    cost = gas_base + GAS_PER_WORD * words
    if gas_available < cost:
        return False, gas_available, b""  # out of gas: all gas consumed, no return data
    if len(data) < min_input:
        return True, cost, FAILURE
    pk = data[:pk_len]
    sig = data[pk_len:min_input]
    msg = data[min_input:]
    ok = verify(addr, pk, msg, sig)
    return True, cost, SUCCESS if ok else FAILURE
```
[gen_vectors.py](../assets/MIP-27/gen_vectors.py) regenerates [vectors.json](../assets/MIP-27/vectors.json) and repeats the cross-checks against the two other verifiers.

## Security Considerations

### Denial of service

Gas is charged before any work and depends only on the address and input length. The work per call is fixed by the parameter set and the message length.

Two steps run loops whose length depends on bytes the caller controls: expanding ρ into the matrix, and deriving the challenge from `c̃`. Neither can be made to do meaningful extra work. Forcing one extra hash block takes about 2^127 attempts on ρ, or about 2^203, 2^140 and 2^88 attempts on `c̃` for ML-DSA-44, -65 and -87. The gain in either case is one extra Keccak permutation. Additionally, gas constants assume an AVX2 verifier (see § Gas).

### Safe calling pattern

A caller must accept a signature only if three things hold: the call succeeded, the return data is exactly 32 bytes, and the returned word equals 1.

```solidity
function verifyMLDSA44(bytes calldata pubkey, bytes calldata signature, bytes calldata message)
    view
    returns (bool)
{
    // The input has no length fields, so the caller fixes the field boundaries.
    if (pubkey.length != 1312 || signature.length != 2420) return false;
    (bool success, bytes memory ret) =
        address(0x1004).staticcall(bytes.concat(pubkey, signature, message));
    return success && ret.length == 32 && uint256(bytes32(ret)) == 1;
}
```

### Replay and domain separation

The precompile verifies under the empty context and adds no domain separation. Callers must bind the chain ID, the verifying contract and a nonce into the message. A key that also signs under the empty context elsewhere can have those signatures replayed.

### Signature malleability

FIPS 204 signing is hedged by default: every signature mixes in fresh randomness, so signing one message twice gives two different valid signatures. The holder of a key can produce any number of them, and a verifier cannot tell whether a signer used the deterministic variant. Contracts must not use the signature bytes, or a hash of them, as a unique identifier or nullifier for a message. Replay protection belongs in the message, as a nonce.

### Choice of parameter set

All three parameter sets rest on lattice assumptions, which are younger and less studied than hash security. Accounts holding long-lived value should keep an independent recovery path, for example an SLH-DSA key verified with the MIP-24 precompile.

### Signer side

FIPS 204 recommends hedged signing. Deterministic signing is more exposed to fault attacks. Side-channel resistance of the signer is outside the scope of this MIP.

### What this MIP does not do

Activating these precompiles does not make any account quantum-resistant. Externally owned accounts remain controlled by secp256k1 keys, including accounts with an EIP-7702 delegation, whose original key can always replace the delegation. This MIP does not modify Monad's native transaction authentication or consensus mechanisms and does not, by itself, make the Monad network quantum-resistant.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
