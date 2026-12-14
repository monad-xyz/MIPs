---
mip: 26
title: Reference Node Hardware and Bandwidth
description: Reference hardware and bandwidth recommendations for Monad validators and full nodes
author: QEDK (@qedk)
discussions-to: https://forum.monad.xyz/t/mip-26-reference-node-hardware-and-bandwidth/663
status: Draft
type: Informational
created: 2026-11-30
---

## Abstract

This MIP defines a Reference Load and a Reference Machine for Monad, and derives from them the hardware and bandwidth recommended for validators and full nodes.

The Reference Machine is a bare-metal server with a 16-core CPU of AMD Ryzen 9 7950X class with SMT disabled, 32 GB of memory, a 2 TB NVMe drive dedicated to TrieDB and a 500 GB NVMe drive for consensus data and the operating system. Validators are recommended 400 Mbit/s of symmetric bandwidth at mean stake, scaled with stake. Full nodes are recommended 150 Mbit/s of symmetric bandwidth per secondary RaptorCast group.

A node below these values may still follow the chain. Benchmarks, gas pricing and chain-parameter decisions in other MIPs are made against the Reference Machine.

## Motivation

Protocol changes already depend on a hardware baseline, and no MIP defines it. [MIP-12](./MIP-12.md) changed the vote pace and three block limits. It kept the load per second constant, but no guidance specifies a constant load.

The current values exist only as operator guidance outside the MIP process, where they can change without review - some of which describe the CPU by base clock speed, which may not correspond effectively to performance.

A fixed baseline gives three groups something to work against:

- MIP authors report benchmarks on one machine, so results from different proposals are comparable.
- Reviewers can tell whether a parameter change raises the load on operators.
- Operators provision hardware and bandwidth against the load the protocol permits, not against variable traffic.

## Specification

The key words “MUST”, “MUST NOT”, “REQUIRED”, “SHALL”, “SHALL NOT”, “SHOULD”, “SHOULD NOT”, “RECOMMENDED”, “NOT RECOMMENDED”, “MAY”, and “OPTIONAL” in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### Roles

- A **validator** is a node in the active set. It votes in every round and proposes when it is the leader.
- A **full node** follows the chain tip through secondary RaptorCast and does not vote.

Archive, indexing and RPC-serving capacity are out of scope.

### Reference Load

The Reference Load is every block at all three proposal limits, sustained, at a `vote_pace` of 300 ms. The values are those set by MIP-12.

| Chain parameter | Per block | Per second |
| --- | --- | --- |
| `proposal_gas_limit` | 150,000,000 gas | 500,000,000 gas |
| `proposal_byte_limit` | 1,500,000 bytes | 5,000,000 bytes (40 Mbit/s) |
| `tx_limit` | 3,750 transactions | 12,500 transactions |

The recommendations in this MIP are sized so that a node meeting them keeps up with the Reference Load.

### Reference Machine

Validators and full nodes SHOULD meet or exceed the Reference Machine. The hardware is the same for both roles.

| Component | Recommendation |
| --- | --- |
| Deployment | Bare-metal, single tenant, no virtualization |
| CPU | 16 physical cores, x86-64, SMT disabled, per-core performance of an AMD Ryzen 9 7950X or better |
| Microarchitecture | AMD Zen 4 or later, or Intel Ice Lake or later with AVX-512 |
| ISA | `x86-64-v4` with `SHA-NI` extensions |
| Memory | 32 GB |
| State storage | 2 TB NVMe, PCIe Gen4 x4 or better, dedicated to TrieDB as a raw block device with 512-byte LBA, no filesystem and no RAID |
| Consensus and OS storage | 500 GB NVMe, PCIe Gen4 x4 |

NVMe drives SHOULD use SLC, MLC, or TLC flash with a DRAM cache, and SHOULD hold their rated throughput under continuous load without thermal throttling.

### ISA

The Reference Machine implements x86-64 at the `x86-64-v4` level with `SHA-NI` extensions.

| Status | Extensions |
| --- | --- |
| Baseline, from x86-64-v2 | CMPXCHG16B, LAHF/SAHF, POPCNT, SSE3, SSSE3, SSE4.1, SSE4.2 |
| Baseline, from x86-64-v3 | AVX, AVX2, BMI1, BMI2, F16C, FMA, LZCNT, MOVBE, OSXSAVE |
| Baseline, from x86-64-v4 | AVX512F, AVX512BW, AVX512CD, AVX512DQ, AVX512VL |
| Baseline, extensions | SHA256RNDS2, SHA256MSG1, SHA256MSG2 |

A node’s CPU SHOULD implement the whole baseline. AMD CPUs implement it from Zen 4 onward. Intel CPUs implement it from Ice Lake onward, except those without AVX-512. The Core CPUs from Alder Lake to Arrow Lake and the E-core Xeons have no AVX-512 and are below the baseline.

A benchmark cited in a MIP SHOULD be taken with a build that targets the baseline and nothing above it. The MIP SHOULD name every extension outside the baseline that the measured code uses, whether that code path is selected at compile time or at run time.

A change to the baseline is a change to a recommended value, and the notice period under Revision applies to it.

### Bandwidth

| Role | Recommended, symmetric | Load it covers |
| --- | --- | --- |
| Validator | 400 Mbit/s at mean stake | Primary RaptorCast at mean stake, plus publishing one secondary RaptorCast group |
| Full node | 150 Mbit/s per secondary RaptorCast group | One group at the Reference Load |

Let *k* be a validator’s stake divided by the mean stake of the active set. A validator’s upload bandwidth SHOULD be at least 200 × (*k* + 1) Mbit/s, and SHOULD NOT be below 300 Mbit/s.

A full node SHOULD join only as many secondary RaptorCast groups as its bandwidth covers at 150 Mbit/s each. A full node that joins three groups SHOULD have 450 Mbit/s.

All nodes SHOULD have:

- transit that the provider does not cap or throttle below the Reference Load. A metered plan meets this if traffic above its included volume is billed and not cut. At the Reference Load a mean-stake validator moves up to 48 TB in and 93 TB out per 30 days, and a full node up to 45 TB each way per group;
- a path MTU of at least 1,500 bytes to its peers; and
- a public IPv4 address that does not change, with inbound UDP on the consensus ports.

### Use in other MIPs

A MIP that cites an execution-time or I/O benchmark SHOULD take it on the Reference Machine. It SHOULD state the CPU model, the number of cores used and whether they were pinned.

The Reference Load allows 2 ns of wall-clock time per unit of gas, which is 300 ms divided by 150,000,000 gas. A MIP that sets a gas price SHOULD state the measured cost of the operation in nanoseconds per gas on one core, and the applicability of parallel execution if relevant.

A MIP that changes `vote_pace`, a proposal limit, or the RaptorCast redundancy factor or packet size SHOULD state the resulting Reference Load and whether any value in this MIP has to change.

### Revision

This MIP is intended to become Living. It is updated when:

- a network upgrade changes a parameter of the Reference Load; or:
- the Reference Machine no longer represents the slowest hardware that operators are advised to run.

A change that raises a recommended value SHOULD be merged at least 30 days before the network upgrade that needs it activates on mainnet.

## Rationale

### One reference machine

The specification names one machine, because benchmarks are reproducible against a fixed target.

### CPU

- **Reference part.** The Ryzen 9 7950X is the oldest of the CPUs named in current operator guidance, which makes it the floor of the recommended class.
- **SMT disabled.** This matches the client’s operating guidance. A benchmark taken with SMT enabled is not comparable to one taken without it.

The 2 ns per gas figure is a budget for the whole block and not a bound on one core. Monad executes transactions in parallel, which is why the specification expects each MIP to state its assumption.

The core count and the memory size are the values in current operator guidance. This draft simply carries them over.

### ISA

- **Level.** The Ryzen 9 7950X is a Zen 4 CPU and implements `x86-64-v4` with SHA-NI, so the baseline is the level of the reference part and not one below it.
- **Microarchitectures.** Zen 4 is the first AMD microarchitecture with AVX-512. On Intel servers, Skylake to Cooper Lake have AVX-512 without SHA-NI, and Ice Lake is the first with both.
- **Coverage.** In the survey of 167 validator nodes in [MIP-24](./MIP-24.md), 98% run Zen 4 or Zen 5 and implement the baseline. The 2% on Zen 3 have SHA-NI and no AVX-512, so they are below it. No surveyed node runs an Intel CPU.

### Storage

- **Dedicated state drive.** TrieDB manages its device directly, so the drive carries no filesystem and no RAID layer.
- **Second drive.** It keeps consensus writes and logs off the state drive. At the Reference Load block bodies accrue at 5 MB/s, which is 18 GB per hour. The client’s default ledger retention of 10 hours is then 180 GB, which fits in 500 GB beside the operating system.
- **Flash type.** DRAM-less and QLC drives are not recommended due to lower endurance and sustained throughput under load.

### Bandwidth

Every figure follows from the Reference Load and the Deterministic RaptorCast packet layout of [MIP-10](./MIP-10.md), which client release v0.16.7 publishes by default. Rates are counted at the IP layer, for 200 validators.

- **Packet.** Each chunk is a 1,440-byte UDP payload in a 1,500-byte IP packet.
- **Overhead.** A packet carries 121 bytes of header and a Merkle proof of 20 bytes per tree level. A proposal at the byte limit needs a tree of depth 13, so the proof is 240 bytes and 1,079 bytes of each packet are proposal data.
- **Redundancy.** The factor is 2.5 for the primary broadcast and for secondary groups.
- **Chunks.** A proposal at the byte limit is 3,478 chunks. The primary broadcast sends up to 3,677, because each validator’s share is rounded up.

| Stream | Redundancy | Packets per second | Rate at the Reference Load |
| --- | --- | --- | --- |
| Primary RaptorCast, received by every validator | 2.5 | 12,257 | 147 Mbit/s |
| Primary RaptorCast, forwarded by a mean-stake validator | 2.5 | 12,195 | 146 Mbit/s |
| Secondary RaptorCast, per group | 2.5 | 11,593 | 139 Mbit/s |

For a validator:

- **Download** is 147 Mbit/s, because every validator receives every chunk.
- **Upload as first hop** is 146 Mbit/s at mean stake. A validator is the first hop for a share of chunks equal to its stake share and forwards each one to every other validator, so this term scales with *k*.
- **Publishing one secondary group** adds 139 Mbit/s of upload.
- **The sum** is 285 Mbit/s and 23,800 packets per second of upload at mean stake. The recommended 400 Mbit/s leaves 115 Mbit/s for votes, transaction forwarding, sync and the leader’s burst.
- **The formula** is that load, 146 × *k* + 139 Mbit/s, with 40% added and rounded. The headroom therefore grows with stake. The 300 Mbit/s floor applies below half the mean stake.
- **At twice the mean stake** a validator forwards 293 Mbit/s as first hop and publishes 139 Mbit/s, which is 432 Mbit/s and 36,000 packets per second. The formula recommends 600 Mbit/s and leaves 168 Mbit/s.
- **The leader’s burst** is 5.52 MB on the wire for a full proposal. At 400 Mbit/s that takes 110 ms to send, which is 37% of a round. Receivers can decode after the first 40% of chunks, about 44 ms, if none are lost.

For a full node, each secondary group delivers 139 Mbit/s and asks the node to forward about as much, because group members relay chunks to each other. The client’s default lets a full node join up to three groups, which is 417 Mbit/s at the Reference Load. With 150 Mbit/s and three groups a full node keeps up only to about 36% of the byte limit, so the specification states the recommendation per group.

### Alternatives considered

- **PassMark scores, as in EIP-7870.** Rejected. They are a composite of unrelated workloads, published with SMT enabled.

## Backwards Compatibility

No backward compatibility issues. This MIP is informational and requires no client change.

## Security Considerations

### The limits are reachable

The Reference Load is not hypothetical. Anyone who pays for block space can hold blocks at the gas and byte limits.

### UDP exposure

RaptorCast runs over UDP, so unsolicited inbound traffic consumes bandwidth before a packet can be authenticated. Operators should treat the recommended bandwidth as a floor.

## Open Questions

### Compatibility with MCP and Cadence

This MIP is sized for one proposal per round. Under Cadence, the multiple-concurrent-proposer (MCP) protocol proposed for Monad, validators should plan for more than 1 Gbit/s of symmetric bandwidth. Every validator receives and relays several proposals per slot, at a target block interval of 100 ms. A proposer short of bandwidth reaches only some validators in time, which forces the slot onto a slower fallback path.

The other recommendations have not been evaluated against Cadence. This MIP is a Living document and will be updated once Cadence’s parameters are set in a MIP.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).