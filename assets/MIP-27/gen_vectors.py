#!/usr/bin/env python3
"""Generate vectors.json for the ML-DSA verification precompiles.

    python3 gen_vectors.py             write vectors.json, using the search results recorded in FOUND
    python3 gen_vectors.py --search    repeat the searches behind cases 6, 8, 18 and 19 first

Every vector is checked against the reference implementation in
mldsa_precompile_ref.py and against two independent verifiers:

    dilithium-py 1.5.1                    pip install dilithium-py==1.5.1
    backbone-ml-dsa 0.2.0 (Rust crate)    pip install pqcrypto==1.0.0   (its Python binding)

The script carries its own FIPS 204 key generation and signing, because cases
8, 18 and 19 need a signing loop with one check replaced. Where a case is an
ordinary signature, the script's signature must equal dilithium-py's, byte for
byte.

How the cases are built
-----------------------
The key of a parameter set is ML-DSA.KeyGen_internal(SHA-256("MIP ML-DSA test
key " ++ name)), with name "ML-DSA-44", "ML-DSA-65" or "ML-DSA-87". Signing is
deterministic (rnd = 0). m = SHA-256("monad"). The cases that need a search
draw messages from m_n = SHA-256("monad" ++ n), n a 4-byte big-endian counter
from 0, so they cost the same gas as case 1.

 1-5    Signatures over m, the empty message, the bytes 00..63, m[:31] and m ++ 00.
 6      The signature over the first m_n whose hint holds exactly omega positions.
 7      Under the key rho ++ 0...0 (t1 = 0), which anyone can sign for: z has
        every coefficient 1, the hint is empty, and
        c_tilde = SHAKE256(mu ++ w1Encode(HighBits(A * z))).
 8      The signing loop of Algorithm 7, accepting only when the largest |z|
        coefficient is exactly gamma1 - beta - 1. First m_n, first iteration.
 9-13   Case 1 with the lowest bit flipped in: signature byte 0 (c_tilde), the
        last message byte, key byte 0 (rho), key byte 40 (t1). Case 11 appends 00.
 14-15  The first MIN_INPUT - 1 bytes of case 1; the empty input.
 16-17  Signatures over m with the context "monad", and with HashML-DSA (SHA-512).
 18-19  The signing loop with the check on z replaced: it accepts only when
        exactly one coefficient is +(gamma1 - beta) (18) or -(gamma1 - beta) (19)
        and all others are inside the bound. The other checks of the loop are
        unchanged, so the hint is well formed and the recomputed hash matches.
        First m_n, first iteration.
 20-24  Case 1 with its hint edited: the first unused position byte set to 1;
        the first two positions of the first polynomial with two swapped; the
        last position repeated in the next byte and the last count raised by 1;
        the last count set to omega + 1; the second count set to the first - 1.
 25-27  Case 1 with one gas too few, and with exactly enough; the empty input
        with GAS_BASE - 1.

The loop counter kappa of Algorithm 7 is 16 bits, so a message allows
floor(65536 / l) iterations. A search that exhausts them moves to the next m_n.
"""
import argparse
import hashlib
import json
from concurrent.futures import ProcessPoolExecutor
from hashlib import shake_256

import pqcrypto
from dilithium_py.ml_dsa import (
    HASH_ML_DSA_44_WITH_SHA512, HASH_ML_DSA_65_WITH_SHA512, HASH_ML_DSA_87_WITH_SHA512,
    ML_DSA_44, ML_DSA_65, ML_DSA_87,
)
from pqcrypto.sign import ml_dsa_44, ml_dsa_65, ml_dsa_87

import mldsa_precompile_ref as ref
from mldsa_precompile_ref import D, Q, decompose, intt, ntt, pack_bits, unpack_bits

SETS = {  # address: (name, dilithium-py, dilithium-py HashML-DSA with SHA-512, backbone-ml-dsa)
    0x1004: ("ML-DSA-44", ML_DSA_44, HASH_ML_DSA_44_WITH_SHA512, ml_dsa_44),
    0x1005: ("ML-DSA-65", ML_DSA_65, HASH_ML_DSA_65_WITH_SHA512, ml_dsa_65),
    0x1006: ("ML-DSA-87", ML_DSA_87, HASH_ML_DSA_87_WITH_SHA512, ml_dsa_87),
}

M = hashlib.sha256(b"monad").digest()
GAS_AVAILABLE = 100_000  # for the cases that do not fix the gas
SHA512_OID = bytes.fromhex("0609608648016503040203")  # 2.16.840.1.101.3.4.2.3, DER

# Results of the searches: the counter n of the message for case 6, and
# (n, loop iteration) for cases 8, 18 and 19. --search recomputes them.
FOUND = {
    0x1004: {6: 589, 8: (0, 243), 18: (0, 5), 19: (0, 182)},
    0x1005: {6: 48, 8: (0, 2906), 18: (0, 4046), 19: (0, 3060)},
    0x1006: {6: 30, 8: (0, 2569), 18: (0, 2189), 19: (0, 269)},
}

# The table in the MIP, section Test Cases: case -> (result, gas consumed for 44 / 65 / 87).
MIP_TABLE = {
    1: ("success", (6016, 10016, 15016)),
    2: ("success", (6000, 10000, 15000)),
    3: ("success", (6064, 10064, 15064)),
    4: ("success", (6016, 10016, 15016)),
    5: ("success", (6032, 10032, 15032)),
    6: ("success", (6016, 10016, 15016)),
    7: ("success", (6016, 10016, 15016)),
    8: ("success", (6016, 10016, 15016)),
    9: ("failure", (6016, 10016, 15016)),
    10: ("failure", (6016, 10016, 15016)),
    11: ("failure", (6032, 10032, 15032)),
    12: ("failure", (6016, 10016, 15016)),
    13: ("failure", (6016, 10016, 15016)),
    14: ("failure", (6000, 10000, 15000)),
    15: ("failure", (6000, 10000, 15000)),
    16: ("failure", (6016, 10016, 15016)),
    17: ("failure", (6016, 10016, 15016)),
    18: ("failure", (6016, 10016, 15016)),
    19: ("failure", (6016, 10016, 15016)),
    20: ("failure", (6016, 10016, 15016)),
    21: ("failure", (6016, 10016, 15016)),
    22: ("failure", (6016, 10016, 15016)),
    23: ("failure", (6016, 10016, 15016)),
    24: ("failure", (6016, 10016, 15016)),
    25: ("out_of_gas", (6015, 10015, 15015)),
    26: ("success", (6016, 10016, 15016)),
    27: ("out_of_gas", (5999, 9999, 14999)),
}

# SHA-256 of the case 1 inputs, as published in the MIP.
CASE1_SHA256 = {
    0x1004: "6bd8e8ad7a2a13b4454c398a73d84473adb0122717bae8b9c376f908ae2c85d1",
    0x1005: "9be67ac18722aabe49af030080432e78e083874e2652a08eaa196d7d25d27e2c",
    0x1006: "e16d2f98f74a22e8d782acaa8f9926620db99bfad49cfb3ec143e4891c25b75c",
}


# --------------------------------------------------------------------------
# FIPS 204 key generation and signing
# --------------------------------------------------------------------------

def centered(x):
    """x mod+- q, in [-(q - 1) / 2, (q - 1) / 2]."""
    x %= Q
    return x - Q if x > Q // 2 else x


def multiply(a_hat, b_hat):
    """Algorithm 45."""
    return [a * b % Q for a, b in zip(a_hat, b_hat)]


def matrix_vector(a_hat, v_hat):
    """Algorithm 48."""
    out = []
    for row in a_hat:
        acc = [0] * 256
        for a, v in zip(row, v_hat):
            acc = [x + p * q for x, p, q in zip(acc, a, v)]
        out.append([x % Q for x in acc])
    return out


def rej_bounded_poly(seed, eta):
    """Algorithms 31 and 15. A polynomial with coefficients in [-eta, eta]."""
    xof = ref.Xof(shake_256, seed)
    a = []
    while len(a) < 256:
        byte = xof.read(1)[0]
        for half in (byte & 15, byte >> 4):
            if eta == 2 and half < 15:
                a.append(2 - half % 5)
            elif eta == 4 and half < 9:
                a.append(4 - half)
    return a[:256]


def hint_bit_pack(h, omega):
    """Algorithm 20."""
    y = bytearray(omega + len(h))
    index = 0
    for i, poly in enumerate(h):
        for j, bit in enumerate(poly):
            if bit:
                y[index] = j
                index += 1
        y[omega + i] = index
    return bytes(y)


def sig_encode(addr, c_tilde, z, h):
    """Algorithm 26."""
    gamma1, omega = ref.MLDSA[addr][5], ref.MLDSA[addr][7]
    packed_z = b"".join(pack_bits([gamma1 - c for c in poly], ref.z_bits(addr)) for poly in z)
    return c_tilde + packed_z + hint_bit_pack(h, omega)


def pure(msg, ctx=b""):
    """M' of ML-DSA.Sign (Algorithm 2)."""
    return bytes([0, len(ctx)]) + ctx + msg


def prehashed_sha512(msg, ctx=b""):
    """M' of HashML-DSA.Sign (Algorithm 4) with SHA-512."""
    return bytes([1, len(ctx)]) + ctx + SHA512_OID + hashlib.sha512(msg).digest()


def norm(z):
    return max(abs(c) for poly in z for c in poly)


class Signer:
    """A key pair, and the signing loop of Algorithm 7 one iteration at a time."""

    def __init__(self, addr, xi):
        """Algorithm 6, ML-DSA.KeyGen_internal."""
        k, l, eta, _, _, gamma1, _, _ = ref.MLDSA[addr]
        self.addr = addr
        self.bound = gamma1 - ref.beta(addr)
        self.iterations = 65536 // l

        seed = shake_256(xi + bytes([k, l])).digest(128)
        rho, rho_prime, self.K = seed[:32], seed[32:96], seed[96:]
        self.a_hat = ref.expand_a(rho, k, l)
        s1 = [rej_bounded_poly(rho_prime + r.to_bytes(2, "little"), eta) for r in range(l)]  # Algorithm 33
        s2 = [rej_bounded_poly(rho_prime + (l + r).to_bytes(2, "little"), eta) for r in range(k)]
        self.s1_hat = [ntt([c % Q for c in poly]) for poly in s1]
        self.s2_hat = [ntt([c % Q for c in poly]) for poly in s2]

        t1, t0_hat = [], []
        for r, as1 in enumerate(matrix_vector(self.a_hat, self.s1_hat)):
            t = [(a + b) % Q for a, b in zip(intt(as1), s2[r])]
            low = [c % (1 << D) for c in t]                      # Algorithm 35, Power2Round
            low = [c - (1 << D) if c > (1 << (D - 1)) else c for c in low]
            t1.append([(c - c0) >> D for c, c0 in zip(t, low)])
            t0_hat.append(ntt([c % Q for c in low]))
        self.t0_hat = t0_hat
        self.pk = rho + b"".join(pack_bits(poly, 10) for poly in t1)  # Algorithm 22
        self.tr = shake_256(self.pk).digest(64)

    def start(self, m_prime):
        """Lines 6 and 7 of Algorithm 7, with rnd = 0. Returns (mu, rho'')."""
        mu = shake_256(self.tr + m_prime).digest(64)
        return mu, shake_256(self.K + bytes(32) + mu).digest(64)

    def respond(self, mu, rho2, i):
        """Iteration i of the loop, up to the response z. Returns (z, state)."""
        _, l, _, tau, lam, gamma1, gamma2, _ = ref.MLDSA[self.addr]
        bits = ref.z_bits(self.addr)
        y = []                                                   # Algorithm 34, kappa = i * l
        for r in range(l):
            v = shake_256(rho2 + (i * l + r).to_bytes(2, "little")).digest(32 * bits)
            y.append([gamma1 - c for c in unpack_bits(v, bits)])
        w = [intt(p) for p in matrix_vector(self.a_hat, [ntt([c % Q for c in p]) for p in y])]
        w1 = [[decompose(c, gamma2)[0] for c in poly] for poly in w]
        c_tilde = shake_256(mu + ref.w1_encode(self.addr, w1)).digest(lam // 4)
        c_hat = ntt(ref.sample_in_ball(c_tilde, tau))
        z = [[a + centered(b) for a, b in zip(y[s], intt(multiply(c_hat, self.s1_hat[s])))] for s in range(l)]
        return z, (c_tilde, c_hat, w, z)

    def complete(self, state):
        """The rest of the iteration, after the check on z. Returns the signature or None."""
        _, _, _, _, _, _, gamma2, omega = ref.MLDSA[self.addr]
        c_tilde, c_hat, w, z = state
        h = []
        for r, w_r in enumerate(w):
            cs2 = intt(multiply(c_hat, self.s2_hat[r]))
            ct0 = [centered(c) for c in intt(multiply(c_hat, self.t0_hat[r]))]
            w_cs2 = [(a - b) % Q for a, b in zip(w_r, cs2)]
            if any(abs(decompose(c, gamma2)[1]) >= gamma2 - ref.beta(self.addr) for c in w_cs2):
                return None
            if any(abs(c) >= gamma2 for c in ct0):
                return None
            # MakeHint(-ct0, w - cs2 + ct0), Algorithm 39
            h.append([int(decompose(a + b, gamma2)[0] != decompose(a, gamma2)[0]) for a, b in zip(w_cs2, ct0)])
        if sum(map(sum, h)) > omega:
            return None
        return sig_encode(self.addr, c_tilde, z, h)

    def sign(self, m_prime):
        """Algorithm 7, ML-DSA.Sign_internal, with rnd = 0."""
        mu, rho2 = self.start(m_prime)
        for i in range(self.iterations):
            z, state = self.respond(mu, rho2, i)
            if norm(z) < self.bound:
                sig = self.complete(state)
                if sig is not None:
                    return sig
        raise RuntimeError("signing loop exhausted")


# --------------------------------------------------------------------------
# Searches
# --------------------------------------------------------------------------

def test_seed(addr):
    return hashlib.sha256(("MIP ML-DSA test key " + SETS[addr][0]).encode()).digest()


def test_key(addr):
    return Signer(addr, test_seed(addr))


def search_message(n):
    return hashlib.sha256(b"monad" + n.to_bytes(4, "big")).digest()


def boundary_case(z, bound):
    """The case (8, 18 or 19) whose property the response z has, or None."""
    coeffs = [c for poly in z for c in poly]
    high, low = max(coeffs), min(coeffs)
    if max(high, -low) == bound - 1:
        return 8
    if max(high, -low) == bound and sum(abs(c) >= bound for c in coeffs) == 1:
        return 18 if high == bound else 19
    return None


def boundary_signature(signer, case, n, i):
    """The signature the loop modified for `case` emits at iteration i over m_n."""
    mu, rho2 = signer.start(pure(search_message(n)))
    z, state = signer.respond(mu, rho2, i)
    assert boundary_case(z, signer.bound) == case
    sig = signer.complete(state)
    assert sig is not None
    return sig


def search(addr):
    """Find the first message and loop iteration with the property of each search case."""
    signer, omega = test_key(addr), ref.MLDSA[addr][7]
    found = {}

    n = 0  # case 6: the last byte of a signature is the number of positions in its hint
    while signer.sign(pure(search_message(n)))[-1] != omega:
        n += 1
    found[6] = n

    # Cases 8, 18 and 19. The three modified loops run the same iterations and differ only
    # in which they accept, so one pass over the iterations finds the first hit of each.
    n = 0
    while len(found) < 4:
        mu, rho2 = signer.start(pure(search_message(n)))
        for i in range(signer.iterations):
            z, state = signer.respond(mu, rho2, i)
            case = boundary_case(z, signer.bound)
            if case is not None and case not in found and signer.complete(state) is not None:
                found[case] = (n, i)
                if len(found) == 4:
                    break
        n += 1
    return dict(sorted(found.items()))


# --------------------------------------------------------------------------
# Verifiers used for checking
# --------------------------------------------------------------------------

def rust_verify(module, pk, msg, sig, **kwargs):
    try:
        module.verify(pk, msg, sig, **kwargs)
        return True
    except pqcrypto.InvalidSignatureError:
        return False


def unchecked_hint_unpack(y, k, omega):
    """A hint decoder with the checks of Algorithm 21 left out."""
    h = [[0] * 256 for _ in range(k)]
    start = 0
    for i in range(k):
        for position in y[start:y[omega + i]]:
            h[i][position] = 1
        start = y[omega + i]
    return h


def broken_verify(addr, pk, msg, sig, too_large=lambda c, bound: abs(c) >= bound, check_hint=True):
    """ML-DSA.Verify with the norm check replaced or the hint checks removed."""
    k, gamma1, omega = ref.MLDSA[addr][0], ref.MLDSA[addr][5], ref.MLDSA[addr][7]
    c_tilde, z, h = ref.sig_decode(addr, sig)
    if not check_hint:
        h = unchecked_hint_unpack(sig[-(omega + k):], k, omega)
    if h is None:
        return False
    if any(too_large(c, gamma1 - ref.beta(addr)) for poly in z for c in poly):
        return False
    return ref.recompute_c_tilde(addr, pk, pure(msg), c_tilde, z, h) == c_tilde


# --------------------------------------------------------------------------
# Vectors
# --------------------------------------------------------------------------

def flip(data, index):
    out = bytearray(data)
    out[index] ^= 1
    return bytes(out)


def build(addr, found):
    """The 27 vectors of one precompile, checked."""
    name, py, hash_py, rust = SETS[addr]
    pk_len, sig_len, gas_base = ref.PARAMS[addr]
    min_input = pk_len + sig_len
    k, l, _, _, lam, gamma1, gamma2, omega = ref.MLDSA[addr]
    signer = test_key(addr)
    pk = signer.pk
    py_pk, py_sk = py.key_derive(test_seed(addr))
    assert pk == py_pk, "key generation differs from dilithium-py"

    def signed(msg, ctx=b"", prehash=False):
        """A deterministic signature. It must be the one dilithium-py produces."""
        sig = signer.sign(prehashed_sha512(msg, ctx) if prehash else pure(msg, ctx))
        assert sig == (hash_py if prehash else py).sign(py_sk, msg, ctx=ctx, deterministic=True)
        return sig

    cases = {}

    def add(case, description, data, gas_available=GAS_AVAILABLE):
        cases[case] = (description, data, gas_available)

    # 1 to 5: honest signatures
    sig1 = signed(M)
    case1 = pk + sig1 + M
    m100 = bytes(range(100))
    add(1, 'Valid signature over m = SHA-256("monad") (32 bytes)', case1)
    add(2, "Valid signature over the empty message", pk + signed(b""))
    add(3, "Valid signature over the 100-byte message 00..63", pk + signed(m100) + m100)
    add(4, "Valid signature over the first 31 bytes of m", pk + signed(M[:31]) + M[:31])
    add(5, "Valid signature over m ++ 0x00 (33 bytes)", pk + signed(M + b"\x00") + M + b"\x00")

    # 6: a full hint
    msg = search_message(found[6])
    sig6 = signed(msg)
    assert sig6[-1] == omega
    add(6, f"Valid signature whose hint holds exactly omega = {omega} positions: the signature over "
           f'm_n = SHA-256("monad" ++ n) for n = {found[6]} (4 bytes, big-endian), the first such n', pk + sig6 + msg)

    # 7: an empty hint, under the key with t1 = 0
    pk0 = pk[:32] + bytes(pk_len - 32)
    z = [[1] * 256 for _ in range(l)]
    w = [intt(p) for p in matrix_vector(signer.a_hat, [ntt(p) for p in z])]
    w1 = [[decompose(c, gamma2)[0] for c in poly] for poly in w]
    mu = shake_256(shake_256(pk0).digest(64) + pure(M)).digest(64)
    c_tilde = shake_256(mu + ref.w1_encode(addr, w1)).digest(lam // 4)
    sig7 = sig_encode(addr, c_tilde, z, [[0] * 256 for _ in range(k)])
    assert not any(sig7[-(omega + k):])
    add(7, "Valid signature whose hint holds no positions, under the key rho ++ 0...0 (rho of the test key, "
           "t1 = 0), over m: every coefficient of z is 1 and c_tilde = SHAKE256(mu ++ w1Encode(HighBits(A * z)))",
        pk0 + sig7 + M)

    # 8, 18, 19: the norm bound, from the signing loop with the check on z replaced
    boundary = {
        8: "Valid signature with max |z coefficient| = gamma1 - beta - 1 = {value}, the largest accepted",
        18: "One z coefficient equal to +(gamma1 - beta) = +{value}, all others inside the bound, hash matches",
        19: "One z coefficient equal to -(gamma1 - beta) = -{value}, all others inside the bound, hash matches",
    }
    for case, text in boundary.items():
        n, i = found[case]
        sig = boundary_signature(signer, case, n, i)
        add(case, text.format(value=signer.bound - (case == 8))
            + f': iteration {i} (from 0) of the signing loop over m_n = SHA-256("monad" ++ n) for n = {n}',
            pk + sig + search_message(n))

    # 9 to 17: wrong signature, message, key, length or mode
    add(9, "Case 1 with one bit flipped in c_tilde (lowest bit of signature byte 0)", flip(case1, pk_len))
    add(10, "Case 1 with one bit flipped in the message (lowest bit of the last byte)", flip(case1, len(case1) - 1))
    add(11, "Case 1 with the message extended by one zero byte", case1 + b"\x00")
    add(12, "Case 1 with one bit flipped in rho (lowest bit of key byte 0)", flip(case1, 0))
    add(13, "Case 1 with one bit flipped in t1 (lowest bit of key byte 40)", flip(case1, 40))
    add(14, "The first MIN_INPUT - 1 bytes of case 1", case1[:min_input - 1])
    add(15, "Empty input", b"")
    sig16 = signed(M, ctx=b"monad")
    sig17 = signed(M, prehash=True)
    add(16, 'Signature over m with the non-empty context "monad"', pk + sig16 + M)
    add(17, "HashML-DSA signature over m with SHA-512 pre-hash and the empty context", pk + sig17 + M)

    # 20 to 24: the hint of case 1, edited
    y = sig1[-(omega + k):]
    counts = [0] + list(y[omega:])  # counts[i + 1] is the running count after polynomial i
    total = counts[k]
    assert total < omega and counts[1] >= 1 and counts[k] > counts[k - 1]

    def with_hint(y2):
        return pk + sig1[:-(omega + k)] + bytes(y2) + M

    y2 = bytearray(y)
    y2[total] = 1
    add(20, "Hint: non-zero unused position byte (case 1 with the first unused position byte set to 1)", with_hint(y2))
    i = next(i for i in range(k) if counts[i + 1] - counts[i] >= 2)
    y2 = bytearray(y)
    y2[counts[i]], y2[counts[i] + 1] = y2[counts[i] + 1], y2[counts[i]]
    add(21, f"Hint: two positions of one polynomial swapped (case 1 with the first two positions of polynomial {i} "
            "swapped)", with_hint(y2))
    y2 = bytearray(y)
    y2[total] = y2[total - 1]
    y2[omega + k - 1] += 1
    add(22, "Hint: duplicate position (case 1 with the last position of the last polynomial repeated in the next "
            "byte and that polynomial's running count raised by 1)", with_hint(y2))
    y2 = bytearray(y)
    y2[omega + k - 1] = omega + 1
    add(23, f"Hint: running count greater than omega (case 1 with the last running count set to {omega + 1})",
        with_hint(y2))
    y2 = bytearray(y)
    y2[omega + 1] = y2[omega] - 1
    add(24, "Hint: running count decreases (case 1 with the second running count set to the first minus 1)",
        with_hint(y2))

    # 25 to 27: gas
    add(25, "Case 1 input with gas available one below the cost", case1, gas_base + ref.GAS_PER_WORD - 1)
    add(26, "Case 1 input with gas available equal to the cost", case1, gas_base + ref.GAS_PER_WORD)
    add(27, "Empty input with gas available GAS_BASE - 1", b"", gas_base - 1)

    # ---- checks ----
    assert sorted(cases) == list(range(1, 28))
    assert hashlib.sha256(case1).hexdigest() == CASE1_SHA256[addr], "case 1 differs from the published digest"
    column = list(SETS).index(addr)
    vectors = []
    for case in sorted(cases):
        description, data, gas_available = cases[case]
        succeeded, gas_consumed, out = ref.precompile(addr, data, gas_available)
        if not succeeded:
            result = "out_of_gas"
            assert out == b"" and gas_consumed == gas_available
        else:
            result = {ref.SUCCESS: "success", ref.FAILURE: "failure"}[out]
        assert (result, gas_consumed) == (MIP_TABLE[case][0], MIP_TABLE[case][1][column]), (name, case)
        if succeeded and len(data) >= min_input:
            p, s, m = data[:pk_len], data[pk_len:min_input], data[min_input:]
            valid = result == "success"
            assert py.verify(p, m, s) == valid, (name, case, "dilithium-py")
            assert rust_verify(rust, p, m, s) == valid, (name, case, "backbone-ml-dsa")
            assert broken_verify(addr, p, m, s) == valid  # the harness below, with nothing broken
        vectors.append({
            "precompile": "VERIFY_" + name.replace("-", ""),
            "address": "0x" + addr.to_bytes(20, "big").hex(),
            "case": case,
            "description": description,
            "result": result,
            "input": data.hex(),
            "input_length": len(data),
            "input_sha256": hashlib.sha256(data).hexdigest(),
            "gas_available": gas_available,
            "call_status": int(succeeded),
            "return_data": out.hex(),
            "gas_consumed": gas_consumed,
        })

    def parts(case):
        data = cases[case][1]
        return data[:pk_len], data[min_input:], data[pk_len:min_input]  # pk, msg, sig

    # Cases 16 and 17 are genuine signatures: they verify in the mode they were made in.
    assert py.verify(pk, M, sig16, ctx=b"monad") and rust_verify(rust, pk, M, sig16, context=b"monad")
    # (The Rust binding's pre-hash mode takes the digest in place of the message.)
    assert hash_py.verify(pk, M, sig17)
    assert rust_verify(rust, pk, hashlib.sha512(M).digest(), sig17, hash_algorithm=pqcrypto.HashAlgorithm.Sha512)

    # Cases 18 to 22 fail for one reason each: a verifier without that check accepts them.
    for case in (18, 19):
        assert broken_verify(addr, *parts(case), too_large=lambda c, bound: False), (name, case, "no norm check")
        assert broken_verify(addr, *parts(case), too_large=lambda c, bound: abs(c) > bound), (name, case, "> for >=")
    assert broken_verify(addr, *parts(19), too_large=lambda c, bound: c >= bound)       # upper side only
    assert not broken_verify(addr, *parts(18), too_large=lambda c, bound: c >= bound)
    assert broken_verify(addr, *parts(18), too_large=lambda c, bound: -c >= bound)      # lower side only
    assert not broken_verify(addr, *parts(19), too_large=lambda c, bound: -c >= bound)
    for case in (20, 21, 22):
        assert broken_verify(addr, *parts(case), check_hint=False), (name, case, "no hint checks")
    # Case 8 is valid: a verifier whose bound is one too tight rejects it.
    assert not broken_verify(addr, *parts(8), too_large=lambda c, bound: abs(c) >= bound - 1)

    # A case 1 input sent to either other precompile fails.
    for other in ref.PARAMS:
        if other != addr:
            assert ref.precompile(other, case1, GAS_AVAILABLE)[2] == ref.FAILURE
    return vectors


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--search", action="store_true", help="repeat the searches for cases 6, 8, 18 and 19")
    parser.add_argument("-o", "--output", default="vectors.json")
    args = parser.parse_args()

    found = FOUND
    if args.search:
        with ProcessPoolExecutor() as pool:
            found = dict(zip(SETS, pool.map(search, SETS)))
        for addr, hits in found.items():
            print(f"    {addr:#06x}: {hits},")
        assert not FOUND or found == FOUND, "the search results differ from the recorded ones"
    assert found, "FOUND is empty: run with --search"

    vectors = [v for addr in SETS for v in build(addr, found[addr])]
    with open(args.output, "w") as f:
        json.dump(vectors, f, indent=2)
        f.write("\n")

    print("case  result       gas consumed (44 / 65 / 87)")
    for case in range(1, 28):
        rows = [v for v in vectors if v["case"] == case]
        print(f"{case:>4}  {rows[0]['result']:<11}  " + " / ".join(f"{v['gas_consumed']:,}" for v in rows))
    print(f"{len(vectors)} vectors written to {args.output}; "
          "the reference implementation, dilithium-py and backbone-ml-dsa agree on all of them")


if __name__ == "__main__":
    main()