"""Reference implementation of the ML-DSA verification precompiles.

VERIFY_MLDSA44, VERIFY_MLDSA65 and VERIFY_MLDSA87 at 0x1004, 0x1005 and 0x1006.

Python standard library only. Written to be read against FIPS 204 (August 13,
2024), not for speed. Algorithm numbers in the docstrings are those of FIPS 204.

    precompile(addr, data, gas_available) -> (call_succeeded, gas_consumed, return_data)
    verify(addr, pk, msg, sig)            -> bool, ML-DSA.Verify with the empty context
"""
from hashlib import shake_128, shake_256

# --------------------------------------------------------------------------
# Precompile constants (MIP, section Constants)
# --------------------------------------------------------------------------

PARAMS = {  # address: (PK_LEN, SIG_LEN, GAS_BASE)
    0x1004: (1312, 2420, 6000),
    0x1005: (1952, 3309, 10000),
    0x1006: (2592, 4627, 15000),
}
GAS_PER_WORD = 16
FAILURE = bytes(32)
SUCCESS = (1).to_bytes(32, "big")

# --------------------------------------------------------------------------
# FIPS 204 parameters (Table 1)
# --------------------------------------------------------------------------

Q = 8380417   # the prime 2^23 - 2^13 + 1
D = 13        # bits dropped from t
ZETA = 1753   # a 512th root of unity mod Q

MLDSA = {  # address: (k, l, eta, tau, lambda, gamma1, gamma2, omega)
    0x1004: (4, 4, 2, 39, 128, 1 << 17, (Q - 1) // 88, 80),   # ML-DSA-44
    0x1005: (6, 5, 4, 49, 192, 1 << 19, (Q - 1) // 32, 55),   # ML-DSA-65
    0x1006: (8, 7, 2, 60, 256, 1 << 19, (Q - 1) // 32, 75),   # ML-DSA-87
}


def beta(addr):
    """beta = tau * eta, the largest coefficient of c * s1."""
    _, _, eta, tau, _, _, _, _ = MLDSA[addr]
    return tau * eta


def c_tilde_len(addr):
    """Length of the commitment hash in bytes, lambda / 4."""
    return MLDSA[addr][4] // 4


def z_bits(addr):
    """Bits per packed z coefficient, bitlen(2 * gamma1 - 1): 18 or 20."""
    return MLDSA[addr][5].bit_length()


def w1_bits(addr):
    """Bits per packed w1 coefficient, bitlen((q - 1) / (2 * gamma2) - 1): 6 or 4."""
    return ((Q - 1) // (2 * MLDSA[addr][6]) - 1).bit_length()


# --------------------------------------------------------------------------
# Arithmetic in Z_q[X] / (X^256 + 1)
# --------------------------------------------------------------------------

def _bitrev8(x):
    """Algorithm 43."""
    return int(f"{x:08b}"[::-1], 2)


ZETAS = [pow(ZETA, _bitrev8(i), Q) for i in range(256)]
INV_256 = pow(256, -1, Q)  # 8347681


def ntt(w):
    """Algorithm 41."""
    w = list(w)
    m, length = 0, 128
    while length >= 1:
        for start in range(0, 256, 2 * length):
            m += 1
            zeta = ZETAS[m]
            for j in range(start, start + length):
                t = zeta * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        length //= 2
    return w


def intt(w_hat):
    """Algorithm 42."""
    w = list(w_hat)
    m, length = 256, 1
    while length < 256:
        for start in range(0, 256, 2 * length):
            m -= 1
            zeta = -ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = (t - w[j + length]) * zeta % Q
        length *= 2
    return [x * INV_256 % Q for x in w]


# --------------------------------------------------------------------------
# Bit packing (little-endian bit order throughout, as in Algorithms 16 to 19)
# --------------------------------------------------------------------------

def unpack_bits(data, width, count=256):
    """`count` unsigned integers of `width` bits each."""
    n = int.from_bytes(data, "little")
    mask = (1 << width) - 1
    return [(n >> (width * i)) & mask for i in range(count)]


def pack_bits(values, width):
    n = 0
    for i, v in enumerate(values):
        n |= v << (width * i)
    return n.to_bytes(len(values) * width // 8, "little")


# --------------------------------------------------------------------------
# Sampling
# --------------------------------------------------------------------------

class Xof:
    """An extendable-output function read a few bytes at a time."""

    def __init__(self, shake, seed):
        self._shake, self._seed = shake, seed
        self._buf, self._pos = b"", 0

    def read(self, n):
        end = self._pos + n
        if end > len(self._buf):
            self._buf = self._shake(self._seed).digest(max(2 * len(self._buf), end, 1024))
        out = self._buf[self._pos:end]
        self._pos = end
        return out


def rej_ntt_poly(seed):
    """Algorithm 30. A uniform polynomial, already in the NTT domain."""
    xof = Xof(shake_128, seed)
    a_hat = []
    while len(a_hat) < 256:
        b0, b1, b2 = xof.read(3)
        coeff = b0 | (b1 << 8) | ((b2 & 0x7F) << 16)  # Algorithm 14
        if coeff < Q:
            a_hat.append(coeff)
    return a_hat


def expand_a(rho, k, l):
    """Algorithm 32. The public matrix, in the NTT domain."""
    return [[rej_ntt_poly(rho + bytes([s, r])) for s in range(l)] for r in range(k)]


def sample_in_ball(c_tilde, tau):
    """Algorithm 29. A polynomial with tau coefficients of +-1 and the rest 0."""
    xof = Xof(shake_256, c_tilde)
    signs = int.from_bytes(xof.read(8), "little")
    c = [0] * 256
    for i in range(256 - tau, 256):
        j = xof.read(1)[0]
        while j > i:
            j = xof.read(1)[0]
        c[i] = c[j]
        c[j] = Q - 1 if (signs >> (i + tau - 256)) & 1 else 1
    return c


# --------------------------------------------------------------------------
# Hints
# --------------------------------------------------------------------------

def hint_bit_unpack(y, k, omega):
    """Algorithm 21. Returns None (the symbol ⊥) on a malformed hint.

    y is omega position bytes followed by k running counts.
    """
    h = [[0] * 256 for _ in range(k)]
    index = 0
    for i in range(k):
        if y[omega + i] < index or y[omega + i] > omega:
            return None  # a running count decreases or exceeds omega
        first = index
        while index < y[omega + i]:
            if index > first and y[index - 1] >= y[index]:
                return None  # positions within a polynomial not strictly increasing
            h[i][y[index]] = 1
            index += 1
    for i in range(index, omega):
        if y[i] != 0:
            return None  # an unused position byte is non-zero
    return h


def decompose(r, gamma2):
    """Algorithm 36. r = r1 * 2 * gamma2 + r0 with r0 in (-gamma2, gamma2]."""
    r %= Q
    r0 = r % (2 * gamma2)
    if r0 > gamma2:
        r0 -= 2 * gamma2
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * gamma2), r0


def use_hint(h, r, gamma2):
    """Algorithm 40. The high bits of r, corrected by the hint bit h."""
    m = (Q - 1) // (2 * gamma2)
    r1, r0 = decompose(r, gamma2)
    if h == 1:
        return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
    return r1


# --------------------------------------------------------------------------
# Verification
# --------------------------------------------------------------------------

def pk_decode(addr, pk):
    """Algorithm 23. Every PK_LEN-byte string decodes."""
    k = MLDSA[addr][0]
    rho = pk[:32]
    t1 = [unpack_bits(pk[32 + 320 * i: 352 + 320 * i], 10) for i in range(k)]
    return rho, t1


def sig_decode(addr, sig):
    """Algorithm 27. Returns (c_tilde, z, h); h is None when the hint is malformed."""
    k, l, _, _, _, gamma1, _, omega = MLDSA[addr]
    ct_len, poly_len = c_tilde_len(addr), 32 * z_bits(addr)
    c_tilde = sig[:ct_len]
    z = []
    for i in range(l):
        packed = sig[ct_len + poly_len * i: ct_len + poly_len * (i + 1)]
        z.append([gamma1 - v for v in unpack_bits(packed, z_bits(addr))])  # in (-gamma1, gamma1]
    h = hint_bit_unpack(sig[ct_len + poly_len * l:], k, omega)
    return c_tilde, z, h


def w1_encode(addr, w1):
    """Algorithm 28."""
    return b"".join(pack_bits(poly, w1_bits(addr)) for poly in w1)


def recompute_c_tilde(addr, pk, m_prime, c_tilde, z, h):
    """Lines 5 to 12 of Algorithm 8: the hash the verifier compares with c_tilde."""
    k, l, _, tau, _, _, gamma2, _ = MLDSA[addr]
    rho, t1 = pk_decode(addr, pk)

    a_hat = expand_a(rho, k, l)
    tr = shake_256(pk).digest(64)
    mu = shake_256(tr + m_prime).digest(64)
    c_hat = ntt(sample_in_ball(c_tilde, tau))
    z_hat = [ntt([c % Q for c in poly]) for poly in z]

    # w'_approx = NTT^-1(A_hat * NTT(z) - NTT(c) * NTT(t1 * 2^d)), then w1' = UseHint(h, w'_approx)
    w1 = []
    for r in range(k):
        t1_hat = ntt([(c << D) % Q for c in t1[r]])
        acc = [-c_hat[j] * t1_hat[j] for j in range(256)]
        for s in range(l):
            for j in range(256):
                acc[j] += a_hat[r][s][j] * z_hat[s][j]
        w_approx = intt([x % Q for x in acc])
        w1.append([use_hint(h[r][j], w_approx[j], gamma2) for j in range(256)])

    return shake_256(mu + w1_encode(addr, w1)).digest(len(c_tilde))


def verify_internal(addr, pk, m_prime, sig):
    """Algorithm 8, ML-DSA.Verify_internal. pk and sig have exactly PK_LEN and SIG_LEN bytes.

    The three ways to fail are numbered as in the MIP, section Verification.
    """
    gamma1 = MLDSA[addr][5]
    c_tilde, z, h = sig_decode(addr, sig)
    if h is None:
        return False  # 1. malformed hint
    if any(abs(c) >= gamma1 - beta(addr) for poly in z for c in poly):
        return False  # 2. response too large
    return recompute_c_tilde(addr, pk, m_prime, c_tilde, z, h) == c_tilde  # 3. hash mismatch


def verify(addr, pk, msg, sig):
    """Algorithm 3, ML-DSA.Verify, with ctx the empty string: M' = 0x00 ++ 0x00 ++ message."""
    return verify_internal(addr, pk, b"\x00\x00" + msg, sig)


# --------------------------------------------------------------------------
# The precompile (identical to the listing in the MIP)
# --------------------------------------------------------------------------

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


# The two tables must agree on the encoded lengths.
for _addr, (_k, _l, _, _, _lam, _g1, _, _omega) in MLDSA.items():
    assert PARAMS[_addr][0] == 32 + 320 * _k
    assert PARAMS[_addr][1] == _lam // 4 + _l * 32 * _g1.bit_length() + _omega + _k