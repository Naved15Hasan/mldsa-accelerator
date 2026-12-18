#!/usr/bin/env python3
"""Bit-exact FIPS 204 (ML-DSA) Python Reference Model for MCSA-Lite v2.0.

Implements ML-DSA-44, ML-DSA-65, and ML-DSA-87:
  - KeyGen (internal & external)
  - Sign (internal, pure ML-DSA hedged & deterministic, HashML-DSA, ExternalMu)
  - Verify (internal, pure ML-DSA, HashML-DSA, ExternalMu)
  - All primitive samplers, NTT/INTT, auxiliary polynomial units, and bit-packers
  - 184-bit (8 x 23-bit) hardware BRAM word packing helpers matching mcsa_pkg.sv
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# FIPS 204 Global Field & Geometry Constants
# ---------------------------------------------------------------------------
Q: int = 8380417  # 2^23 - 2^13 + 1
N: int = 256
D: int = 13
ZETA_ROOT: int = 1753
INV_N_MOD_Q: int = pow(N, -1, Q)  # 8347681

COEFF_W: int = 23
LANES: int = 8
WORD_W: int = COEFF_W * LANES  # 184 bits
POLY_WORDS: int = N // LANES   # 32 words/poly


@dataclass(frozen=True)
class MLDSAParams:
    name: str
    sec_lvl_code: int  # matches mcsa_pkg::sec_lvl_e (0=44, 1=65, 2=87)
    k: int
    l: int
    eta: int
    tau: int
    beta: int
    gamma1: int
    gamma2: int
    omega: int
    lam: int  # security strength parameter lambda in {128, 192, 256}

    @property
    def c_tilde_bytes(self) -> int:
        return self.lam // 4

    @property
    def gamma1_bits(self) -> int:
        return (2 * self.gamma1 - 1).bit_length()

    @property
    def eta_bits(self) -> int:
        return (2 * self.eta).bit_length()

    @property
    def w1_max(self) -> int:
        return (Q - 1) // (2 * self.gamma2) - 1

    @property
    def w1_bits(self) -> int:
        return self.w1_max.bit_length()

    @property
    def pk_bytes(self) -> int:
        return 32 + self.k * 32 * (23 - D)

    @property
    def sk_bytes(self) -> int:
        return (
            32
            + 32
            + 64
            + self.l * 32 * self.eta_bits
            + self.k * 32 * self.eta_bits
            + self.k * 32 * D
        )

    @property
    def sig_bytes(self) -> int:
        return self.c_tilde_bytes + self.l * 32 * self.gamma1_bits + self.omega + self.k


PARAMS: Dict[str, MLDSAParams] = {
    "ML-DSA-44": MLDSAParams(
        name="ML-DSA-44",
        sec_lvl_code=0,
        k=4,
        l=4,
        eta=2,
        tau=39,
        beta=78,
        gamma1=1 << 17,
        gamma2=(Q - 1) // 88,  # 95232
        omega=80,
        lam=128,
    ),
    "ML-DSA-65": MLDSAParams(
        name="ML-DSA-65",
        sec_lvl_code=1,
        k=6,
        l=5,
        eta=4,
        tau=49,
        beta=196,
        gamma1=1 << 19,
        gamma2=(Q - 1) // 32,  # 261888
        omega=55,
        lam=192,
    ),
    "ML-DSA-87": MLDSAParams(
        name="ML-DSA-87",
        sec_lvl_code=2,
        k=8,
        l=7,
        eta=2,
        tau=60,
        beta=120,
        gamma1=1 << 19,
        gamma2=(Q - 1) // 32,  # 261888
        omega=75,
        lam=256,
    ),
}

# Precomputed DER-encoded OIDs for HashML-DSA (FIPS 204 Sec 5.4 / NIST CSOR)
HASH_OIDS: Dict[str, Tuple[bytes, str, Optional[int]]] = {
    "SHA2-224":     (bytes.fromhex("0609608648016503040204"), "sha224",     None),
    "SHA2-256":     (bytes.fromhex("0609608648016503040201"), "sha256",     None),
    "SHA2-384":     (bytes.fromhex("0609608648016503040202"), "sha384",     None),
    "SHA2-512":     (bytes.fromhex("0609608648016503040203"), "sha512",     None),
    "SHA2-512/224": (bytes.fromhex("0609608648016503040205"), "sha512_224", None),
    "SHA2-512/256": (bytes.fromhex("0609608648016503040206"), "sha512_256", None),
    "SHA3-224":     (bytes.fromhex("0609608648016503040207"), "sha3_224",   None),
    "SHA3-256":     (bytes.fromhex("0609608648016503040208"), "sha3_256",   None),
    "SHA3-384":     (bytes.fromhex("0609608648016503040209"), "sha3_384",   None),
    "SHA3-512":     (bytes.fromhex("060960864801650304020a"), "sha3_512",   None),
    "SHAKE-128":    (bytes.fromhex("060960864801650304020b"), "shake_128",  32),
    "SHAKE-256":    (bytes.fromhex("060960864801650304020c"), "shake_256",  64),
}


def get_params(level: str | int | MLDSAParams) -> MLDSAParams:
    if isinstance(level, MLDSAParams):
        return level
    if isinstance(level, int):
        mapping = {44: "ML-DSA-44", 65: "ML-DSA-65", 87: "ML-DSA-87",
                   0: "ML-DSA-44", 1: "ML-DSA-65", 2: "ML-DSA-87"}
        if level not in mapping:
            raise ValueError(f"Unsupported security level integer: {level}")
        return PARAMS[mapping[level]]
    norm = level.strip().upper()
    if norm in PARAMS:
        return PARAMS[norm]
    raise ValueError(f"Unsupported parameter set: {level}")


# ---------------------------------------------------------------------------
# Bit-reversal & Precomputed NTT Twiddle Table (FIPS 204 Appendix B)
# ---------------------------------------------------------------------------
def _bitrev8(x: int) -> int:
    r = 0
    for _ in range(8):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


ZETAS: List[int] = [pow(ZETA_ROOT, _bitrev8(k), Q) for k in range(N)]
NEG_ZETAS: List[int] = [(Q - z) % Q for z in ZETAS]


# ---------------------------------------------------------------------------
# Modular Arithmetic & Auxiliary Polynomial Functions (FIPS 204 Sec 7.2-7.3)
# ---------------------------------------------------------------------------
def mod_q(x: int) -> int:
    return x % Q


def mod_pm(m: int, alpha: int) -> int:
    """Centered modular reduction m mod+- alpha in [-(alpha//2 - 1), alpha//2] (even alpha)."""
    r = m % alpha
    if r > (alpha >> 1):
        r -= alpha
    return r


def center_q(x: int) -> int:
    """Map x mod q into [-(q-1)//2, (q-1)//2]."""
    r = x % Q
    if r > ((Q - 1) >> 1):
        r -= Q
    return r


def inf_norm(poly_or_vec: Sequence[int] | Sequence[Sequence[int]]) -> int:
    """Infinity norm ||v||_inf in centered mod+- q representation."""
    if not poly_or_vec:
        return 0
    q = Q
    half_q = (q - 1) >> 1
    if isinstance(poly_or_vec[0], int):
        best = 0
        for c in poly_or_vec:  # type: ignore[union-attr]
            r = c % q
            if r > half_q:
                r = q - r
            if r > best:
                best = r
        return best
    best = 0
    for p in poly_or_vec:  # type: ignore[union-attr]
        for c in p:  # type: ignore[union-attr]
            r = c % q
            if r > half_q:
                r = q - r
            if r > best:
                best = r
    return best


def power2round(r: int, d: int = D) -> Tuple[int, int]:
    """FIPS 204 Algorithm 35: Power2Round(r) -> (r1, r0)."""
    r_plus = r % Q
    two_d = 1 << d
    r0 = mod_pm(r_plus, two_d)
    r1 = (r_plus - r0) >> d
    return r1, r0


def decompose(r: int, gamma2: int) -> Tuple[int, int]:
    """FIPS 204 Algorithm 36: Decompose(r) -> (r1, r0)."""
    r_plus = r % Q
    two_g2 = 2 * gamma2
    r0 = mod_pm(r_plus, two_g2)
    if r_plus - r0 == Q - 1:
        r1 = 0
        r0 -= 1
    else:
        r1 = (r_plus - r0) // two_g2
    return r1, r0


def high_bits(r: int, gamma2: int) -> int:
    """FIPS 204 Algorithm 37: HighBits(r)."""
    return decompose(r, gamma2)[0]


def low_bits(r: int, gamma2: int) -> int:
    """FIPS 204 Algorithm 38: LowBits(r)."""
    return decompose(r, gamma2)[1]


def _poly_high_bits(poly: Sequence[int], gamma2: int) -> List[int]:
    q = Q
    q_m1 = q - 1
    two_g2 = 2 * gamma2
    out = [0] * N
    for idx, r in enumerate(poly):
        r_plus = r % q
        r0 = r_plus % two_g2
        if r0 > gamma2:
            r0 -= two_g2
        if r_plus - r0 == q_m1:
            out[idx] = 0
        else:
            out[idx] = (r_plus - r0) // two_g2
    return out


def _poly_low_bits(poly: Sequence[int], gamma2: int) -> List[int]:
    q = Q
    q_m1 = q - 1
    two_g2 = 2 * gamma2
    out = [0] * N
    for idx, r in enumerate(poly):
        r_plus = r % q
        r0 = r_plus % two_g2
        if r0 > gamma2:
            r0 -= two_g2
        if r_plus - r0 == q_m1:
            r0 -= 1
        out[idx] = r0
    return out


def make_hint(z: int, r: int, gamma2: int) -> int:
    """FIPS 204 Algorithm 39: MakeHint(z, r) -> {0, 1}."""
    r1 = high_bits(r, gamma2)
    v1 = high_bits((r + z) % Q, gamma2)
    return 1 if r1 != v1 else 0


def use_hint(h: int, r: int, gamma2: int) -> int:
    """FIPS 204 Algorithm 40: UseHint(h, r)."""
    m = (Q - 1) // (2 * gamma2)
    r1, r0 = decompose(r, gamma2)
    if h == 1 and r0 > 0:
        return (r1 + 1) % m
    if h == 1 and r0 <= 0:
        return (r1 - 1) % m
    return r1


# ---------------------------------------------------------------------------
# NTT / INTT & Polynomial Ring Arithmetic (FIPS 204 Algorithms 41-45)
# ---------------------------------------------------------------------------
def ntt(w: Sequence[int]) -> List[int]:
    """FIPS 204 Algorithm 41: Forward NTT in [0, q)."""
    q = Q
    w_hat = [c % q for c in w]
    zetas = ZETAS
    m = 0
    length = 128
    while length >= 2:
        start = 0
        while start < 256:
            m += 1
            z = zetas[m]
            end = start + length
            for j in range(start, end):
                u = w_hat[j]
                t = (z * w_hat[j + length]) % q
                s = u + t
                w_hat[j] = s - q if s >= q else s
                d = u - t
                w_hat[j + length] = d + q if d < 0 else d
            start = end + length
        length >>= 1
    # Final stage: length == 1
    for j in range(0, 256, 2):
        m += 1
        z = zetas[m]
        u = w_hat[j]
        t = (z * w_hat[j + 1]) % q
        s = u + t
        w_hat[j] = s - q if s >= q else s
        d = u - t
        w_hat[j + 1] = d + q if d < 0 else d
    return w_hat


def intt(w_hat: Sequence[int]) -> List[int]:
    """FIPS 204 Algorithm 42: Inverse NTT in [0, q)."""
    q = Q
    w = [c % q for c in w_hat]
    neg_zetas = NEG_ZETAS
    m = 256
    # First stage: length == 1
    for j in range(0, 256, 2):
        m -= 1
        z = neg_zetas[m]
        a = w[j]
        b = w[j + 1]
        s = a + b
        w[j] = s - q if s >= q else s
        w[j + 1] = (z * (a - b)) % q
    length = 2
    while length < 256:
        start = 0
        while start < 256:
            m -= 1
            z = neg_zetas[m]
            end = start + length
            for j in range(start, end):
                a = w[j]
                b = w[j + length]
                s = a + b
                w[j] = s - q if s >= q else s
                w[j + length] = (z * (a - b)) % q
            start = end + length
        length <<= 1
    f = INV_N_MOD_Q
    return [(f * x) % q for x in w]


def poly_add(a: Sequence[int], b: Sequence[int]) -> List[int]:
    q = Q
    return [(x + y) % q for x, y in zip(a, b)]


def poly_sub(a: Sequence[int], b: Sequence[int]) -> List[int]:
    q = Q
    return [(x - y) % q for x, y in zip(a, b)]


def poly_mul_ntt(a_hat: Sequence[int], b_hat: Sequence[int]) -> List[int]:
    q = Q
    return [(x * y) % q for x, y in zip(a_hat, b_hat)]


def mat_vec_mul_ntt(a_hat: Sequence[Sequence[Sequence[int]]], v_hat: Sequence[Sequence[int]]) -> List[List[int]]:
    """FIPS 204 Algorithm 48: MatrixVectorNTT(A_hat, v_hat)."""
    k = len(a_hat)
    l = len(v_hat)
    q = Q
    out: List[List[int]] = []
    for i in range(k):
        acc = [0] * N
        row = a_hat[i]
        for j in range(l):
            aij = row[j]
            vj = v_hat[j]
            for idx in range(N):
                acc[idx] = (acc[idx] + aij[idx] * vj[idx]) % q
        out.append(acc)
    return out


# ---------------------------------------------------------------------------
# Bit-Packing & Encoding (FIPS 204 Algorithms 9-27)
# ---------------------------------------------------------------------------
def int_to_bytes(x: int, alpha: int) -> bytes:
    return x.to_bytes(alpha, "little")


def _bits_to_bytes(bits: Sequence[int]) -> bytes:
    n_bytes = (len(bits) + 7) // 8
    out = bytearray(n_bytes)
    for i, b in enumerate(bits):
        if b:
            out[i >> 3] |= 1 << (i & 7)
    return bytes(out)


def _pack_coeffs_le(coeffs: Sequence[int], bitlen: int) -> bytes:
    """Pack 256 non-negative integers of width `bitlen` LSB-first into 32*bitlen bytes."""
    acc = 0
    for i, val in enumerate(coeffs):
        acc |= val << (i * bitlen)
    return acc.to_bytes(32 * bitlen, "little")


def _unpack_coeffs_le(data: bytes, bitlen: int) -> List[int]:
    """Unpack 256 non-negative integers of width `bitlen` LSB-first from 32*bitlen bytes."""
    acc = int.from_bytes(data, "little")
    mask = (1 << bitlen) - 1
    return [(acc >> (i * bitlen)) & mask for i in range(N)]


def simple_bit_pack(w: Sequence[int], b: int) -> bytes:
    """FIPS 204 Algorithm 16: SimpleBitPack(w, b)."""
    bitlen = b.bit_length()
    return _pack_coeffs_le(w, bitlen)


def simple_bit_unpack(v: bytes, b: int) -> List[int]:
    """FIPS 204 Algorithm 18: SimpleBitUnpack(v, b)."""
    bitlen = b.bit_length()
    if len(v) != 32 * bitlen:
        raise ValueError(f"Expected {32 * bitlen} bytes, got {len(v)}")
    return _unpack_coeffs_le(v, bitlen)


def bit_pack(w: Sequence[int], a: int, b: int) -> bytes:
    """FIPS 204 Algorithm 17: BitPack(w, a, b)."""
    bitlen = (a + b).bit_length()
    encoded = [b - c for c in w]
    return _pack_coeffs_le(encoded, bitlen)


def bit_unpack(v: bytes, a: int, b: int, strict: bool = False) -> List[int]:
    """FIPS 204 Algorithm 19: BitUnpack(v, a, b).

    When strict=True, raises ValueError if any unpacked unsigned value z > a + b
    (i.e. resulting coefficient < -a).
    """
    bitlen = (a + b).bit_length()
    if len(v) != 32 * bitlen:
        raise ValueError(f"Expected {32 * bitlen} bytes, got {len(v)}")
    raw = _unpack_coeffs_le(v, bitlen)
    if strict:
        limit = a + b
        for z in raw:
            if z > limit:
                raise ValueError(f"BitUnpack coefficient out of range: z={z} > a+b={limit}")
    return [b - z for z in raw]


def hint_bit_pack(h: Sequence[Sequence[int]], omega: int, k: int) -> bytes:
    """FIPS 204 Algorithm 20: HintBitPack(h)."""
    y = bytearray(omega + k)
    index = 0
    for i in range(k):
        for j in range(N):
            if h[i][j] != 0:
                y[index] = j
                index += 1
        y[omega + i] = index
    return bytes(y)


def hint_bit_unpack(y: bytes, omega: int, k: int) -> Optional[List[List[int]]]:
    """FIPS 204 Algorithm 21: HintBitUnpack(y) -> h or None if malformed."""
    if len(y) != omega + k:
        return None
    h = [[0] * N for _ in range(k)]
    index = 0
    for i in range(k):
        limit = y[omega + i]
        if limit < index or limit > omega:
            return None
        first = index
        while index < limit:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    for i in range(index, omega):
        if y[i] != 0:
            return None
    return h


def pk_encode(rho: bytes, t1: Sequence[Sequence[int]], params: MLDSAParams) -> bytes:
    """FIPS 204 Algorithm 22: pkEncode(rho, t1)."""
    out = bytearray(rho)
    b = (1 << (23 - D)) - 1  # 2^10 - 1 = 1023
    for i in range(params.k):
        out.extend(simple_bit_pack(t1[i], b))
    return bytes(out)


def pk_decode(pk: bytes, params: MLDSAParams) -> Tuple[bytes, List[List[int]]]:
    """FIPS 204 Algorithm 23: pkDecode(pk)."""
    if len(pk) != params.pk_bytes:
        raise ValueError(f"Invalid pk length {len(pk)}, expected {params.pk_bytes}")
    rho = pk[:32]
    b = (1 << (23 - D)) - 1
    step = 32 * (23 - D)  # 320
    t1 = [simple_bit_unpack(pk[32 + i * step : 32 + (i + 1) * step], b) for i in range(params.k)]
    return rho, t1


def sk_encode(
    rho: bytes,
    key_k: bytes,
    tr: bytes,
    s1: Sequence[Sequence[int]],
    s2: Sequence[Sequence[int]],
    t0: Sequence[Sequence[int]],
    params: MLDSAParams,
) -> bytes:
    """FIPS 204 Algorithm 24: skEncode(rho, K, tr, s1, s2, t0)."""
    out = bytearray(rho)
    out.extend(key_k)
    out.extend(tr)
    for i in range(params.l):
        out.extend(bit_pack(s1[i], params.eta, params.eta))
    for i in range(params.k):
        out.extend(bit_pack(s2[i], params.eta, params.eta))
    half_t0 = 1 << (D - 1)
    for i in range(params.k):
        out.extend(bit_pack(t0[i], half_t0 - 1, half_t0))
    return bytes(out)


def sk_decode(
    sk: bytes, params: MLDSAParams, strict: bool = True
) -> Tuple[bytes, bytes, bytes, List[List[int]], List[List[int]], List[List[int]]]:
    """FIPS 204 Algorithm 25: skDecode(sk)."""
    if len(sk) != params.sk_bytes:
        raise ValueError(f"Invalid sk length {len(sk)}, expected {params.sk_bytes}")
    off = 0
    rho = sk[off : off + 32]; off += 32
    key_k = sk[off : off + 32]; off += 32
    tr = sk[off : off + 64]; off += 64

    s_step = 32 * params.eta_bits
    s1 = []
    for _ in range(params.l):
        s1.append(bit_unpack(sk[off : off + s_step], params.eta, params.eta, strict=strict))
        off += s_step
    s2 = []
    for _ in range(params.k):
        s2.append(bit_unpack(sk[off : off + s_step], params.eta, params.eta, strict=strict))
        off += s_step

    t0_step = 32 * D
    half_t0 = 1 << (D - 1)
    t0 = []
    for _ in range(params.k):
        t0.append(bit_unpack(sk[off : off + t0_step], half_t0 - 1, half_t0, strict=strict))
        off += t0_step

    return rho, key_k, tr, s1, s2, t0


def sig_encode(
    c_tilde: bytes, z: Sequence[Sequence[int]], h: Sequence[Sequence[int]], params: MLDSAParams
) -> bytes:
    """FIPS 204 Algorithm 26: sigEncode(c_tilde, z, h)."""
    out = bytearray(c_tilde)
    for i in range(params.l):
        out.extend(bit_pack(z[i], params.gamma1 - 1, params.gamma1))
    out.extend(hint_bit_pack(h, params.omega, params.k))
    return bytes(out)


def sig_decode(
    sig: bytes, params: MLDSAParams
) -> Tuple[bytes, List[List[int]], Optional[List[List[int]]]]:
    """FIPS 204 Algorithm 27: sigDecode(sig)."""
    if len(sig) != params.sig_bytes:
        raise ValueError(f"Invalid sig length {len(sig)}, expected {params.sig_bytes}")
    off = 0
    c_tilde = sig[off : off + params.c_tilde_bytes]
    off += params.c_tilde_bytes
    z_step = 32 * params.gamma1_bits
    z = []
    for _ in range(params.l):
        z.append(bit_unpack(sig[off : off + z_step], params.gamma1 - 1, params.gamma1))
        off += z_step
    h = hint_bit_unpack(sig[off:], params.omega, params.k)
    return c_tilde, z, h


def w1_encode(w1: Sequence[Sequence[int]], params: MLDSAParams) -> bytes:
    """FIPS 204 Algorithm 28: w1Encode(w1)."""
    out = bytearray()
    b = params.w1_max
    for i in range(params.k):
        out.extend(simple_bit_pack(w1[i], b))
    return bytes(out)


# ---------------------------------------------------------------------------
# XOF Stream Helper & Cryptographic Samplers (Algorithms 29-34)
# ---------------------------------------------------------------------------
class _XofReader:
    """Incremental chunk reader over hashlib SHAKE XOF (since hashlib has no .squeeze())."""

    def __init__(self, alg: str, seed: bytes, initial_bytes: int = 256) -> None:
        self._alg = alg
        self._seed = seed
        self._buf = b""
        self._pos = 0
        self._cap = initial_bytes
        self._refill(initial_bytes)

    def _refill(self, min_total: int) -> None:
        while self._cap < min_total:
            self._cap *= 2
        h = hashlib.new(self._alg, self._seed)
        self._buf = h.digest(self._cap)

    def read(self, n: int) -> bytes:
        if self._pos + n > len(self._buf):
            self._refill(self._pos + max(n, self._cap))
        chunk = self._buf[self._pos : self._pos + n]
        self._pos += n
        return chunk


def sample_in_ball(rho: bytes, tau: int) -> List[int]:
    """FIPS 204 Algorithm 29: SampleInBall(rho) -> c in {-1, 0, 1}^256 (returned mod Q)."""
    c = [0] * N
    reader = _XofReader("shake_256", rho, initial_bytes=512)
    s = reader.read(8)
    signs = int.from_bytes(s, "little")
    for i in range(N - tau, N):
        j = reader.read(1)[0]
        while j > i:
            j = reader.read(1)[0]
        c[i] = c[j]
        c[j] = (Q - 1) if (signs & 1) else 1
        signs >>= 1
    return c


def rej_ntt_poly(rho: bytes, r: int, s: int) -> List[int]:
    """FIPS 204 Algorithm 30: RejNTTPoly(rho || IntegerToBytes(s,1) || IntegerToBytes(r,1))."""
    seed = rho + bytes([s & 0xFF, r & 0xFF])
    q = Q
    cap = 1008  # multiple of 3 (> 768 bytes needed for 256 accepted samples almost always)
    buf = hashlib.shake_128(seed).digest(cap)
    a = [0] * N
    j = 0
    pos = 0
    while j < N:
        if pos + 3 > cap:
            cap *= 2
            buf = hashlib.shake_128(seed).digest(cap)
        val = buf[pos] | (buf[pos + 1] << 8) | ((buf[pos + 2] & 0x7F) << 16)
        pos += 3
        if val < q:
            a[j] = val
            j += 1
    return a


def rej_bounded_poly(rho_prime: bytes, r: int, eta: int) -> List[int]:
    """FIPS 204 Algorithm 31: RejBoundedPoly(rho_prime || IntegerToBytes(r, 2))."""
    seed = rho_prime + int_to_bytes(r, 2)
    reader = _XofReader("shake_256", seed, initial_bytes=512)
    a = [0] * N
    j = 0
    if eta == 2:
        while j < N:
            z = reader.read(1)[0]
            z0 = z & 0x0F
            z1 = z >> 4
            if z0 < 15:
                a[j] = 2 - (z0 % 5)
                j += 1
            if z1 < 15 and j < N:
                a[j] = 2 - (z1 % 5)
                j += 1
    elif eta == 4:
        while j < N:
            z = reader.read(1)[0]
            z0 = z & 0x0F
            z1 = z >> 4
            if z0 < 9:
                a[j] = 4 - z0
                j += 1
            if z1 < 9 and j < N:
                a[j] = 4 - z1
                j += 1
    else:
        raise ValueError(f"Unsupported eta={eta}")
    return a


def expand_a(rho: bytes, params: MLDSAParams) -> List[List[List[int]]]:
    """FIPS 204 Algorithm 32: ExpandA(rho) -> k x l matrix in T_q."""
    return [
        [rej_ntt_poly(rho, i, j) for j in range(params.l)]
        for i in range(params.k)
    ]


def expand_s(rho_prime: bytes, params: MLDSAParams) -> Tuple[List[List[int]], List[List[int]]]:
    """FIPS 204 Algorithm 33: ExpandS(rho_prime) -> (s1, s2)."""
    s1 = [rej_bounded_poly(rho_prime, r, params.eta) for r in range(params.l)]
    s2 = [rej_bounded_poly(rho_prime, r + params.l, params.eta) for r in range(params.k)]
    return s1, s2


def expand_mask(rho_pp: bytes, kappa: int, params: MLDSAParams) -> List[List[int]]:
    """FIPS 204 Algorithm 34: ExpandMask(rho_pp, kappa) -> l-vector of signed coeffs."""
    c_bits = params.gamma1_bits
    n_bytes = 32 * c_bits
    y: List[List[int]] = []
    for r in range(params.l):
        seed = rho_pp + int_to_bytes(kappa + r, 2)
        v = hashlib.shake_256(seed).digest(n_bytes)
        y.append(bit_unpack(v, params.gamma1 - 1, params.gamma1))
    return y


# ---------------------------------------------------------------------------
# Domain Separation & Mu Computation (FIPS 204 Sec 5.2 - 5.4)
# ---------------------------------------------------------------------------
def build_pure_m_prime(msg: bytes, ctx: bytes = b"") -> bytes:
    if len(ctx) > 255:
        raise ValueError(f"Context length {len(ctx)} exceeds 255 bytes")
    return b"\x00" + bytes([len(ctx)]) + ctx + msg


def build_prehash_m_prime(msg: bytes, hash_alg: str, ctx: bytes = b"") -> bytes:
    if len(ctx) > 255:
        raise ValueError(f"Context length {len(ctx)} exceeds 255 bytes")
    if hash_alg not in HASH_OIDS:
        raise ValueError(f"Unsupported pre-hash algorithm: {hash_alg}")
    oid, py_alg, xof_len = HASH_OIDS[hash_alg]
    h = hashlib.new(py_alg, msg)
    ph_m = h.digest(xof_len) if xof_len is not None else h.digest()
    return b"\x01" + bytes([len(ctx)]) + ctx + oid + ph_m


def compute_mu(tr: bytes, m_prime: bytes) -> bytes:
    """Compute mu = SHAKE256(tr || M', 64)."""
    return hashlib.shake_256(tr + m_prime).digest(64)


# ---------------------------------------------------------------------------
# Core Algorithms: KeyGen, Sign, Verify (FIPS 204 Algorithms 1-8)
# ---------------------------------------------------------------------------
def keygen_internal(
    xi: bytes,
    level: str | int | MLDSAParams,
    trace: Optional[Dict[str, Any]] = None,
) -> Tuple[bytes, bytes]:
    """FIPS 204 Algorithm 6: ML-DSA.KeyGen_internal(xi)."""
    if len(xi) != 32:
        raise ValueError(f"xi must be 32 bytes, got {len(xi)}")
    p = get_params(level)

    h_out = hashlib.shake_256(xi + bytes([p.k, p.l])).digest(128)
    rho = h_out[:32]
    rho_prime = h_out[32:96]
    key_k = h_out[96:128]

    a_hat = expand_a(rho, p)
    s1, s2 = expand_s(rho_prime, p)

    s1_hat = [ntt(poly) for poly in s1]
    as1_hat = mat_vec_mul_ntt(a_hat, s1_hat)
    as1 = [intt(poly) for poly in as1_hat]
    t = [poly_add(as1[i], s2[i]) for i in range(p.k)]

    t1: List[List[int]] = []
    t0: List[List[int]] = []
    for i in range(p.k):
        p1, p0 = [], []
        for c in t[i]:
            r1, r0 = power2round(c, D)
            p1.append(r1)
            p0.append(r0)
        t1.append(p1)
        t0.append(p0)

    pk = pk_encode(rho, t1, p)
    tr = hashlib.shake_256(pk).digest(64)
    sk = sk_encode(rho, key_k, tr, s1, s2, t0, p)

    if trace is not None:
        trace.update(
            {
                "xi": xi,
                "rho": rho,
                "rho_prime": rho_prime,
                "K": key_k,
                "tr": tr,
                "a_hat": a_hat,
                "s1": s1,
                "s2": s2,
                "s1_hat": s1_hat,
                "as1": as1,
                "t": t,
                "t1": t1,
                "t0": t0,
                "pk": pk,
                "sk": sk,
            }
        )
    return pk, sk


def keygen(
    seed: bytes, level: str | int | MLDSAParams, trace: Optional[Dict[str, Any]] = None
) -> Tuple[bytes, bytes]:
    """FIPS 204 Algorithm 1: ML-DSA.KeyGen."""
    return keygen_internal(seed, level, trace=trace)


def sign_internal(
    sk: bytes,
    mu: bytes,
    rnd: bytes,
    level: str | int | MLDSAParams,
    trace: Optional[Dict[str, Any]] = None,
) -> bytes:
    """FIPS 204 Algorithm 7: ML-DSA.Sign_internal(sk, mu, rnd)."""
    if len(mu) != 64:
        raise ValueError(f"mu must be 64 bytes, got {len(mu)}")
    if len(rnd) != 32:
        raise ValueError(f"rnd must be 32 bytes, got {len(rnd)}")
    p = get_params(level)
    rho, key_k, tr, s1, s2, t0 = sk_decode(sk, p, strict=True)

    s1_hat = [ntt(poly) for poly in s1]
    s2_hat = [ntt(poly) for poly in s2]
    t0_hat = [ntt(poly) for poly in t0]
    a_hat = expand_a(rho, p)

    rho_pp = hashlib.shake_256(key_k + rnd + mu).digest(64)
    kappa = 0
    attempts: List[Dict[str, Any]] = []

    while True:
        y = expand_mask(rho_pp, kappa, p)
        y_hat = [ntt(poly) for poly in y]
        ay_hat = mat_vec_mul_ntt(a_hat, y_hat)
        w = [intt(poly) for poly in ay_hat]

        w1 = [_poly_high_bits(poly, p.gamma2) for poly in w]
        w1_packed = w1_encode(w1, p)
        c_tilde = hashlib.shake_256(mu + w1_packed).digest(p.c_tilde_bytes)
        c = sample_in_ball(c_tilde, p.tau)
        c_hat = ntt(c)

        cs1 = [intt(poly_mul_ntt(c_hat, s1_hat[j])) for j in range(p.l)]
        cs2 = [intt(poly_mul_ntt(c_hat, s2_hat[i])) for i in range(p.k)]

        z = [poly_add(y[j], cs1[j]) for j in range(p.l)]
        w_minus_cs2 = [poly_sub(w[i], cs2[i]) for i in range(p.k)]
        r0 = [_poly_low_bits(poly, p.gamma2) for poly in w_minus_cs2]

        z_norm = inf_norm(z)
        r0_norm = max(abs(val) for poly in r0 for val in poly)

        if z_norm >= p.gamma1 - p.beta or r0_norm >= p.gamma2 - p.beta:
            if trace is not None:
                attempts.append(
                    {
                        "kappa": kappa,
                        "accepted": False,
                        "reason": "z_or_r0_norm",
                        "y": y,
                        "y_hat": y_hat,
                        "ay_hat": ay_hat,
                        "w": w,
                        "w1": w1,
                        "c_tilde": c_tilde,
                        "c": c,
                        "c_hat": c_hat,
                        "cs1": cs1,
                        "cs2": cs2,
                        "z": z,
                        "r0": r0,
                    }
                )
            kappa += p.l
            continue

        ct0 = [intt(poly_mul_ntt(c_hat, t0_hat[i])) for i in range(p.k)]
        w_cs2_ct0 = [poly_add(w_minus_cs2[i], ct0[i]) for i in range(p.k)]
        h = [
            [make_hint((Q - ct0[i][idx]) % Q, w_cs2_ct0[i][idx], p.gamma2) for idx in range(N)]
            for i in range(p.k)
        ]

        ct0_norm = inf_norm(ct0)
        h_weight = sum(bit for poly in h for bit in poly)
        if ct0_norm >= p.gamma2 or h_weight > p.omega:
            if trace is not None:
                attempts.append(
                    {
                        "kappa": kappa,
                        "accepted": False,
                        "reason": "ct0_or_h_weight",
                        "y": y,
                        "y_hat": y_hat,
                        "ay_hat": ay_hat,
                        "w": w,
                        "w1": w1,
                        "c_tilde": c_tilde,
                        "c": c,
                        "c_hat": c_hat,
                        "cs1": cs1,
                        "cs2": cs2,
                        "z": z,
                        "r0": r0,
                        "ct0": ct0,
                        "h": h,
                    }
                )
            kappa += p.l
            continue

        z_centered = [[center_q(val) for val in poly] for poly in z]
        sig = sig_encode(c_tilde, z_centered, h, p)
        if trace is not None:
            attempts.append(
                {
                    "kappa": kappa,
                    "accepted": True,
                    "y": y,
                    "y_hat": y_hat,
                    "ay_hat": ay_hat,
                    "w": w,
                    "w1": w1,
                    "c_tilde": c_tilde,
                    "c": c,
                    "c_hat": c_hat,
                    "cs1": cs1,
                    "cs2": cs2,
                    "z": z,
                    "z_centered": z_centered,
                    "r0": r0,
                    "ct0": ct0,
                    "h": h,
                }
            )
            trace.update(
                {
                    "rho": rho,
                    "tr": tr,
                    "mu": mu,
                    "rnd": rnd,
                    "rho_pp": rho_pp,
                    "final_kappa": kappa,
                    "attempts": attempts,
                    "sig": sig,
                }
            )
        return sig


def sign(
    sk: bytes,
    msg: bytes,
    level: str | int | MLDSAParams,
    ctx: bytes = b"",
    rnd: Optional[bytes] = None,
    deterministic: bool = True,
    external_mu: bool = False,
    hash_alg: Optional[str] = None,
    trace: Optional[Dict[str, Any]] = None,
) -> bytes:
    """High-level ML-DSA Sign supporting pure, preHash, hedged/det, and ExternalMu."""
    p = get_params(level)
    if rnd is None:
        if not deterministic:
            raise ValueError("Hedged signing requires explicit 32-byte rnd for deterministic replay")
        rnd = b"\x00" * 32

    if external_mu:
        if len(msg) != 64:
            raise ValueError(f"ExternalMu expects 64-byte mu, got {len(msg)}")
        mu = msg
    else:
        _, _, tr, _, _, _ = sk_decode(sk, p, strict=True)
        if hash_alg and hash_alg.lower() != "none":
            m_prime = build_prehash_m_prime(msg, hash_alg, ctx)
        else:
            m_prime = build_pure_m_prime(msg, ctx)
        mu = compute_mu(tr, m_prime)

    return sign_internal(sk, mu, rnd, p, trace=trace)


def verify_internal(
    pk: bytes,
    mu: bytes,
    sig: bytes,
    level: str | int | MLDSAParams,
    trace: Optional[Dict[str, Any]] = None,
) -> bool:
    """FIPS 204 Algorithm 8: ML-DSA.Verify_internal(pk, mu, sig)."""
    p = get_params(level)
    if len(mu) != 64:
        return False
    try:
        rho, t1 = pk_decode(pk, p)
        c_tilde, z, h = sig_decode(sig, p)
    except ValueError:
        return False

    if h is None:
        return False

    if inf_norm(z) >= p.gamma1 - p.beta:
        return False

    a_hat = expand_a(rho, p)
    z_hat = [ntt(poly) for poly in z]
    az_hat = mat_vec_mul_ntt(a_hat, z_hat)

    c = sample_in_ball(c_tilde, p.tau)
    c_hat = ntt(c)
    t1_shifted_hat = [ntt([(coeff << D) % Q for coeff in poly]) for poly in t1]
    ct1_hat = [poly_mul_ntt(c_hat, t1_shifted_hat[i]) for i in range(p.k)]

    w_approx_hat = [poly_sub(az_hat[i], ct1_hat[i]) for i in range(p.k)]
    w_approx = [intt(poly) for poly in w_approx_hat]

    w1_prime = [
        [use_hint(h[i][idx], w_approx[i][idx], p.gamma2) for idx in range(N)]
        for i in range(p.k)
    ]
    c_tilde_prime = hashlib.shake_256(mu + w1_encode(w1_prime, p)).digest(p.c_tilde_bytes)
    valid = c_tilde == c_tilde_prime

    if trace is not None:
        trace.update(
            {
                "rho": rho,
                "t1": t1,
                "mu": mu,
                "c_tilde": c_tilde,
                "z": z,
                "h": h,
                "az_hat": az_hat,
                "c": c,
                "c_hat": c_hat,
                "ct1_hat": ct1_hat,
                "w_approx": w_approx,
                "w1_prime": w1_prime,
                "c_tilde_prime": c_tilde_prime,
                "valid": valid,
            }
        )
    return valid


def verify(
    pk: bytes,
    msg: bytes,
    sig: bytes,
    level: str | int | MLDSAParams,
    ctx: bytes = b"",
    external_mu: bool = False,
    hash_alg: Optional[str] = None,
    trace: Optional[Dict[str, Any]] = None,
) -> bool:
    """High-level ML-DSA Verify supporting pure, preHash, and ExternalMu."""
    p = get_params(level)
    if len(pk) != p.pk_bytes or len(sig) != p.sig_bytes:
        return False

    if external_mu:
        if len(msg) != 64:
            return False
        mu = msg
    else:
        tr = hashlib.shake_256(pk).digest(64)
        try:
            if hash_alg and hash_alg.lower() != "none":
                m_prime = build_prehash_m_prime(msg, hash_alg, ctx)
            else:
                m_prime = build_pure_m_prime(msg, ctx)
        except ValueError:
            return False
        mu = compute_mu(tr, m_prime)

    return verify_internal(pk, mu, sig, p, trace=trace)


# ---------------------------------------------------------------------------
# Hardware 184-bit BRAM Word Formatting Helpers (SSOT Sec 4.1 - 4.2)
# ---------------------------------------------------------------------------
def poly_to_words184(poly: Sequence[int]) -> List[int]:
    """Pack 256 coefficients (mod q) into 32 x 184-bit words (8 x 23-bit lanes)."""
    if len(poly) != N:
        raise ValueError(f"Polynomial must have {N} coefficients, got {len(poly)}")
    words: List[int] = []
    for w_idx in range(POLY_WORDS):
        word = 0
        base = w_idx * LANES
        for lane in range(LANES):
            coeff = poly[base + lane] % Q
            word |= (coeff & ((1 << COEFF_W) - 1)) << (lane * COEFF_W)
        words.append(word)
    return words


def words184_to_poly(words: Sequence[int]) -> List[int]:
    """Unpack 32 x 184-bit words into 256 canonical [0, q) coefficients."""
    if len(words) != POLY_WORDS:
        raise ValueError(f"Expected {POLY_WORDS} words, got {len(words)}")
    mask = (1 << COEFF_W) - 1
    poly: List[int] = []
    for word in words:
        for lane in range(LANES):
            poly.append((word >> (lane * COEFF_W)) & mask)
    return poly


def poly_to_hex_lines(poly: Sequence[int], mode: str = "words184") -> List[str]:
    """Format a polynomial as hex lines for Verilog $readmemh / Python TB loading."""
    if mode == "words184":
        return [f"{w:046x}" for w in poly_to_words184(poly)]
    if mode == "coeff23":
        return [f"{(c % Q):06x}" for c in poly]
    raise ValueError(f"Unknown hex mode: {mode}")
