#!/usr/bin/env python3
"""simdiff (eval_plan C4): seeded random job stream + EXTERNAL-oracle expected values.

Pure Python (no cocotb). Used by tb/validation/test_simdiff.py inside the simulator process and
by tb/validation/simdiff_run.py for re-classification of a saved mismatch.

Expected values come only from tools/extref (mldsa-native v2.1.0, AVX2 backend). golden/fips204_ref.py
is NOT used on the expected path; it is used only as a third opinion when classifying a mismatch.

Job stream (per stream = per (segment seed, context)):
  level      uniform over 44 / 65 / 87 (a "same key as previous job" draw keeps the previous level)
  key        40 % same (key, level) as the previous job (Warm-A chain), 30 % pick from a small per-level
             pool of recent keys, 30 % fresh random xi  -> rho cache hits and misses both occur
  op         KeyGen 20 %, Sign 50 %, Verify 30 %
  Sign       hedged 50 % (rnd random) / deterministic (rnd = 0^32); ExternalMu 50 % (host computes mu,
             core gets the 64-byte mu) / pure (core Mu-Gen hashes tr || 0x00 || |ctx| || ctx || msg)
  Verify     ExternalMu 50 %; signature by the oracle (hedged or det); 40 % corrupted, one of:
             ctilde bit, z bit, hint byte, pk t1 bit, pk rho bit, message bit/length, context change
  message    0..8192 B: 35 % short (0..256), 20 % uniform 0..8192, 30 % SHAKE256 rate boundary
             (|tr||M'| = 64+2+|ctx|+|msg| = 136*n + {-1,0,+1}), 15 % special lengths
  context    0..255 B: 40 % empty, 40 % uniform 0..255, 20 % {1, 254, 255}
"""
from __future__ import annotations

import hashlib
import random
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools" / "extref"))
import extref  # noqa: E402

ORACLE_NAME = "mldsa-native"
LEVELS = (44, 65, 87)
LVL_CODE = {44: 0, 65: 1, 87: 2}
PARAMS = extref.PARAMS  # lv -> (k, l, pk, sk, sig)
CTILDE = {44: 32, 65: 48, 87: 64}
GAMMA1_BITS = {44: 18, 65: 20, 87: 20}
OMEGA = {44: 80, 65: 55, 87: 75}
SHAKE256_RATE = 136
MAX_MSG = 8192
ZERO32 = bytes(32)
CORRUPTIONS = ("ctilde", "z", "hint", "pk_t1", "pk_rho", "msg", "ctx")

_ORACLE = None


def oracle():
    global _ORACLE
    if _ORACLE is None:
        _ORACLE = extref.get(ORACLE_NAME)
    return _ORACLE


def tr_of(pk: bytes) -> bytes:
    return hashlib.shake_256(pk).digest(64)


def m_prime(msg: bytes, ctx: bytes) -> bytes:
    return b"\x00" + bytes([len(ctx)]) + ctx + msg


def mu_of(tr: bytes, msg: bytes, ctx: bytes) -> bytes:
    return hashlib.shake_256(tr + m_prime(msg, ctx)).digest(64)


def mugen_absorb_len(msg_len: int, ctx_len: int) -> int:
    """Bytes absorbed by the core's Mu-Gen sponge for a pure (ext_mu=0) job."""
    return 64 + 2 + ctx_len + msg_len


def rate_boundary_class(msg_len: int, ctx_len: int) -> Optional[int]:
    r = mugen_absorb_len(msg_len, ctx_len) % SHAKE256_RATE
    if r == 0:
        return 0
    if r == 1:
        return 1
    if r == SHAKE256_RATE - 1:
        return -1
    return None


@dataclass
class Key:
    lv: int
    xi: bytes
    pk: bytes
    sk: bytes

    @property
    def rho(self) -> bytes:
        return self.pk[:32]

    @property
    def kid(self) -> str:
        return hashlib.sha256(bytes([self.lv]) + self.xi).hexdigest()[:16]


@dataclass
class Job:
    idx: int
    op: str                      # KEYGEN | SIGN | VERIFY
    lv: int
    key: Key
    hedged: bool = False
    ext_mu: bool = False
    rnd: bytes = ZERO32
    msg: bytes = b""
    ctx: bytes = b""
    mu: bytes = b""              # ExternalMu value given to the core (Sign / Verify)
    pk_used: bytes = b""         # Verify: pk uploaded (possibly corrupted)
    sig_used: bytes = b""        # Verify: signature uploaded (possibly corrupted)
    corrupt: Optional[str] = None
    key_src: str = ""            # same | pool | fresh | directed
    expected: Any = None         # KeyGen (pk, sk) | Sign sig bytes | Verify bool
    bubbles: bool = False        # random s_axis valid bubbles while streaming Mu-Gen input

    def summary(self) -> Dict[str, Any]:
        return {
            "idx": self.idx, "op": self.op, "lv": self.lv, "kid": self.key.kid, "key_src": self.key_src,
            "hedged": self.hedged, "ext_mu": self.ext_mu, "msg_len": len(self.msg), "ctx_len": len(self.ctx),
            "corrupt": self.corrupt, "bubbles": self.bubbles,
            "rate_cls": (rate_boundary_class(len(self.msg), len(self.ctx))
                         if (not self.ext_mu and self.op != "KEYGEN") else None),
        }

    def full_inputs(self) -> Dict[str, Any]:
        d = self.summary()
        d.update({"xi": self.key.xi.hex(), "pk": self.key.pk.hex(), "sk": self.key.sk.hex(),
                  "rnd": self.rnd.hex(), "msg": self.msg.hex(), "ctx": self.ctx.hex(), "mu": self.mu.hex(),
                  "pk_used": self.pk_used.hex(), "sig_used": self.sig_used.hex()})
        return d


def _rbytes(rng: random.Random, n: int) -> bytes:
    return rng.getrandbits(8 * n).to_bytes(n, "little") if n else b""


class JobStream:
    """Deterministic job generator; seed fully determines every job (inputs and expected value)."""

    def __init__(self, seed: int, pool_size: int = 4,
                 p_same: float = 0.40, p_pool: float = 0.30,
                 w_ops: Tuple[float, float, float] = (20, 50, 30), p_corrupt: float = 0.40) -> None:
        self.rng = random.Random(seed)
        self.seed = seed
        self.pool: Dict[int, List[Key]] = {lv: [] for lv in LEVELS}
        self.pool_size = pool_size
        self.p_same, self.p_pool = p_same, p_pool
        self.w_ops = w_ops
        self.p_corrupt = p_corrupt
        self.prev: Optional[Key] = None
        self.idx = 0

    # -- keys ------------------------------------------------------------------------------
    def fresh_key(self, lv: int) -> Key:
        xi = _rbytes(self.rng, 32)
        pk, sk = oracle().keygen(lv, xi)
        k = Key(lv, xi, pk, sk)
        pool = self.pool[lv]
        pool.append(k)
        if len(pool) > self.pool_size:
            pool.pop(0)
        return k

    def pick_key(self) -> Tuple[Key, str]:
        r = self.rng.random()
        if self.prev is not None and r < self.p_same:
            return self.prev, "same"
        lv = self.rng.choice(LEVELS)
        if r < self.p_same + self.p_pool and self.pool[lv]:
            return self.rng.choice(self.pool[lv]), "pool"
        return self.fresh_key(lv), "fresh"

    # -- lengths ---------------------------------------------------------------------------
    def ctx_len(self) -> int:
        r = self.rng.random()
        if r < 0.40:
            return 0
        if r < 0.80:
            return self.rng.randint(0, 255)
        return self.rng.choice((1, 254, 255))

    def msg_len(self, ctx_len: int) -> int:
        r = self.rng.random()
        if r < 0.35:
            return self.rng.randint(0, 256)
        if r < 0.55:
            return self.rng.randint(0, MAX_MSG)
        if r < 0.85:
            # |tr || M'| = 66 + ctx + msg lands on 136*n + {-1, 0, +1}
            for _ in range(16):
                n = self.rng.choice((1, 1, 2, 2, 3, 4, 8, 16, self.rng.randint(1, 60)))
                ml = SHAKE256_RATE * n + self.rng.choice((-1, 0, 1)) - 66 - ctx_len
                if 0 <= ml <= MAX_MSG:
                    return ml
            return 0
        return self.rng.choice((0, 1, 7, 8, 9, 63, 64, 65, 135, 136, 137, 1024, 4096, 8191, MAX_MSG))

    # -- jobs ------------------------------------------------------------------------------
    def _op(self) -> str:
        return self.rng.choices(("KEYGEN", "SIGN", "VERIFY"), weights=self.w_ops, k=1)[0]

    def next_job(self, op: Optional[str] = None, key: Optional[Key] = None,
                 corrupt: Optional[str] = "random") -> Job:
        rng = self.rng
        if key is None:
            key, src = self.pick_key()
        else:
            src = "directed"
        op = op or self._op()
        j = Job(idx=self.idx, op=op, lv=key.lv, key=key, key_src=src)
        self.idx += 1
        self.prev = key
        if op == "KEYGEN":
            j.expected = (key.pk, key.sk)
            return j
        cl = self.ctx_len()
        j.ctx = _rbytes(rng, cl)
        j.msg = _rbytes(rng, self.msg_len(cl))
        j.ext_mu = rng.random() < 0.5
        j.bubbles = (not j.ext_mu) and rng.random() < 0.15
        lv = key.lv
        o = oracle()
        if op == "SIGN":
            j.hedged = rng.random() < 0.5
            j.rnd = _rbytes(rng, 32) if j.hedged else ZERO32
            if j.ext_mu:
                j.mu = mu_of(key.sk[64:128], j.msg, j.ctx)
                j.expected = o.sign_mu(lv, key.sk, j.mu, j.rnd)
            else:
                j.expected = o.sign(lv, key.sk, j.msg, j.ctx, j.rnd)
            return j
        # VERIFY
        srnd = _rbytes(rng, 32) if rng.random() < 0.5 else ZERO32
        sig = o.sign(lv, key.sk, j.msg, j.ctx, srnd)
        pk = key.pk
        msg, ctx = j.msg, j.ctx
        if corrupt == "random":
            corrupt = rng.choice(CORRUPTIONS) if rng.random() < self.p_corrupt else None
        j.corrupt = corrupt
        k, l, npk, _, nsig = PARAMS[lv]
        ct = CTILDE[lv]
        zlen = l * 32 * GAMMA1_BITS[lv]
        if corrupt == "ctilde":
            sig = _flip(sig, rng.randrange(ct * 8))
        elif corrupt == "z":
            sig = _flip(sig, ct * 8 + rng.randrange(zlen * 8))
        elif corrupt == "hint":
            pos = ct + zlen + rng.randrange(OMEGA[lv] + k)
            b = bytearray(sig)
            b[pos] = (b[pos] + rng.randint(1, 255)) & 0xFF
            sig = bytes(b)
        elif corrupt == "pk_t1":
            pk = _flip(pk, 32 * 8 + rng.randrange((npk - 32) * 8))
        elif corrupt == "pk_rho":
            pk = _flip(pk, rng.randrange(32 * 8))
        elif corrupt == "msg":
            if msg and rng.random() < 0.7:
                msg = _flip(msg, rng.randrange(len(msg) * 8))
            else:
                msg = msg + _rbytes(rng, 1) if len(msg) < MAX_MSG else msg[:-1]
        elif corrupt == "ctx":
            if ctx and rng.random() < 0.6:
                ctx = _flip(ctx, rng.randrange(len(ctx) * 8))
            else:
                ctx = ctx + _rbytes(rng, 1) if len(ctx) < 255 else ctx[:-1]
        j.msg, j.ctx, j.pk_used, j.sig_used = msg, ctx, pk, sig
        if j.ext_mu:
            j.mu = mu_of(tr_of(pk), msg, ctx)
            j.expected = bool(o.verify_mu(lv, pk, j.mu, sig))
        else:
            j.expected = bool(o.verify(lv, pk, msg, ctx, sig))
        return j


def _flip(b: bytes, bit: int) -> bytes:
    a = bytearray(b)
    a[bit // 8] ^= 1 << (bit % 8)
    return bytes(a)


# ----------------------------------------------------------------------------------------------
def classify_mismatch(inp: Dict[str, Any], hw_out: Any) -> Dict[str, Any]:
    """Recompute a mismatched job with pqcrystals-ref and golden/fips204_ref.py (third opinions).

    Returns {"oracle": ..., "pqcrystals": ..., "golden": ..., "class": RTL|ORACLE|HARNESS|UNRESOLVED}.
    RTL      : both independent references agree with mldsa-native and disagree with the hardware.
    ORACLE   : the other references agree with the hardware, mldsa-native is the odd one out.
    HARNESS  : the references disagree among themselves on the inputs as given (input construction issue)
               or the hardware output is structurally invalid (e.g. no hint burst captured).
    """
    sys.path.insert(0, str(REPO_ROOT))
    from golden import fips204_ref as ref  # noqa: WPS433

    lv = int(inp["lv"])
    op = inp["op"]
    H = bytes.fromhex
    sk, xi = H(inp["sk"]), H(inp["xi"])
    rnd, msg, ctx, mu = H(inp["rnd"]), H(inp["msg"]), H(inp["ctx"]), H(inp["mu"])
    pqc = extref.get("pqcrystals-ref")
    p = ref.get_params(lv)

    def run(impl):
        if op == "KEYGEN":
            pk, sk2 = impl.keygen(lv, xi)
            return (pk + sk2).hex()
        if op == "SIGN":
            s = impl.sign_mu(lv, sk, mu, rnd) if inp["ext_mu"] else impl.sign(lv, sk, msg, ctx, rnd)
            return s.hex() if s else None
        pk_u, sig_u = H(inp["pk_used"]), H(inp["sig_used"])
        if inp["ext_mu"]:
            return bool(impl.verify_mu(lv, pk_u, mu, sig_u))
        return bool(impl.verify(lv, pk_u, msg, ctx, sig_u))

    res: Dict[str, Any] = {"oracle": run(oracle())}
    try:
        res["pqcrystals"] = run(pqc)
    except NotImplementedError:
        res["pqcrystals"] = "n/a"
    # golden
    if op == "KEYGEN":
        gpk, gsk = ref.keygen_internal(xi, p)
        res["golden"] = (gpk + gsk).hex()
    elif op == "SIGN":
        mu_g = mu if inp["ext_mu"] else ref.compute_mu(sk[64:128], ref.build_pure_m_prime(msg, ctx))
        res["golden"] = ref.sign_internal(sk, mu_g, rnd, p).hex()
    else:
        pk_u, sig_u = H(inp["pk_used"]), H(inp["sig_used"])
        mu_g = mu if inp["ext_mu"] else ref.compute_mu(tr_of(pk_u), ref.build_pure_m_prime(msg, ctx))
        res["golden"] = bool(ref.verify_internal(pk_u, mu_g, sig_u, p))
    hw = hw_out
    refs = [v for v in (res["pqcrystals"], res["golden"]) if v != "n/a"]
    if hw is None:
        cls = "HARNESS"
    elif all(v == res["oracle"] for v in refs) and hw != res["oracle"]:
        cls = "RTL"
    elif all(v == hw for v in refs) and hw != res["oracle"]:
        cls = "ORACLE"
    elif len(set(map(str, refs + [res["oracle"]]))) > 1:
        cls = "HARNESS"
    else:
        cls = "UNRESOLVED"
    res["hw"] = hw
    res["class"] = cls
    return res


if __name__ == "__main__":
    import time
    t = time.time()
    s = JobStream(1)
    jobs = [s.next_job() for _ in range(3000)]
    from collections import Counter
    print("gen 3000 jobs in %.2fs" % (time.time() - t))
    print(Counter((j.op, j.lv) for j in jobs))
    print(Counter(j.corrupt for j in jobs if j.op == "VERIFY"))
    print(Counter(j.expected for j in jobs if j.op == "VERIFY"))
    print(Counter(j.summary()["rate_cls"] for j in jobs if j.op != "KEYGEN"))
    print(Counter(j.key_src for j in jobs))
    print("mean msg", sum(len(j.msg) for j in jobs) / len(jobs))
