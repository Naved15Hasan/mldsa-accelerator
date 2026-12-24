#!/usr/bin/env python3
"""Uniform Python API over external ML-DSA (FIPS 204) implementations (workstream extref).

Implementations (build with tools/extref/fetch_build.sh, or `make gate_val_extref`):

  "mldsa-native"      pq-code-package/mldsa-native v2.1.0, x86_64 AVX2 backend      (ctypes, fast)
  "mldsa-native-c"    same source, portable C backend                                  (ctypes)
  "pqcrystals-ref"    pq-crystals/dilithium ref/ (FIPS 204 master)                     (ctypes)
  "dilithium-py"      GiacomoPope/dilithium-py 1.5.1, pure Python, not derived from the pq-crystals C

Every implementation exposes the same methods (level = 44 | 65 | 87 | "ML-DSA-44" ...):

  keygen(level, xi)                              -> (pk, sk)            FIPS 204 Alg. 6 (KeyGen_internal)
  sign(level, sk, msg, ctx=b"", rnd=ZERO32)      -> sig | None          Alg. 2, pure, external interface
  sign_internal(level, sk, m_prime, rnd=ZERO32)  -> sig | None          Alg. 7 on a formatted M'
  sign_mu(level, sk, mu, rnd=ZERO32)             -> sig | None          ExternalMu (Alg. 7 from step 7)
  sign_prehash(level, sk, msg, ctx, hash_alg, rnd=ZERO32) -> sig | None HashML-DSA, Alg. 4
  verify(level, pk, msg, ctx, sig)               -> bool                Alg. 3
  verify_internal(level, pk, m_prime, sig)       -> bool                Alg. 8
  verify_mu(level, pk, mu, sig)                  -> bool                ExternalMu verify
  verify_prehash(level, pk, msg, ctx, hash_alg, sig) -> bool            Alg. 5

rnd = 32 zero bytes is the deterministic variant; any other 32 bytes is hedged with that rnd.
"Sign returns None" means the implementation refused (ctx > 255 B, wrong sk length, an sk the
implementation rejects as malformed). Verify returns False on any refusal (wrong pk/sig length,
ctx > 255 B, ...). Length checks are done in this wrapper because the C APIs take fixed-size arrays.

impl.caps maps each method name to "native" (the implementation's own entry point), "wrapper"
(built here from a lower-level entry point of the same implementation, e.g. HashML-DSA M' assembled
with hashlib and passed to sign_internal) or None (not expressible). Calling a None method raises
NotImplementedError.

Batch path: impl.batch(op, [args, ...], workers=8) runs many calls in parallel and returns results in
order. ctypes releases the GIL, so C implementations use threads; dilithium-py uses processes.

Module-level helpers: get(name), available(), IMPLS, plus keygen/sign/... with impl= keyword
(default "mldsa-native").
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import sys
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
BUILD = HERE / "build"
LIBDIR = BUILD / "lib"
PYDEPS = BUILD / "pydeps"
ZERO32 = bytes(32)

# (k, l, pk_bytes, sk_bytes, sig_bytes) per FIPS 204 Table 1/2
PARAMS: Dict[int, Tuple[int, int, int, int, int]] = {
    44: (4, 4, 1312, 2560, 2420),
    65: (6, 5, 1952, 4032, 3309),
    87: (8, 7, 2592, 4896, 4627),
}

# HashML-DSA pre-hash functions: name -> (DER OID, hashlib name, XOF output length or None)
_OID = lambda last: bytes([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last])  # noqa: E731
HASHES: Dict[str, Tuple[bytes, str, Optional[int]]] = {
    "SHA2-224": (_OID(0x04), "sha224", None),
    "SHA2-256": (_OID(0x01), "sha256", None),
    "SHA2-384": (_OID(0x02), "sha384", None),
    "SHA2-512": (_OID(0x03), "sha512", None),
    "SHA2-512/224": (_OID(0x05), "sha512_224", None),
    "SHA2-512/256": (_OID(0x06), "sha512_256", None),
    "SHA3-224": (_OID(0x07), "sha3_224", None),
    "SHA3-256": (_OID(0x08), "sha3_256", None),
    "SHA3-384": (_OID(0x09), "sha3_384", None),
    "SHA3-512": (_OID(0x0A), "sha3_512", None),
    "SHAKE-128": (_OID(0x0B), "shake_128", 32),
    "SHAKE-256": (_OID(0x0C), "shake_256", 64),
}
# mldsa-native MLD_PREHASH_* constants (mldsa_native.h)
_MLD_PREHASH = {"SHA2-224": 1, "SHA2-256": 2, "SHA2-384": 3, "SHA2-512": 4, "SHA2-512/224": 5,
                "SHA2-512/256": 6, "SHA3-224": 7, "SHA3-256": 8, "SHA3-384": 9, "SHA3-512": 10,
                "SHAKE-128": 11, "SHAKE-256": 12}

OPS = ("keygen", "sign", "sign_internal", "sign_mu", "sign_prehash",
       "verify", "verify_internal", "verify_mu", "verify_prehash")


def level_of(level: Any) -> int:
    s = str(level).upper().replace("ML-DSA-", "").replace("MLDSA", "").strip()
    lv = int(s)
    if lv not in PARAMS:
        raise ValueError(f"unknown ML-DSA level {level!r}")
    return lv


def prehash(msg: bytes, hash_alg: str) -> bytes:
    oid, name, xof = HASHES[hash_alg]
    h = hashlib.new(name, msg)
    return h.digest(xof) if xof else h.digest()


def m_prime_pure(msg: bytes, ctx: bytes) -> bytes:
    return b"\x00" + bytes([len(ctx)]) + ctx + msg


def m_prime_prehash(msg: bytes, ctx: bytes, hash_alg: str) -> bytes:
    return b"\x01" + bytes([len(ctx)]) + ctx + HASHES[hash_alg][0] + prehash(msg, hash_alg)


_ETA = {44: 2, 65: 4, 87: 2}


def sk_coeffs_in_range(level, sk: bytes) -> bool:
    """Independent (wrapper-level) check that the packed s1/s2 coefficients of sk lie in [-eta, eta].

    FIPS 204 skDecode does not mandate this check and none of the wrapped implementations performs
    it (they assume a well-formed sk); Wycheproof 'InvalidPrivateKey' vectors expect rejection.
    """
    lv = level_of(level)
    k, l, _, nsk, _ = PARAMS[lv]
    if len(sk) != nsk:
        return False
    eta = _ETA[lv]
    bits = 3 if eta == 2 else 4
    data = sk[128: 128 + (k + l) * 32 * bits]
    v = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    for i in range((k + l) * 256):
        if (v >> (i * bits)) & mask > 2 * eta:
            return False
    return True


def _need_build() -> None:
    raise FileNotFoundError(f"extref libraries missing under {BUILD}; run tools/extref/fetch_build.sh")


# ----------------------------------------------------------------------------------------------
class Impl:
    name = "base"
    derived_from_pqcrystals = False
    caps: Dict[str, Optional[str]] = {}
    parallel = "thread"

    # generic wrapper-level constructions on top of the internal interface -----------------------
    def sign(self, level, sk: bytes, msg: bytes, ctx: bytes = b"", rnd: bytes = ZERO32) -> Optional[bytes]:
        if len(ctx) > 255:
            return None
        return self.sign_internal(level, sk, m_prime_pure(msg, ctx), rnd)

    def verify(self, level, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool:
        if len(ctx) > 255:
            return False
        return self.verify_internal(level, pk, m_prime_pure(msg, ctx), sig)

    def sign_prehash(self, level, sk, msg, ctx, hash_alg, rnd=ZERO32):
        if len(ctx) > 255:
            return None
        return self.sign_internal(level, sk, m_prime_prehash(msg, ctx, hash_alg), rnd)

    def verify_prehash(self, level, pk, msg, ctx, hash_alg, sig):
        if len(ctx) > 255:
            return False
        return self.verify_internal(level, pk, m_prime_prehash(msg, ctx, hash_alg), sig)

    def sign_mu(self, level, sk, mu, rnd=ZERO32):
        raise NotImplementedError(f"{self.name}: sign_mu not expressible")

    def verify_mu(self, level, pk, mu, sig):
        raise NotImplementedError(f"{self.name}: verify_mu not expressible")

    def supports(self, op: str) -> bool:
        return bool(self.caps.get(op))

    def info(self) -> Dict[str, Any]:
        return {"name": self.name, "caps": dict(self.caps), "parallel": self.parallel,
                "derived_from_pqcrystals": self.derived_from_pqcrystals}

    # batch ---------------------------------------------------------------------------------------
    def batch(self, op: str, args_list: Sequence[Sequence[Any]], workers: int = 8) -> List[Any]:
        if not self.supports(op):
            raise NotImplementedError(f"{self.name}: {op} not expressible")
        if workers <= 1 or len(args_list) < 2:
            fn = getattr(self, op)
            return [fn(*a) for a in args_list]
        if self.parallel == "thread":
            fn = getattr(self, op)
            with ThreadPoolExecutor(max_workers=workers) as ex:
                return list(ex.map(lambda a: fn(*a), args_list))
        chunk = max(1, len(args_list) // (workers * 4))
        with ProcessPoolExecutor(max_workers=workers) as ex:
            return list(ex.map(_proc_call, [(self.name, op, tuple(a)) for a in args_list], chunksize=chunk))


def _proc_call(job):
    name, op, a = job
    return getattr(get(name), op)(*a)


# ----------------------------------------------------------------------------------------------
class MldsaNative(Impl):
    derived_from_pqcrystals = True  # mldsa-native descends from the pq-crystals reference
    caps = {"keygen": "native", "sign": "native", "sign_internal": "native", "sign_mu": "native",
            "sign_prehash": "native", "verify": "native", "verify_internal": "native",
            "verify_mu": "native", "verify_prehash": "native"}

    def __init__(self, flavour: str = "x86"):
        self.flavour = flavour
        self.name = "mldsa-native" if flavour == "x86" else f"mldsa-native-{flavour}"
        self._f: Dict[int, Dict[str, Callable]] = {}
        for lv in PARAMS:
            p = LIBDIR / f"libmldsa_native{lv}_{flavour}.so"
            if not p.exists():
                _need_build()
            lib = ctypes.CDLL(str(p))
            c, sz, u8p, i = ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_int
            sig = {
                "keypair_internal": [u8p, u8p, u8p],
                "signature_internal": [u8p, c, sz, c, sz, c, c, i],
                "verify_internal": [c, c, sz, c, sz, c, i],
                "verify": [c, c, sz, c, sz, c],
                "verify_extmu": [c, c, c],
                "signature_pre_hash_internal": [u8p, c, sz, c, sz, c, c, i],
                "verify_pre_hash_internal": [c, c, sz, c, sz, c, i],
                "prepare_domain_separation_prefix": [u8p, c, sz, c, sz, i],
            }
            d = {}
            for fn, at in sig.items():
                f = getattr(lib, f"mldsa{lv}_{fn}")
                f.argtypes = at
                f.restype = ctypes.c_size_t if fn == "prepare_domain_separation_prefix" else ctypes.c_int
                d[fn] = f
            self._f[lv] = d

    def keygen(self, level, xi: bytes) -> Tuple[bytes, bytes]:
        lv = level_of(level)
        _, _, npk, nsk, _ = PARAMS[lv]
        if len(xi) != 32:
            raise ValueError("xi must be 32 bytes")
        pk, sk = ctypes.create_string_buffer(npk), ctypes.create_string_buffer(nsk)
        rc = self._f[lv]["keypair_internal"](pk, sk, xi)
        if rc != 0:
            raise RuntimeError(f"{self.name} keypair_internal rc={rc}")
        return pk.raw, sk.raw

    def _sign(self, lv, sk, m, pre, rnd, extmu):
        _, _, _, nsk, nsig = PARAMS[lv]
        if len(sk) != nsk or len(rnd) != 32:
            return None
        sig = ctypes.create_string_buffer(nsig)
        rc = self._f[lv]["signature_internal"](sig, m, len(m), pre or None, len(pre), rnd, sk, extmu)
        return sig.raw if rc == 0 else None

    def sign(self, level, sk, msg, ctx=b"", rnd=ZERO32):
        if len(ctx) > 255:
            return None
        return self._sign(level_of(level), sk, msg, m_prime_pure(b"", ctx), rnd, 0)

    def sign_internal(self, level, sk, m_prime, rnd=ZERO32):
        return self._sign(level_of(level), sk, m_prime, b"", rnd, 0)

    def sign_mu(self, level, sk, mu, rnd=ZERO32):
        if len(mu) != 64:
            return None
        return self._sign(level_of(level), sk, mu, b"", rnd, 1)

    def sign_prehash(self, level, sk, msg, ctx, hash_alg, rnd=ZERO32):
        lv = level_of(level)
        _, _, _, nsk, nsig = PARAMS[lv]
        if len(ctx) > 255 or len(sk) != nsk or len(rnd) != 32:
            return None
        ph = prehash(msg, hash_alg)
        sig = ctypes.create_string_buffer(nsig)
        rc = self._f[lv]["signature_pre_hash_internal"](sig, ph, len(ph), ctx or None, len(ctx), rnd, sk,
                                                       _MLD_PREHASH[hash_alg])
        return sig.raw if rc == 0 else None

    def _lens_ok(self, lv, pk, sig):
        _, _, npk, _, nsig = PARAMS[lv]
        return len(pk) == npk and len(sig) == nsig

    def verify(self, level, pk, msg, ctx, sig):
        lv = level_of(level)
        if len(ctx) > 255 or not self._lens_ok(lv, pk, sig):
            return False
        return self._f[lv]["verify"](sig, msg, len(msg), ctx or None, len(ctx), pk) == 0

    def verify_internal(self, level, pk, m_prime, sig):
        lv = level_of(level)
        if not self._lens_ok(lv, pk, sig):
            return False
        return self._f[lv]["verify_internal"](sig, m_prime, len(m_prime), None, 0, pk, 0) == 0

    def verify_mu(self, level, pk, mu, sig):
        lv = level_of(level)
        if len(mu) != 64 or not self._lens_ok(lv, pk, sig):
            return False
        return self._f[lv]["verify_extmu"](sig, mu, pk) == 0

    def verify_prehash(self, level, pk, msg, ctx, hash_alg, sig):
        lv = level_of(level)
        if len(ctx) > 255 or not self._lens_ok(lv, pk, sig):
            return False
        ph = prehash(msg, hash_alg)
        return self._f[lv]["verify_pre_hash_internal"](sig, ph, len(ph), ctx or None, len(ctx), pk,
                                                      _MLD_PREHASH[hash_alg]) == 0


# ----------------------------------------------------------------------------------------------
class PqcrystalsRef(Impl):
    name = "pqcrystals-ref"
    derived_from_pqcrystals = True
    caps = {"keygen": "native", "sign": "native", "sign_internal": "native", "sign_mu": None,
            "sign_prehash": "wrapper", "verify": "native", "verify_internal": "native",
            "verify_mu": None, "verify_prehash": "wrapper"}
    # keygen goes through a process-global injected randombytes() buffer -> not thread-safe
    _MODE = {44: 2, 65: 3, 87: 5}

    def __init__(self):
        import threading
        self._kg_lock = threading.Lock()
        self._f: Dict[int, Dict[str, Callable]] = {}
        for lv, mode in self._MODE.items():
            p = LIBDIR / f"libpqcrystals_ref{mode}.so"
            if not p.exists():
                _need_build()
            lib = ctypes.CDLL(str(p))
            c, sz, szp = ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)
            pre = f"pqcrystals_dilithium{mode}_ref_"
            d = {}
            for fn, at in {"keypair": [c, c], "signature_internal": [c, szp, c, sz, c, sz, c, c],
                           "signature": [c, szp, c, sz, c, sz, c],
                           "verify_internal": [c, sz, c, sz, c, sz, c],
                           "verify": [c, sz, c, sz, c, sz, c]}.items():
                f = getattr(lib, pre + fn)
                f.argtypes, f.restype = at, ctypes.c_int
                d[fn] = f
            d["set_random"] = lib.extref_set_random
            d["set_random"].argtypes, d["set_random"].restype = [c, sz], None
            self._f[lv] = d

    def keygen(self, level, xi):
        lv = level_of(level)
        _, _, npk, nsk, _ = PARAMS[lv]
        if len(xi) != 32:
            raise ValueError("xi must be 32 bytes")
        pk, sk = ctypes.create_string_buffer(npk), ctypes.create_string_buffer(nsk)
        with self._kg_lock:
            self._f[lv]["set_random"](xi, 32)
            rc = self._f[lv]["keypair"](pk, sk)
        if rc != 0:
            raise RuntimeError(f"pqcrystals keypair rc={rc}")
        return pk.raw, sk.raw

    def _sign(self, lv, sk, m, pre, rnd):
        _, _, _, nsk, nsig = PARAMS[lv]
        if len(sk) != nsk or len(rnd) != 32:
            return None
        sig, n = ctypes.create_string_buffer(nsig), ctypes.c_size_t(0)
        rc = self._f[lv]["signature_internal"](sig, ctypes.byref(n), m, len(m), pre or None, len(pre), rnd, sk)
        return sig.raw[: n.value] if rc == 0 else None

    def sign(self, level, sk, msg, ctx=b"", rnd=ZERO32):
        if len(ctx) > 255:
            return None
        return self._sign(level_of(level), sk, msg, m_prime_pure(b"", ctx), rnd)

    def sign_internal(self, level, sk, m_prime, rnd=ZERO32):
        return self._sign(level_of(level), sk, m_prime, b"", rnd)

    def verify(self, level, pk, msg, ctx, sig):
        lv = level_of(level)
        _, _, npk, _, nsig = PARAMS[lv]
        if len(ctx) > 255 or len(pk) != npk or len(sig) != nsig:
            return False
        return self._f[lv]["verify"](sig, len(sig), msg, len(msg), ctx or None, len(ctx), pk) == 0

    def verify_internal(self, level, pk, m_prime, sig):
        lv = level_of(level)
        _, _, npk, _, nsig = PARAMS[lv]
        if len(pk) != npk or len(sig) != nsig:
            return False
        return self._f[lv]["verify_internal"](sig, len(sig), m_prime, len(m_prime), None, 0, pk) == 0


# ----------------------------------------------------------------------------------------------
class DilithiumPy(Impl):
    name = "dilithium-py"
    derived_from_pqcrystals = False
    parallel = "process"
    caps = {"keygen": "native", "sign": "wrapper", "sign_internal": "native", "sign_mu": "native",
            "sign_prehash": "wrapper", "verify": "wrapper", "verify_internal": "native",
            "verify_mu": "wrapper", "verify_prehash": "wrapper"}

    def __init__(self):
        if not (PYDEPS / "dilithium_py").exists():
            _need_build()
        if str(PYDEPS) not in sys.path:
            sys.path.insert(0, str(PYDEPS))
        from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87  # type: ignore
        self._o = {44: ML_DSA_44, 65: ML_DSA_65, 87: ML_DSA_87}

    def keygen(self, level, xi):
        if len(xi) != 32:
            raise ValueError("xi must be 32 bytes")
        return self._o[level_of(level)]._keygen_internal(xi)

    def _sk_ok(self, lv, sk, rnd):
        return len(sk) == PARAMS[lv][3] and len(rnd) == 32

    def sign_internal(self, level, sk, m_prime, rnd=ZERO32):
        lv = level_of(level)
        if not self._sk_ok(lv, sk, rnd):
            return None
        try:
            return self._o[lv]._sign_internal(sk, m_prime, rnd)
        except ValueError:
            return None

    def sign_mu(self, level, sk, mu, rnd=ZERO32):
        lv = level_of(level)
        if len(mu) != 64 or not self._sk_ok(lv, sk, rnd):
            return None
        try:
            return self._o[lv]._sign_internal(sk, mu, rnd, external_mu=True)
        except ValueError:
            return None

    def verify_internal(self, level, pk, m_prime, sig):
        lv = level_of(level)
        _, _, npk, _, nsig = PARAMS[lv]
        if len(pk) != npk or len(sig) != nsig:
            return False
        try:
            return bool(self._o[lv]._verify_internal(pk, m_prime, sig))
        except ValueError:
            return False


    def verify_mu(self, level, pk, mu, sig):
        """ExternalMu verify: dilithium-py's own _verify_internal (Alg. 8) steps, entered after mu.

        dilithium-py 1.5.1 has no verify-external-mu entry point; this repeats its _verify_internal body
        line for line using only its own primitives, replacing `mu = H(tr || M')` by the given mu.
        """
        lv = level_of(level)
        _, _, npk, _, nsig = PARAMS[lv]
        if len(pk) != npk or len(sig) != nsig or len(mu) != 64:
            return False
        o = self._o[lv]
        rho, t1 = o._unpack_pk(pk)
        try:
            c_tilde, z, h = o._unpack_sig(sig)
        except ValueError:
            return False
        if h.sum_hint() > o.omega:
            return False
        if z.check_norm_bound(o.gamma_1 - o.beta):
            return False
        A_hat = o._expand_matrix_from_seed(rho)
        c = o.R.sample_in_ball(c_tilde, o.tau).to_ntt()
        z = z.to_ntt()
        t1 = t1.scale(1 << o.d).to_ntt()
        w_approx = ((A_hat @ z) - t1.scale(c)).from_ntt()
        w_prime = h.use_hint(w_approx, 2 * o.gamma_2)
        return c_tilde == o._h(mu + w_prime.bit_pack_w(o.gamma_2), o.c_tilde_bytes)


# ----------------------------------------------------------------------------------------------
_FACTORIES: Dict[str, Callable[[], Impl]] = {
    "mldsa-native": lambda: MldsaNative("x86"),
    "mldsa-native-c": lambda: MldsaNative("c"),
    "pqcrystals-ref": PqcrystalsRef,
    "dilithium-py": DilithiumPy,
}
IMPLS = tuple(_FACTORIES)
_CACHE: Dict[str, Impl] = {}


def get(name: str = "mldsa-native") -> Impl:
    if name not in _CACHE:
        _CACHE[name] = _FACTORIES[name]()
    return _CACHE[name]


def available() -> Dict[str, Any]:
    out = {}
    for n in IMPLS:
        try:
            out[n] = get(n).info()
        except Exception as e:  # noqa: BLE001
            out[n] = {"name": n, "error": f"{e.__class__.__name__}: {e}"}
    return out


def pins() -> Dict[str, Any]:
    p = BUILD / "pins.json"
    return json.loads(p.read_text()) if p.exists() else {}


def _mod_fn(op):
    def f(*a, impl: str = "mldsa-native", **kw):
        return getattr(get(impl), op)(*a, **kw)
    f.__name__ = op
    f.__doc__ = f"{op}(...) on implementation impl= (default mldsa-native)"
    return f


for _op in OPS:
    globals()[_op] = _mod_fn(_op)


if __name__ == "__main__":
    print(json.dumps(available(), indent=2))
