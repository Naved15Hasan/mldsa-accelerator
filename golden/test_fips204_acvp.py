#!/usr/bin/env python3
"""Full NIST ACVP (FIPS 204) and C2SP Wycheproof test suite for golden/fips204_ref.py."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

from golden import fips204_ref as ref

VECTORS_DIR = Path(__file__).resolve().parent / "vectors"
ACVP_DIR = VECTORS_DIR / "acvp"
WYCHEPROOF_DIR = VECTORS_DIR / "wycheproof"


def _load_json(path: Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def _collect_acvp_keygen() -> List[Tuple[str, int, Dict[str, Any]]]:
    data = _load_json(ACVP_DIR / "ML-DSA-keyGen-FIPS204.json")
    cases = []
    for g in data["testGroups"]:
        pset = g["parameterSet"]
        for t in g["tests"]:
            cases.append((pset, t["tcId"], t))
    return cases


def _collect_acvp_siggen() -> List[Tuple[Dict[str, Any], int, Dict[str, Any]]]:
    data = _load_json(ACVP_DIR / "ML-DSA-sigGen-FIPS204.json")
    cases = []
    for g in data["testGroups"]:
        gmeta = {k: v for k, v in g.items() if k != "tests"}
        for t in g["tests"]:
            cases.append((gmeta, t["tcId"], t))
    return cases


def _collect_acvp_sigver() -> List[Tuple[Dict[str, Any], int, Dict[str, Any]]]:
    data = _load_json(ACVP_DIR / "ML-DSA-sigVer-FIPS204.json")
    cases = []
    for g in data["testGroups"]:
        gmeta = {k: v for k, v in g.items() if k != "tests"}
        for t in g["tests"]:
            cases.append((gmeta, t["tcId"], t))
    return cases


def _collect_wycheproof_sign() -> List[Tuple[str, str, int, Dict[str, Any], Dict[str, Any]]]:
    cases = []
    for lvl in ("44", "65", "87"):
        fname = f"mldsa_{lvl}_sign_noseed_test.json"
        data = _load_json(WYCHEPROOF_DIR / fname)
        pset = data["algorithm"]
        for g in data["testGroups"]:
            gmeta = {k: v for k, v in g.items() if k != "tests"}
            for t in g["tests"]:
                cases.append((fname, pset, t["tcId"], gmeta, t))
    return cases


def _collect_wycheproof_verify() -> List[Tuple[str, str, int, Dict[str, Any], Dict[str, Any]]]:
    cases = []
    for lvl in ("44", "65", "87"):
        fname = f"mldsa_{lvl}_verify_test.json"
        data = _load_json(WYCHEPROOF_DIR / fname)
        pset = data["algorithm"]
        for g in data["testGroups"]:
            gmeta = {k: v for k, v in g.items() if k != "tests"}
            for t in g["tests"]:
                cases.append((fname, pset, t["tcId"], gmeta, t))
    return cases


def test_primitives_and_word_packing() -> None:
    """Verify NTT/INTT round-trip, 184-bit BRAM word packing, and ExternalMu consistency."""
    for pset in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        xi = bytes(range(32))
        pk, sk = ref.keygen(xi, pset)
        p = ref.get_params(pset)
        assert len(pk) == p.pk_bytes
        assert len(sk) == p.sk_bytes

        # NTT/INTT round-trip and linearity
        poly = [(i * 123456 + 7) % ref.Q for i in range(ref.N)]
        poly_hat = ref.ntt(poly)
        assert ref.intt(poly_hat) == poly

        # 184-bit BRAM word pack/unpack round-trip
        words = ref.poly_to_words184(poly_hat)
        assert len(words) == ref.POLY_WORDS
        assert all(0 <= w < (1 << ref.WORD_W) for w in words)
        assert ref.words184_to_poly(words) == poly_hat

        # ExternalMu equivalence with pure ML-DSA Sign/Verify
        msg = b"MCSA-Lite v2.0 ExternalMu equivalence test"
        ctx = b"ctx-123"
        rnd = bytes(reversed(range(32)))
        sig_ext_iface = ref.sign(sk, msg, pset, ctx=ctx, rnd=rnd, deterministic=False)

        _, _, tr, _, _, _ = ref.sk_decode(sk, p)
        mu = ref.compute_mu(tr, ref.build_pure_m_prime(msg, ctx))
        sig_ext_mu = ref.sign(sk, mu, pset, rnd=rnd, deterministic=False, external_mu=True)
        assert sig_ext_iface == sig_ext_mu
        assert ref.verify(pk, msg, sig_ext_iface, pset, ctx=ctx) is True
        assert ref.verify(pk, mu, sig_ext_mu, pset, external_mu=True) is True


@pytest.mark.parametrize("pset,tc_id,tc", _collect_acvp_keygen(), ids=lambda x: str(x) if not isinstance(x, dict) else "tc")
def test_acvp_keygen(pset: str, tc_id: int, tc: Dict[str, Any]) -> None:
    seed = bytes.fromhex(tc["seed"])
    pk_exp = bytes.fromhex(tc["pk"])
    sk_exp = bytes.fromhex(tc["sk"])
    pk_got, sk_got = ref.keygen(seed, pset)
    assert pk_got == pk_exp, f"ACVP KeyGen pk mismatch ({pset} tcId={tc_id})"
    assert sk_got == sk_exp, f"ACVP KeyGen sk mismatch ({pset} tcId={tc_id})"


@pytest.mark.parametrize("gmeta,tc_id,tc", _collect_acvp_siggen(), ids=lambda x: str(x) if not isinstance(x, dict) else "tc")
def test_acvp_siggen(gmeta: Dict[str, Any], tc_id: int, tc: Dict[str, Any]) -> None:
    pset = gmeta["parameterSet"]
    deterministic = gmeta["deterministic"]
    iface = gmeta["signatureInterface"]
    prehash = gmeta["preHash"]
    ext_mu = gmeta["externalMu"]

    sk = bytes.fromhex(tc["sk"])
    pk = bytes.fromhex(tc["pk"])
    sig_exp = bytes.fromhex(tc["signature"])
    rnd = bytes.fromhex(tc["rnd"]) if "rnd" in tc else (b"\x00" * 32)

    if ext_mu:
        mu = bytes.fromhex(tc["mu"])
        sig_got = ref.sign_internal(sk, mu, rnd, pset)
        assert sig_got == sig_exp, f"ACVP SigGen externalMu mismatch ({pset} tcId={tc_id})"
        assert ref.verify_internal(pk, mu, sig_got, pset) is True
    elif iface == "internal":
        msg = bytes.fromhex(tc["message"])
        tr = ref.sk_decode(sk, ref.get_params(pset))[2]
        mu = ref.compute_mu(tr, msg)
        sig_got = ref.sign_internal(sk, mu, rnd, pset)
        assert sig_got == sig_exp, f"ACVP SigGen internal mismatch ({pset} tcId={tc_id})"
        assert ref.verify_internal(pk, mu, sig_got, pset) is True
    else:
        msg = bytes.fromhex(tc["message"])
        ctx = bytes.fromhex(tc.get("context", ""))
        hash_alg = tc.get("hashAlg", "none") if prehash == "preHash" else None
        sig_got = ref.sign(
            sk,
            msg,
            pset,
            ctx=ctx,
            rnd=rnd,
            deterministic=deterministic,
            external_mu=False,
            hash_alg=hash_alg,
        )
        assert sig_got == sig_exp, f"ACVP SigGen external mismatch ({pset} tcId={tc_id})"
        assert ref.verify(pk, msg, sig_got, pset, ctx=ctx, hash_alg=hash_alg) is True


@pytest.mark.parametrize("gmeta,tc_id,tc", _collect_acvp_sigver(), ids=lambda x: str(x) if not isinstance(x, dict) else "tc")
def test_acvp_sigver(gmeta: Dict[str, Any], tc_id: int, tc: Dict[str, Any]) -> None:
    pset = gmeta["parameterSet"]
    iface = gmeta["signatureInterface"]
    prehash = gmeta["preHash"]
    ext_mu = gmeta["externalMu"]

    pk = bytes.fromhex(tc["pk"])
    sig = bytes.fromhex(tc["signature"])
    expected = bool(tc["testPassed"])

    if ext_mu:
        mu = bytes.fromhex(tc["mu"])
        got = ref.verify_internal(pk, mu, sig, pset)
    elif iface == "internal":
        msg = bytes.fromhex(tc["message"])
        p = ref.get_params(pset)
        if len(pk) != p.pk_bytes or len(sig) != p.sig_bytes:
            got = False
        else:
            import hashlib
            tr = hashlib.shake_256(pk).digest(64)
            mu = ref.compute_mu(tr, msg)
            got = ref.verify_internal(pk, mu, sig, pset)
    else:
        msg = bytes.fromhex(tc["message"])
        ctx = bytes.fromhex(tc.get("context", ""))
        hash_alg = tc.get("hashAlg", "none") if prehash == "preHash" else None
        got = ref.verify(pk, msg, sig, pset, ctx=ctx, external_mu=False, hash_alg=hash_alg)

    assert got is expected, f"ACVP SigVer mismatch ({pset} tcId={tc_id} reason={tc.get('reason')})"


@pytest.mark.parametrize("fname,pset,tc_id,gmeta,tc", _collect_wycheproof_sign(), ids=lambda x: str(x) if not isinstance(x, dict) else "tc")
def test_wycheproof_sign(
    fname: str, pset: str, tc_id: int, gmeta: Dict[str, Any], tc: Dict[str, Any]
) -> None:
    sk = bytes.fromhex(gmeta["privateKey"])
    ctx = bytes.fromhex(tc.get("ctx", ""))
    rnd = bytes.fromhex(tc["rnd"]) if "rnd" in tc else (b"\x00" * 32)
    flags = set(tc.get("flags", []))
    expected_valid = tc["result"] == "valid"

    if expected_valid:
        sig_exp = bytes.fromhex(tc["sig"])
        if "Internal" in flags:
            mu = bytes.fromhex(tc["mu"])
            sig_got = ref.sign_internal(sk, mu, rnd, pset)
        else:
            msg = bytes.fromhex(tc["msg"])
            sig_got = ref.sign(sk, msg, pset, ctx=ctx, rnd=rnd, deterministic=("rnd" not in tc))
        assert sig_got == sig_exp, f"Wycheproof Sign mismatch ({fname} tcId={tc_id})"
        if "publicKey" in gmeta and gmeta["publicKey"]:
            pk = bytes.fromhex(gmeta["publicKey"])
            if "Internal" in flags:
                assert ref.verify_internal(pk, bytes.fromhex(tc["mu"]), sig_got, pset) is True
            else:
                assert ref.verify(pk, bytes.fromhex(tc["msg"]), sig_got, pset, ctx=ctx) is True
    else:
        msg = bytes.fromhex(tc.get("msg", ""))
        with pytest.raises(ValueError):
            if "Internal" in flags and "mu" in tc:
                ref.sign_internal(sk, bytes.fromhex(tc["mu"]), rnd, pset)
            else:
                ref.sign(sk, msg, pset, ctx=ctx, rnd=rnd, deterministic=("rnd" not in tc))


@pytest.mark.parametrize("fname,pset,tc_id,gmeta,tc", _collect_wycheproof_verify(), ids=lambda x: str(x) if not isinstance(x, dict) else "tc")
def test_wycheproof_verify(
    fname: str, pset: str, tc_id: int, gmeta: Dict[str, Any], tc: Dict[str, Any]
) -> None:
    pk = bytes.fromhex(gmeta["publicKey"])
    sig = bytes.fromhex(tc["sig"])
    msg = bytes.fromhex(tc["msg"])
    ctx = bytes.fromhex(tc.get("ctx", ""))
    expected = tc["result"] == "valid"

    got = ref.verify(pk, msg, sig, pset, ctx=ctx)
    assert got is expected, f"Wycheproof Verify mismatch ({fname} tcId={tc_id} comment={tc.get('comment')})"
