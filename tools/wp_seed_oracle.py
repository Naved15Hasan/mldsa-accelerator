#!/usr/bin/env python3
"""Golden + external-oracle check of the C2SP Wycheproof ML-DSA *sign_seed* vectors (eval_plan.md C1).

For every test in golden/vectors/wycheproof/mldsa_{44,65,87}_sign_seed_test.json:

  * KeyGen: (pk, sk) = KeyGen_internal(privateSeed) with golden/fips204_ref.py and with every
    tools/extref implementation (mldsa-native x86/C, pqcrystals-ref, dilithium-py); pk must equal the
    group's publicKey and every implementation's sk must equal golden's sk.
  * Sign (same rule as the noseed path: deterministic rnd = 0^32, hedged with tc["rnd"] when present):
      - "Internal" flag (mu only): golden sign_internal(sk, mu), extref sign_mu (pqcrystals-ref: n/a).
      - otherwise: golden sign(sk, msg, ctx), extref sign(sk, msg, ctx); where the vector also carries
        mu, mu == H(tr || M') is checked.
    The produced signature must equal the vector's sig, and verify under publicKey with every oracle.
  * Invalid tests must be refused by every oracle: seed length != 32 -> KeyGen raises; ctx > 255 B ->
    Sign raises / returns None. The hardware-interface mapping is the existing host_reject convention
    (META_XI_POLY is a fixed 32-byte slot, ctx_len is 8 bits).

Output: docs/validation/results/board_conf/oracle_seed.json (with manifest, source URL + SHA-256).
Run: python3 tools/wp_seed_oracle.py [--workers 4]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Dict, List

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from golden import fips204_ref as ref  # noqa: E402

WP_DIR = REPO / "golden" / "vectors" / "wycheproof"
OUT = REPO / "docs" / "validation" / "results" / "board_conf" / "oracle_seed.json"
URL = "https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/{}"
FILES = [f"mldsa_{lvl}_sign_seed_test.json" for lvl in (44, 65, 87)]
EXPECTED = {"mldsa_44_sign_seed_test.json": 86, "mldsa_65_sign_seed_test.json": 105,
            "mldsa_87_sign_seed_test.json": 96}
ZERO32 = bytes(32)


def _impls():
    from tools.extref import extref as e
    return e, list(e.IMPLS)


def check_one(job: Dict[str, Any]) -> Dict[str, Any]:
    e, names = _impls()
    lvl, g, tc = job["lvl"], job["g"], job["tc"]
    p = ref.get_params(lvl)
    seed = bytes.fromhex(g["privateSeed"])
    pk_exp = bytes.fromhex(g.get("publicKey") or "")
    flags = set(tc.get("flags", []))
    valid = tc["result"] == "valid"
    internal = "Internal" in flags
    det = "rnd" not in tc
    rnd = bytes.fromhex(tc["rnd"]) if "rnd" in tc else ZERO32
    msg = bytes.fromhex(tc.get("msg", ""))
    ctx = bytes.fromhex(tc.get("ctx", ""))
    mu = bytes.fromhex(tc.get("mu", ""))
    sig_exp = bytes.fromhex(tc.get("sig", ""))
    r: Dict[str, Any] = {"file": job["file"], "tcId": tc["tcId"], "param": p.name, "result": tc["result"],
                         "flags": sorted(flags), "seed_len": len(seed), "ctx_len": len(ctx), "internal": internal,
                         "deterministic": det, "has_msg": "msg" in tc, "has_mu": "mu" in tc,
                         "pk_len": len(pk_exp)}
    impl_res: Dict[str, Any] = {}

    def keygen(name):
        if name == "golden":
            return ref.keygen_internal(seed, lvl)
        return e.get(name).keygen(lvl, seed)

    def sign(name, sk):
        if internal:
            if name == "golden":
                return ref.sign_internal(sk, mu, rnd, lvl)
            im = e.get(name)
            if not im.caps.get("sign_mu"):
                return "n/a"
            return im.sign_mu(lvl, sk, mu, rnd)
        if name == "golden":
            return ref.sign(sk, msg, lvl, ctx=ctx, rnd=rnd, deterministic=det)
        return e.get(name).sign(lvl, sk, msg, ctx, rnd)

    def verify(name, sig):
        if internal:
            if name == "golden":
                return bool(ref.verify_internal(pk_exp, mu, sig, lvl))
            im = e.get(name)
            if not im.caps.get("verify_mu"):
                return "n/a"
            return bool(im.verify_mu(lvl, pk_exp, mu, sig))
        if name == "golden":
            return bool(ref.verify(pk_exp, msg, sig, lvl, ctx=ctx))
        return bool(e.get(name).verify(lvl, pk_exp, msg, ctx, sig))

    golden_sk = None
    for name in ["golden"] + names:
        ir: Dict[str, Any] = {}
        try:
            pk, sk = keygen(name)
        except Exception as ex:  # noqa: BLE001
            ir["keygen"] = f"refused: {type(ex).__name__}: {ex}"
            impl_res[name] = ir
            continue
        ir["pk_match"] = pk == pk_exp
        if name == "golden":
            golden_sk = sk
            if "mu" in tc and "msg" in tc and not internal:
                _, _, tr, _, _, _ = ref.sk_decode(sk, p, strict=True)
                r["mu_recomputed_match"] = ref.compute_mu(tr, ref.build_pure_m_prime(msg, ctx)) == mu
        else:
            ir["sk_match_golden"] = sk == golden_sk
        try:
            sig = sign(name, sk)
        except Exception as ex:  # noqa: BLE001
            sig = None
            ir["sign_exc"] = f"{type(ex).__name__}: {ex}"
        if isinstance(sig, str):
            ir["sign"] = sig
        elif sig is None:
            ir["sign"] = "refused"
        else:
            ir["sign"] = "produced"
            ir["sig_match"] = sig == sig_exp
            ir["sig_sha256"] = hashlib.sha256(sig).hexdigest()
        if valid and sig_exp:
            try:
                ir["verify_vector_sig"] = verify(name, sig_exp)
            except Exception as ex:  # noqa: BLE001
                ir["verify_vector_sig"] = f"exc: {type(ex).__name__}: {ex}"
        impl_res[name] = ir
    r["impls"] = impl_res

    # Agreement verdict per implementation
    verdict: Dict[str, str] = {}
    for name, ir in impl_res.items():
        if valid:
            ok = ir.get("pk_match") is True and ir.get("sk_match_golden", True) is True
            if ir.get("sign") == "n/a":
                ok = ok and ir.get("verify_vector_sig") in ("n/a",)
                verdict[name] = "agree_keygen_only(sign n/a)" if ok else "DISAGREE"
            else:
                ok = ok and ir.get("sig_match") is True and ir.get("verify_vector_sig") is True
                verdict[name] = "agree" if ok else "DISAGREE"
        else:
            refused = str(ir.get("keygen", "")).startswith("refused") or ir.get("sign") == "refused"
            verdict[name] = "agree(refused)" if refused else "DISAGREE(accepted invalid)"
    r["verdict"] = verdict
    if "mu_recomputed_match" in r and r["mu_recomputed_match"] is not True:
        r["verdict"]["golden"] = "DISAGREE(mu)"
    r["hw_mapping"] = ("host_reject: seed length != 32 (META_XI_POLY is a fixed 32-byte slot)" if len(seed) != 32
                       else "host_reject: ctx length > 255 (8-bit ctx_len)" if len(ctx) > 255
                       else "hw: KeyGen(xi) -> Sign(sk_hw)")
    return r


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args()
    jobs: List[Dict[str, Any]] = []
    sources = []
    for fn in FILES:
        raw = (WP_DIR / fn).read_bytes()
        data = json.loads(raw)
        lvl = int(data["algorithm"].split("-")[-1])
        n = sum(len(g["tests"]) for g in data["testGroups"])
        assert n == EXPECTED[fn] == data["numberOfTests"], (fn, n)
        sources.append({"file": f"golden/vectors/wycheproof/{fn}", "url": URL.format(fn),
                        "sha256": hashlib.sha256(raw).hexdigest(), "numberOfTests": n,
                        "schema": data.get("schema")})
        for g in data["testGroups"]:
            gg = {k: v for k, v in g.items() if k != "tests"}
            for tc in g["tests"]:
                jobs.append({"file": fn, "lvl": lvl, "g": gg, "tc": tc})
    with ProcessPoolExecutor(max_workers=a.workers) as pool:
        recs = list(pool.map(check_one, jobs, chunksize=4))
    names = ["golden"] + _impls()[1]
    agree = {n: {} for n in names}
    for r in recs:
        for n, v in r["verdict"].items():
            agree[n][v] = agree[n].get(v, 0) + 1
    disagreements = [{"file": r["file"], "tcId": r["tcId"], "verdict": r["verdict"]} for r in recs
                     if any("DISAGREE" in v for v in r["verdict"].values())]
    hw_map: Dict[str, int] = {}
    for r in recs:
        hw_map[r["hw_mapping"]] = hw_map.get(r["hw_mapping"], 0) + 1
    from ops.toolchain_manifest import manifest
    from tools.extref import extref as e
    res = {
        "hedged_tests": [f"{r['file']}:{r['tcId']}" for r in recs if not r["deterministic"]],
        "workstream": "board_conf_seed", "claim": "C1 (Wycheproof sign_seed: golden + external oracles)",
        "sources": sources, "vectors": len(recs),
        "valid": sum(1 for r in recs if r["result"] == "valid"),
        "invalid": sum(1 for r in recs if r["result"] != "valid"),
        "signing_rule": "deterministic (rnd = 0^32) unless the test has an rnd field (hedged with that rnd: the 3 "
                        "Randomized tests, one per level); Internal -> "
                        "Sign_internal on the vector's mu; else pure external Sign(sk, msg, ctx)",
        "agreement": agree, "disagreements": disagreements,
        "mu_recomputed": {"checked": sum(1 for r in recs if "mu_recomputed_match" in r),
                          "match": sum(1 for r in recs if r.get("mu_recomputed_match") is True)},
        "hw_mapping": hw_map,
        "all_agree": not disagreements,
        "extref_pins": e.pins(),
        "records": recs,
        "manifest": manifest(),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(res, indent=1) + "\n")
    print(json.dumps({k: res[k] for k in ("vectors", "valid", "invalid", "agreement", "mu_recomputed",
                                          "hw_mapping", "all_agree")}, indent=1))
    print(f"disagreements: {len(disagreements)}  -> {OUT}")
    return 0 if not disagreements else 1


if __name__ == "__main__":
    sys.exit(main())
