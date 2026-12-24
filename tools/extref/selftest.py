#!/usr/bin/env python3
"""Self-test every extref oracle on all NIST ACVP + C2SP Wycheproof ML-DSA vectors it can express,
measure ops/s, and run a small cross-implementation agreement check on random inputs.

Writes docs/validation/results/extref/oracle_selftest.json (eval_plan.md §5 artifact contract).
Exit status 0 iff every implementation has 0 unexplained mismatches.

  python3 tools/extref/selftest.py [--impls a,b] [--out path] [--perf-seconds 1.0] [--xcheck 40]
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO))
import extref  # noqa: E402

ACVP = REPO / "golden/vectors/acvp"
WYCH = REPO / "golden/vectors/wycheproof"
OUT = REPO / "docs/validation/results/extref/oracle_selftest.json"

# Divergences from the expected vector result that are understood and are not oracle bugs.
# key: (impl, vector_set, tcId-string) -> reason. Filled only after inspection; see the JSON.
EXPLAINED: Dict[tuple, str] = {}

SK_RANGE_NOTE = ("Wycheproof InvalidPrivateKey (s1/s2 coefficient out of [-eta, eta]): FIPS 204 skDecode "
                 "(Alg. 25) does not require range validation and this implementation treats sk as trusted "
                 "(mldsa-native API: 'assumed to be valid'), so it signs. The independent wrapper check "
                 "extref.sk_coeffs_in_range() rejects this sk, so callers needing strict-sk semantics (as the "
                 "RTL packer strict=1 has) can apply it.")


def _explain(vset, lv, p, det) -> str:
    if (vset == "wycheproof_sign" and p.get("flags") == ["InvalidPrivateKey"]
            and det.startswith("signed although") and not extref.sk_coeffs_in_range(lv, p["sk"])):
        return SK_RANGE_NOTE
    return ""


def _h(tc, k):
    return bytes.fromhex(tc.get(k, "") or "")


def _vectors():
    """Yield (set, tcid, level, kind, payload) for every vector."""
    kg = json.loads((ACVP / "ML-DSA-keyGen-FIPS204.json").read_text())
    for g in kg["testGroups"]:
        for tc in g["tests"]:
            yield "acvp_keygen", f"{g['tgId']}/{tc['tcId']}", g["parameterSet"], "keygen", {
                "seed": _h(tc, "seed"), "pk": _h(tc, "pk"), "sk": _h(tc, "sk")}
    sg = json.loads((ACVP / "ML-DSA-sigGen-FIPS204.json").read_text())
    for g in sg["testGroups"]:
        for tc in g["tests"]:
            rnd = _h(tc, "rnd") if "rnd" in tc else extref.ZERO32
            base = {"sk": _h(tc, "sk"), "rnd": rnd, "sig": _h(tc, "signature")}
            if g["signatureInterface"] == "internal":
                if g["externalMu"]:
                    yield "acvp_siggen", f"{g['tgId']}/{tc['tcId']}", g["parameterSet"], "sign_mu", {**base, "mu": _h(tc, "mu")}
                else:
                    yield "acvp_siggen", f"{g['tgId']}/{tc['tcId']}", g["parameterSet"], "sign_internal", {**base, "m": _h(tc, "message")}
            elif g["preHash"] == "preHash":
                yield "acvp_siggen", f"{g['tgId']}/{tc['tcId']}", g["parameterSet"], "sign_prehash", {
                    **base, "msg": _h(tc, "message"), "ctx": _h(tc, "context"), "hash": tc["hashAlg"]}
            else:
                yield "acvp_siggen", f"{g['tgId']}/{tc['tcId']}", g["parameterSet"], "sign", {
                    **base, "msg": _h(tc, "message"), "ctx": _h(tc, "context")}
    sv = json.loads((ACVP / "ML-DSA-sigVer-FIPS204.json").read_text())
    for g in sv["testGroups"]:
        for tc in g["tests"]:
            base = {"pk": _h(tc, "pk"), "sig": _h(tc, "signature"), "expect": bool(tc["testPassed"]),
                    "reason": tc.get("reason", "")}
            tid = f"{g['tgId']}/{tc['tcId']}"
            if g["signatureInterface"] == "internal":
                if g["externalMu"]:
                    yield "acvp_sigver", tid, g["parameterSet"], "verify_mu", {**base, "mu": _h(tc, "mu")}
                else:
                    yield "acvp_sigver", tid, g["parameterSet"], "verify_internal", {**base, "m": _h(tc, "message")}
            elif g["preHash"] == "preHash":
                yield "acvp_sigver", tid, g["parameterSet"], "verify_prehash", {
                    **base, "msg": _h(tc, "message"), "ctx": _h(tc, "context"), "hash": tc["hashAlg"]}
            else:
                yield "acvp_sigver", tid, g["parameterSet"], "verify", {
                    **base, "msg": _h(tc, "message"), "ctx": _h(tc, "context")}
    for lv in (44, 65, 87):
        d = json.loads((WYCH / f"mldsa_{lv}_sign_noseed_test.json").read_text())
        for g in d["testGroups"]:
            sk, pk = bytes.fromhex(g["privateKey"]), bytes.fromhex(g.get("publicKey") or "")
            for tc in g["tests"]:
                flags = tc.get("flags", [])
                p = {"sk": sk, "pk": pk, "rnd": _h(tc, "rnd") if "rnd" in tc else extref.ZERO32,
                     "expect": tc["result"] == "valid", "sig": _h(tc, "sig"), "flags": flags,
                     "comment": tc.get("comment", "")}
                if "Internal" in flags:
                    yield "wycheproof_sign", str(tc["tcId"]), lv, "sign_mu", {**p, "mu": _h(tc, "mu")}
                else:
                    yield "wycheproof_sign", str(tc["tcId"]), lv, "sign", {**p, "msg": _h(tc, "msg"), "ctx": _h(tc, "ctx")}
        d = json.loads((WYCH / f"mldsa_{lv}_verify_test.json").read_text())
        for g in d["testGroups"]:
            pk = bytes.fromhex(g["publicKey"])
            for tc in g["tests"]:
                yield "wycheproof_verify", str(tc["tcId"]), lv, "verify", {
                    "pk": pk, "msg": _h(tc, "msg"), "ctx": _h(tc, "ctx"), "sig": _h(tc, "sig"),
                    "expect": tc["result"] == "valid", "flags": tc.get("flags", []),
                    "comment": tc.get("comment", "")}


def _run_one(im, vset, lv, kind, p):
    """Return (ok, detail)."""
    if kind == "keygen":
        pk, sk = im.keygen(lv, p["seed"])
        return (pk == p["pk"] and sk == p["sk"]), ("" if pk == p["pk"] else "pk differs") + ("" if sk == p["sk"] else " sk differs")
    if kind.startswith("sign"):
        if kind == "sign":
            got = im.sign(lv, p["sk"], p["msg"], p["ctx"], p["rnd"])
        elif kind == "sign_internal":
            got = im.sign_internal(lv, p["sk"], p["m"], p["rnd"])
        elif kind == "sign_mu":
            got = im.sign_mu(lv, p["sk"], p["mu"], p["rnd"])
        else:
            got = im.sign_prehash(lv, p["sk"], p["msg"], p["ctx"], p["hash"], p["rnd"])
        expect_valid = p.get("expect", True)
        if not expect_valid:
            return got is None, ("" if got is None else "signed although vector expects rejection")
        if got != p["sig"]:
            return False, ("refused" if got is None else "signature differs")
        # Wycheproof sign vectors carry pk: also verify the produced signature.
        if vset == "wycheproof_sign" and p.get("pk"):
            if kind == "sign":
                v = im.verify(lv, p["pk"], p["msg"], p["ctx"], got)
            else:
                v = im.verify_mu(lv, p["pk"], p["mu"], got) if im.supports("verify_mu") else True
            if not v:
                return False, "own signature does not verify"
        return True, ""
    if kind == "verify":
        got = im.verify(lv, p["pk"], p["msg"], p["ctx"], p["sig"])
    elif kind == "verify_internal":
        got = im.verify_internal(lv, p["pk"], p["m"], p["sig"])
    elif kind == "verify_mu":
        got = im.verify_mu(lv, p["pk"], p["mu"], p["sig"])
    else:
        got = im.verify_prehash(lv, p["pk"], p["msg"], p["ctx"], p["hash"], p["sig"])
    return got is p["expect"], ("" if got is p["expect"] else f"verify returned {got}, expected {p['expect']}")


def selftest_impl(name: str, perf_seconds: float) -> Dict[str, Any]:
    im = extref.get(name)
    sets: Dict[str, Dict[str, int]] = {}
    mism: List[Dict[str, Any]] = []
    notexp: Dict[str, List[str]] = {}
    t0 = time.time()
    for vset, tid, lvs, kind, p in _vectors():
        lv = extref.level_of(lvs)
        s = sets.setdefault(vset, {"total": 0, "run": 0, "pass": 0, "mismatch": 0, "explained": 0,
                                   "not_expressible": 0})
        s["total"] += 1
        if not im.supports(kind):
            s["not_expressible"] += 1
            notexp.setdefault(f"{vset}:{kind}", []).append(f"ML-DSA-{lv}:{tid}")
            continue
        s["run"] += 1
        try:
            ok, det = _run_one(im, vset, lv, kind, p)
        except Exception as e:  # noqa: BLE001
            ok, det = False, f"exception {e.__class__.__name__}: {e}"
        if ok:
            s["pass"] += 1
            continue
        key = (name, vset, tid)
        rec = {"set": vset, "tcId": tid, "level": lv, "op": kind, "detail": det,
               "flags": p.get("flags"), "comment": p.get("comment") or p.get("reason")}
        why = EXPLAINED.get(key) or _explain(vset, lv, p, det)
        if why:
            s["explained"] += 1
            rec["explanation"] = why
        else:
            s["mismatch"] += 1
        mism.append(rec)
    vec_secs = time.time() - t0
    return {"name": name, "info": im.info(), "vector_sets": sets, "mismatches": mism,
            "not_expressible": {k: {"count": len(v), "ids": v} for k, v in notexp.items()},
            "vector_wall_s": round(vec_secs, 2), "perf": perf_impl(name, perf_seconds)}


def perf_impl(name: str, seconds: float) -> Dict[str, Any]:
    """Single-thread ops/s for keygen / sign (det, 64 B msg) / verify per level."""
    im = extref.get(name)
    rng = random.Random(1)
    out: Dict[str, Any] = {}
    for lv in (44, 65, 87):
        xi = bytes(rng.getrandbits(8) for _ in range(32))
        msg = bytes(rng.getrandbits(8) for _ in range(64))
        pk, sk = im.keygen(lv, xi)
        sig = im.sign(lv, sk, msg, b"")
        r = {}
        for op, fn in (("keygen", lambda: im.keygen(lv, xi)),
                       ("sign", lambda: im.sign(lv, sk, msg, b"")),
                       ("verify", lambda: im.verify(lv, pk, msg, b"", sig))):
            n, t0 = 0, time.perf_counter()
            while True:
                fn(); n += 1
                dt = time.perf_counter() - t0
                if dt >= seconds and n >= 3:
                    break
            r[op] = {"ops_per_s": round(n / dt, 2), "n": n}
        out[f"ML-DSA-{lv}"] = r
    return out


def batch_perf(name: str, workers: int, n: int) -> Dict[str, Any]:
    """Throughput of impl.batch() for sign with random messages (8 KiB max) at each level."""
    im = extref.get(name)
    rng = random.Random(2)
    out = {}
    for lv in (44, 65, 87):
        pk, sk = im.keygen(lv, bytes(32))
        args = [(lv, sk, rng.randbytes(rng.randint(0, 8192)), rng.randbytes(rng.randint(0, 255)),
                 rng.randbytes(32)) for _ in range(n)]
        t0 = time.perf_counter()
        sigs = im.batch("sign", args, workers=workers)
        dt = time.perf_counter() - t0
        vargs = [(lv, pk, a[2], a[3], s) for a, s in zip(args, sigs)]
        ok = all(im.batch("verify", vargs, workers=workers))
        out[f"ML-DSA-{lv}"] = {"sign_ops_per_s": round(n / dt, 1), "n": n, "workers": workers,
                               "all_verify": ok}
    return out


def cross_agreement(impls: List[str], per_level: int) -> Dict[str, Any]:
    """Random cases: every capable implementation must produce byte-identical outputs."""
    rng = random.Random(0xE77)
    ims = {n: extref.get(n) for n in impls}
    cases = 0
    disagree: List[Dict[str, Any]] = []
    hashes = list(extref.HASHES)
    for lv in (44, 65, 87):
        for i in range(per_level):
            xi = rng.randbytes(32)
            msg = rng.randbytes(rng.choice([0, 1, 33, 200, 1024, rng.randint(0, 8192)]))
            ctx = rng.randbytes(rng.randint(0, 255))
            rnd = bytes(32) if i % 2 == 0 else rng.randbytes(32)
            mu = rng.randbytes(64)
            ha = hashes[i % len(hashes)]
            res: Dict[str, Dict[str, Any]] = {}
            for n, im in ims.items():
                r: Dict[str, Any] = {}
                pk, sk = im.keygen(lv, xi)
                r["keygen"] = (pk, sk)
                r["sign"] = im.sign(lv, sk, msg, ctx, rnd)
                r["verify"] = im.verify(lv, pk, msg, ctx, r["sign"])
                bad = bytearray(r["sign"]); bad[i % len(bad)] ^= 1 << (i % 8)
                r["verify_neg"] = im.verify(lv, pk, msg, ctx, bytes(bad))
                r["sign_prehash"] = im.sign_prehash(lv, sk, msg, ctx, ha, rnd)
                r["verify_prehash"] = im.verify_prehash(lv, pk, msg, ctx, ha, r["sign_prehash"])
                if im.supports("sign_mu"):
                    r["sign_mu"] = im.sign_mu(lv, sk, mu, rnd)
                res[n] = r
            cases += 1
            for op in ("keygen", "sign", "verify", "verify_neg", "sign_prehash", "verify_prehash", "sign_mu"):
                vals = {n: r[op] for n, r in res.items() if op in r}
                if len(set(map(repr, vals.values()))) > 1:
                    disagree.append({"level": lv, "case": i, "op": op, "impls": sorted(vals)})
            if not res[impls[0]]["verify"] or res[impls[0]]["verify_neg"]:
                disagree.append({"level": lv, "case": i, "op": "verify_sanity"})
    return {"impls": impls, "cases": cases, "disagreements": len(disagree), "details": disagree[:50],
            "ops_compared": ["keygen", "sign (pure, det+hedged, ctx 0..255, msg 0..8 KiB)", "verify",
                             "verify of 1-bit-flipped sig", "sign_prehash (all 12 hashes)",
                             "verify_prehash", "sign_mu (where supported)"]}


def sk_range_sanity() -> Dict[str, Any]:
    """The wrapper sk check must accept every well-formed vector sk and reject only the malformed ones."""
    acc_bad, n_acvp = [], 0
    kg = json.loads((ACVP / "ML-DSA-keyGen-FIPS204.json").read_text())
    for g in kg["testGroups"]:
        for tc in g["tests"]:
            n_acvp += 1
            if not extref.sk_coeffs_in_range(g["parameterSet"], bytes.fromhex(tc["sk"])):
                acc_bad.append(f"acvp_keygen:{g['tgId']}/{tc['tcId']}")
    rejected, accepted_groups = [], 0
    for lv in (44, 65, 87):
        d = json.loads((WYCH / f"mldsa_{lv}_sign_noseed_test.json").read_text())
        for gi, g in enumerate(d["testGroups"]):
            flags = sorted({f for t in g["tests"] for f in t.get("flags", [])})
            if extref.sk_coeffs_in_range(lv, bytes.fromhex(g["privateKey"])):
                accepted_groups += 1
                if "InvalidPrivateKey" in flags or "IncorrectPrivateKeyLength" in flags:
                    acc_bad.append(f"wycheproof_sign:{lv}:group{gi} accepted despite {flags}")
            else:
                rejected.append({"level": lv, "group": gi, "flags": flags})
                if not ({"InvalidPrivateKey", "IncorrectPrivateKeyLength"} & set(flags)):
                    acc_bad.append(f"wycheproof_sign:{lv}:group{gi} rejected a well-formed sk")
    return {"acvp_keygen_sk_checked": n_acvp, "wycheproof_groups_accepted": accepted_groups,
            "wycheproof_groups_rejected": rejected, "errors": acc_bad, "ok": not acc_bad}


INDEPENDENCE = {
    "families": {"mldsa-native": "pq-crystals-derived (mldsa-native and mldsa-native-c are ONE implementation, "
                                 "two backends)",
                 "pqcrystals-ref": "pq-crystals reference itself",
                 "dilithium-py": "independent pure-Python implementation (not derived from pq-crystals C)"},
    "independent_families": 2,
    "note": ("Only dilithium-py is not derived from the pq-crystals code; counting 'external implementations' "
             "for C3, use mldsa-native (or pqcrystals-ref) + dilithium-py. For pqcrystals-ref and dilithium-py the "
             "pure M' prefix (sign/verify for dilithium-py) and the whole HashML-DSA M' (OID table + prehash via "
             "hashlib) are built by the shared extref wrapper (m_prime_pure / m_prime_prehash), so their agreement "
             "on those layers is not independent; only mldsa-native does pure and HashML-DSA natively. The ACVP "
             "preHash sigGen/sigVer vectors validate that shared wrapper code. dilithium-py verify_mu is a "
             "wrapper that repeats dilithium-py's own Alg. 8 body after the mu computation (validated by the 45 "
             "ACVP externalMu sigVer vectors, negatives included)."),
    "batch_note": ("impl.batch() for the C implementations uses threads (ctypes releases the GIL); at ~30 us/op the "
                   "Python call overhead dominates, so 8-thread throughput is about 35k sign/s regardless of level "
                   "(no faster than single-thread for mldsa-native at ML-DSA-44). dilithium-py batch uses processes."),
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--impls", default=",".join(extref.IMPLS))
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--perf-seconds", type=float, default=1.0)
    ap.add_argument("--xcheck", type=int, default=40, help="random cross-agreement cases per level")
    ap.add_argument("--batch-n", type=int, default=400)
    ap.add_argument("--workers", type=int, default=int(os.environ.get("EXTREF_WORKERS", "8")))
    a = ap.parse_args()
    impls = [s for s in a.impls.split(",") if s]

    t0 = time.time()
    with ProcessPoolExecutor(max_workers=min(len(impls), a.workers)) as ex:
        futs = {n: ex.submit(selftest_impl, n, a.perf_seconds) for n in impls}
        per = {n: f.result() for n, f in futs.items()}
    for n in impls:
        if extref.get(n).parallel == "thread":
            per[n]["batch_perf"] = batch_perf(n, a.workers, a.batch_n)
    fast = [n for n in impls if n != "dilithium-py"]
    xc_fast = cross_agreement(fast, a.xcheck) if len(fast) > 1 else None
    xc_all = cross_agreement(impls, max(2, a.xcheck // 8)) if "dilithium-py" in impls and len(impls) > 1 else None

    from ops.toolchain_manifest import manifest
    total_unexplained = sum(s["mismatch"] for r in per.values() for s in r["vector_sets"].values())
    xdis = (xc_fast or {}).get("disagreements", 0) + (xc_all or {}).get("disagreements", 0)
    xdis += 0 if sk_range_sanity()["ok"] else 1
    summary = {
        n: {"vectors_total": sum(s["total"] for s in r["vector_sets"].values()),
            "vectors_run": sum(s["run"] for s in r["vector_sets"].values()),
            "pass": sum(s["pass"] for s in r["vector_sets"].values()),
            "mismatch_unexplained": sum(s["mismatch"] for s in r["vector_sets"].values()),
            "mismatch_explained": sum(s["explained"] for s in r["vector_sets"].values()),
            "not_expressible": sum(s["not_expressible"] for s in r["vector_sets"].values())}
        for n, r in per.items()}
    res = {
        "workstream": "extref",
        "schema": "extref.oracle_selftest/1",
        "manifest": manifest(),
        "pins": extref.pins(),
        "verdict": "PASS" if total_unexplained == 0 and xdis == 0 else "FAIL",
        "summary": summary,
        "cross_agreement_fast": xc_fast,
        "cross_agreement_all": xc_all,
        "independence": INDEPENDENCE,
        "sk_range_check_sanity": sk_range_sanity(),
        "impls": per,
        "wall_s": round(time.time() - t0, 1),
        "api": "tools/extref/extref.py",
    }
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(res, indent=1, default=lambda o: o.hex() if isinstance(o, bytes) else str(o)))
    for n, s in summary.items():
        print(f"{n:16s} run={s['vectors_run']:4d}/{s['vectors_total']} pass={s['pass']} "
              f"unexplained={s['mismatch_unexplained']} explained={s['mismatch_explained']} "
              f"not_expressible={s['not_expressible']}")
    if xc_fast:
        print(f"cross-agreement fast: {xc_fast['cases']} cases, {xc_fast['disagreements']} disagreements")
    if xc_all:
        print(f"cross-agreement all : {xc_all['cases']} cases, {xc_all['disagreements']} disagreements")
    print(f"verdict {res['verdict']} -> {a.out}")
    return 0 if res["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
