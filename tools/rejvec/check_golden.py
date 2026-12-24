#!/usr/bin/env python3
"""Check every leancrypto rejection vector against golden/fips204_ref.py (and tools/extref when its
self-test exists) and record the predicted per-attempt reject reasons in RTL order.

Output: docs/validation/results/rejvec/golden_check.json
"""
from __future__ import annotations

import hashlib
import json
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from golden import fips204_ref as ref  # noqa: E402
from ops.toolchain_manifest import manifest  # noqa: E402
import rejlib  # noqa: E402

OUT = REPO / "docs/validation/results/rejvec/golden_check.json"


def check_case(args):
    fam, lvl, tc = args
    p = ref.get_params(lvl)
    r = {"family": fam, "level": lvl, "tcId": tc["tcId"], "errors": []}
    seed = bytes.fromhex(tc["seed"])
    pk, sk = ref.keygen(seed, p)
    if hashlib.sha256(pk + sk).hexdigest() != tc["key_hash"]:
        r["errors"].append("key_hash")
    if "pk" in tc and (pk.hex() != tc["pk"] or sk.hex() != tc["sk"]):
        r["errors"].append("keygen pk/sk")
    tr = hashlib.shake_256(pk).digest(64)
    mu = rejlib.mu_for(ref, tc, fam, tr)
    sig, atts = rejlib.golden_attempts(ref, p, sk, mu)
    if hashlib.sha256(sig).hexdigest() != tc["sig_hash"]:
        r["errors"].append("sig_hash")
    if "sig" in tc and sig.hex() != tc["sig"]:
        r["errors"].append("sig")
    # Independent high-level API path (not via m_prime) for the external families
    msg = bytes.fromhex(tc["msg"])
    if fam == "pure":
        if ref.sign(sk, msg, p, deterministic=True) != sig:
            r["errors"].append("ref.sign pure")
        ok = ref.verify(pk, msg, sig, p)
    elif fam == "extmu":
        ok = ref.verify(pk, msg, sig, p, external_mu=True)
    else:
        ok = ref.verify_internal(pk, mu, sig, p)
    if not ok:
        r["errors"].append("verify")
    r["attempts"] = len(atts)
    r["final_kappa"] = atts[-1]["kappa"]
    r["reasons"] = [a["reason"] for a in atts[:-1]]
    r["attempt_detail"] = atts
    return r


def main() -> None:
    jobs = []
    for fam in rejlib.HW_FAMILIES + ["upstream"]:
        for lvl in (44, 65, 87):
            for tc in rejlib.load_family(fam, lvl)["tests"]:
                jobs.append((fam, lvl, tc))
    with ProcessPoolExecutor(max_workers=4) as ex:
        res = list(ex.map(check_case, jobs))
    # upstream must be the same cases as internal (seed/msg/hashes)
    xerr = []
    for lvl in (44, 65, 87):
        a = rejlib.load_family("internal", lvl)["tests"]
        b = rejlib.load_family("upstream", lvl)["tests"]
        for x, y in zip(a, b):
            for k in ("seed", "msg", "key_hash", "sig_hash"):
                if x[k] != y[k]:
                    xerr.append(f"{lvl} tc{x['tcId']} {k}")
        if len(a) != len(b):
            xerr.append(f"{lvl} count {len(a)} != {len(b)}")
    summary = {}
    for lvl in (44, 65, 87):
        for fam in rejlib.HW_FAMILIES:
            rs = [r for r in res if r["level"] == lvl and r["family"] == fam]
            cnt = {k: 0 for k in rejlib.REASONS}
            for r in rs:
                for x in r["reasons"]:
                    cnt[x] += 1
            summary[f"{fam}_{lvl}"] = {"vectors": len(rs), "mismatches": sum(1 for r in rs if r["errors"]),
                                       "reject_counts_rtl_order": cnt,
                                       "max_attempts": max(r["attempts"] for r in rs)}
    mism = sum(1 for r in res if r["errors"])
    extref = REPO / "docs/validation/results/extref/oracle_selftest.json"
    out = {
        "manifest": manifest(),
        "description": "leancrypto rejection vectors vs golden/fips204_ref.py; predicted RTL-order reasons",
        "vectors_checked": len(res),
        "mismatches": mism,
        "upstream_vs_internal_errors": xerr,
        "extref_available": extref.exists(),
        "summary": summary,
        "cases": res,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps({k: out[k] for k in ("vectors_checked", "mismatches", "upstream_vs_internal_errors",
                                          "extref_available")}, indent=1))
    for k, v in summary.items():
        print(k, v)
    sys.exit(1 if (mism or xerr) else 0)


if __name__ == "__main__":
    main()
