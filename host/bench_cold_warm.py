#!/usr/bin/env python3
"""Cold-A vs Warm-A on-board benchmark for ML-DSA-44/65/87 (KeyGen, Sign, Verify).

Cold-A: the Matrix-A BRAM cache is invalidated before the job (a host write into BANK_MAT_A
clears the rho tag in ctx_mem_pool), so A is re-expanded from rho inside the job.
Warm-A: the same job repeated immediately with the same key / public key (rho tag hit).

Every Sign result is checked bit-exact against the NIST ACVP signature, every Verify must return
verify_valid=1, and cache_hit is asserted 0 (cold) / 1 (warm). Cycle counts come from the on-chip
64-bit HPM total-cycle counter, which counts only the accelerator job (start -> done); host-side
preparation over UART (sk/pk/sig unpack, tr, Mu-Gen streaming) is excluded and reported separately.

Sign latency depends on the number of rejection-sampling attempts (attempts = kappa / l + 1).
For each level all 15 deterministic external/pure ACVP SigGen vectors are run; a least-squares fit
cycles = base + per_attempt * attempts gives the expected latency at the FIPS 204 mean number of
attempts (ML-DSA-44: 4.25, -65: 5.10, -87: 3.85).

Usage: python3 host/bench_cold_warm.py [--port /dev/ttyUSB1] [--build-tag NUM_CTX1] [--json out.json]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from host import demo_cli as d  # noqa: E402
from golden import fips204_ref as ref  # noqa: E402

BANK_MAT_A = 0
EXPECTED_ATTEMPTS = {44: 4.25, 65: 5.10, 87: 3.85}   # FIPS 204 Table 1 expected repetitions
L_PARAM = {44: 4, 65: 5, 87: 7}                       # kappa increments by l per attempt
ACVP = d.REPO_ROOT / "golden" / "vectors" / "acvp"
CLK = d.CLK_FREQ_MHZ


def invalidate_mat_a(drv: d.McsaBoardDriver) -> None:
    """One host write into BANK_MAT_A poly 0 word 0 -> rho tag invalid -> next job is Cold-A."""
    drv.host_write_bytes(BANK_MAT_A, 0, b"\x00" * 8)


def fit(points: List[tuple]) -> Dict[str, float]:
    """Least-squares cycles = base + per_att * attempts."""
    n = len(points)
    xs = [p[0] for p in points]
    ys = [p[1] for p in points]
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    if sxx == 0:
        return {"base": my, "per_att": 0.0, "max_resid": 0.0}
    b = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sxx
    a = my - b * mx
    resid = max(abs(y - (a + b * x)) for x, y in zip(xs, ys))
    return {"base": a, "per_att": b, "max_resid": resid}


def bench(drv: d.McsaBoardDriver) -> Dict[str, object]:
    out: Dict[str, object] = {}
    kg = json.loads((ACVP / "ML-DSA-keyGen-FIPS204.json").read_text())
    sg = json.loads((ACVP / "ML-DSA-sigGen-FIPS204.json").read_text())
    sv = json.loads((ACVP / "ML-DSA-sigVer-FIPS204.json").read_text())

    for lvl in (44, 65, 87):
        p = ref.get_params(f"ML-DSA-{lvl}")
        res: Dict[str, object] = {}

        # ---------------- KeyGen ----------------
        tc = next(g for g in kg["testGroups"] if g["parameterSet"] == p.name)["tests"][0]
        drv.host_write_bytes(d.BANK_META, d.META_XI_POLY, bytes.fromhex(tc["seed"]))
        invalidate_mat_a(drv)
        st_c, h_c = drv.run_job("keygen", lvl)
        assert not st_c.cache_hit, f"{p.name} KeyGen expected Cold-A"
        assert drv.pack_pk(p) == bytes.fromhex(tc["pk"]) and drv.pack_sk(p) == bytes.fromhex(tc["sk"])
        st_w, h_w = drv.run_job("keygen", lvl)
        assert st_w.cache_hit, f"{p.name} KeyGen expected Warm-A"
        assert drv.pack_pk(p) == bytes.fromhex(tc["pk"])
        res["keygen"] = {"tcId": tc["tcId"], "cold_cyc": int(h_c["total_cyc"]), "warm_cyc": int(h_w["total_cyc"])}

        # ---------------- Sign (15 deterministic external/pure vectors) ----------------
        grp = next(g for g in sg["testGroups"] if g["parameterSet"] == p.name and g["signatureInterface"] == "external"
                   and g.get("preHash") == "pure" and g.get("deterministic", True))
        runs = []
        for tc in grp["tests"]:
            sk = bytes.fromhex(tc["sk"])
            msg = bytes.fromhex(tc["message"])
            ctx = bytes.fromhex(tc.get("context", ""))
            sig_exp = bytes.fromhex(tc["signature"])
            t0 = time.monotonic()
            assert drv.unpack_sk(sk, p, strict=1), f"{p.name} tcId={tc['tcId']} sk unpack"
            drv.stream_mu_gen(ctx + msg, ext_mu_mode=0, ctx_len=len(ctx))
            prep_s = time.monotonic() - t0
            invalidate_mat_a(drv)
            st_c, h_c = drv.run_job("sign", lvl, hedged=False, ext_mu=True)
            assert not st_c.cache_hit, f"{p.name} Sign tcId={tc['tcId']} expected Cold-A"
            assert drv.pack_sig(p) == sig_exp, f"{p.name} Cold Sign tcId={tc['tcId']} signature mismatch"
            st_w, h_w = drv.run_job("sign", lvl, hedged=False, ext_mu=True)
            assert st_w.cache_hit, f"{p.name} Sign tcId={tc['tcId']} expected Warm-A"
            assert drv.pack_sig(p) == sig_exp, f"{p.name} Warm Sign tcId={tc['tcId']} signature mismatch"
            assert st_c.final_kappa == st_w.final_kappa
            att = st_c.final_kappa // L_PARAM[lvl] + 1
            runs.append({"tcId": tc["tcId"], "kappa": st_c.final_kappa, "attempts": att,
                         "cold_cyc": int(h_c["total_cyc"]), "warm_cyc": int(h_w["total_cyc"]),
                         "spec_hits_cold": int(h_c["spec_hits"]), "host_prep_s": round(prep_s, 3)})
        fc = fit([(r["attempts"], r["cold_cyc"]) for r in runs])
        fw = fit([(r["attempts"], r["warm_cyc"]) for r in runs])
        ea = EXPECTED_ATTEMPTS[lvl]
        res["sign"] = {
            "vectors": runs, "expected_attempts": ea,
            "cold_fit": fc, "warm_fit": fw,
            "cold_model_cyc": fc["base"] + fc["per_att"] * ea,
            "warm_model_cyc": fw["base"] + fw["per_att"] * ea,
            "cold_sample_mean_cyc": sum(r["cold_cyc"] for r in runs) / len(runs),
            "sample_mean_attempts": sum(r["attempts"] for r in runs) / len(runs),
        }

        # ---------------- Verify ----------------
        vv = d.select_sigver_vector(sv, lvl)
        t0 = time.monotonic()
        d._prep_verify_ctx(drv, vv, p.name)
        prep_s = time.monotonic() - t0
        invalidate_mat_a(drv)
        st_c, h_c = drv.run_job("verify", lvl, hedged=False, ext_mu=True)
        assert st_c.verify_valid and not st_c.cache_hit, f"{p.name} Cold Verify {st_c}"
        st_w, h_w = drv.run_job("verify", lvl, hedged=False, ext_mu=True)
        assert st_w.verify_valid and st_w.cache_hit, f"{p.name} Warm Verify {st_w}"
        res["verify"] = {"tcId": vv["tcId"], "cold_cyc": int(h_c["total_cyc"]), "warm_cyc": int(h_w["total_cyc"]),
                         "host_prep_s": round(prep_s, 3)}
        out[p.name] = res
        s = res["sign"]
        print(f"[{p.name}] KeyGen cold {res['keygen']['cold_cyc']:,} / warm {res['keygen']['warm_cyc']:,} cyc | "
              f"Sign@{ea} att cold {s['cold_model_cyc']:,.0f} / warm {s['warm_model_cyc']:,.0f} cyc "
              f"(fit resid <= {max(fc['max_resid'], fw['max_resid']):.0f}) | "
              f"Verify cold {res['verify']['cold_cyc']:,} / warm {res['verify']['warm_cyc']:,} cyc", flush=True)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", default=None)
    ap.add_argument("--baud", type=int, default=3_000_000)
    ap.add_argument("--build-tag", default="")
    ap.add_argument("--json", default=None)
    a = ap.parse_args()
    port = a.port or d.find_digilent_port(a.baud)
    ser = d.open_serial(port, a.baud, timeout=2.0)
    try:
        cl = d.UartAxiClient(ser)
        drv = d.McsaBoardDriver(cl)
        drv.reset_and_check()
        num_ctx = d.read_num_ctx(cl)
        print(f"[BENCH] {port} NUM_CTX={num_ctx} clk={CLK} MHz build={a.build_tag}")
        res = {"build_tag": a.build_tag, "num_ctx": num_ctx, "clk_mhz": CLK, "levels": bench(drv)}
    finally:
        ser.close()
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=2) + "\n")
        print(f"[BENCH] wrote {a.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
