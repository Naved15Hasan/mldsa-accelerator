#!/usr/bin/env python3
"""E2E board latency (eval_plan.md section 2 boundary E2E, claim C5) next to the CORE HPM count.

For each ML-DSA level and op the whole host flow of one job is timed with time.perf_counter_ns():
  KeyGen : xi upload -> [Cold-A: BANK_MAT_A invalidate] -> START/wait -> pk + sk encode/readback
  Sign   : sk decode/upload -> Mu-Gen stream of ctx||msg -> [invalidate] -> START/wait -> sig readback
  Verify : pk/sig decode/upload + HASH_TR + HINT_UNPACK -> Mu-Gen stream -> [invalidate] -> START/wait
           -> status readback
Each phase (upload, job, readback) is timed separately, and the job's HPM total_cyc (CORE) is
recorded too. Every output is checked against NIST ACVP (pk/sk, signature bit-exact, verify_valid=1).

Board use: run under  flock /mnt/FPGA_DISK/naved/locks/board.lock  with the bitstream already flashed.
Usage: python3 host/compare_e2e.py --bitstream <bit> --build-tag NUM_CTX1 --json <out> [--reps 5]
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path
from typing import Dict, List

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from host import demo_cli as d  # noqa: E402
from host.bench_cold_warm import invalidate_mat_a, ACVP  # noqa: E402
from golden import fips204_ref as ref  # noqa: E402
from ops.toolchain_manifest import manifest  # noqa: E402

ns = time.perf_counter_ns


def _summ(xs: List[float]) -> Dict[str, float]:
    return {"n": len(xs), "mean": statistics.mean(xs), "median": statistics.median(xs),
            "min": min(xs), "max": max(xs)}


def bench(drv: d.McsaBoardDriver, reps: int) -> Dict[str, object]:
    kg = json.loads((ACVP / "ML-DSA-keyGen-FIPS204.json").read_text())
    sg = json.loads((ACVP / "ML-DSA-sigGen-FIPS204.json").read_text())
    sv = json.loads((ACVP / "ML-DSA-sigVer-FIPS204.json").read_text())
    out: Dict[str, object] = {}
    for lvl in (44, 65, 87):
        p = ref.get_params(f"ML-DSA-{lvl}")
        jobs: List[Dict[str, object]] = []

        # ---- KeyGen ----
        kgt = next(g for g in kg["testGroups"] if g["parameterSet"] == p.name)["tests"][:reps]
        for tc in kgt:
            for cold in (True, False):
                t0 = ns()
                drv.host_write_bytes(d.BANK_META, d.META_XI_POLY, bytes.fromhex(tc["seed"]))
                if cold:
                    invalidate_mat_a(drv)
                t1 = ns()
                st, h = drv.run_job("keygen", lvl)
                t2 = ns()
                pk, sk = drv.pack_pk(p), drv.pack_sk(p)
                t3 = ns()
                assert pk == bytes.fromhex(tc["pk"]) and sk == bytes.fromhex(tc["sk"]), f"{p.name} KeyGen tcId {tc['tcId']}"
                assert st.cache_hit == (not cold), f"{p.name} KeyGen cache_hit {st.cache_hit} cold={cold}"
                jobs.append({"op": "keygen", "tcId": tc["tcId"], "cache": "Cold-A" if cold else "Warm-A",
                             "upload_ns": t1 - t0, "job_ns": t2 - t1, "readback_ns": t3 - t2, "e2e_ns": t3 - t0,
                             "core_cyc": int(h["total_cyc"])})

        # ---- Sign (deterministic external/pure ACVP vectors) ----
        grp = next(g for g in sg["testGroups"] if g["parameterSet"] == p.name and g["signatureInterface"] == "external"
                   and g.get("preHash") == "pure" and g.get("deterministic", True))
        for tc in grp["tests"][:reps]:
            sk = bytes.fromhex(tc["sk"])
            msg = bytes.fromhex(tc["message"])
            ctx = bytes.fromhex(tc.get("context", ""))
            for cold in (True, False):
                t0 = ns()
                assert drv.unpack_sk(sk, p, strict=1)
                drv.stream_mu_gen(ctx + msg, ext_mu_mode=0, ctx_len=len(ctx))
                if cold:
                    invalidate_mat_a(drv)
                t1 = ns()
                st, h = drv.run_job("sign", lvl, hedged=False, ext_mu=True)
                t2 = ns()
                sig = drv.pack_sig(p)
                t3 = ns()
                assert sig == bytes.fromhex(tc["signature"]), f"{p.name} Sign tcId {tc['tcId']} mismatch"
                assert st.cache_hit == (not cold)
                jobs.append({"op": "sign", "tcId": tc["tcId"], "cache": "Cold-A" if cold else "Warm-A",
                             "msg_bytes": len(msg), "ctx_bytes": len(ctx),
                             "attempts": st.final_kappa // p.l + 1,
                             "upload_ns": t1 - t0, "job_ns": t2 - t1, "readback_ns": t3 - t2, "e2e_ns": t3 - t0,
                             "core_cyc": int(h["total_cyc"])})

        # ---- Verify ----
        vv = d.select_sigver_vector(sv, lvl)
        for _ in range(reps):
            for cold in (True, False):
                t0 = ns()
                d._prep_verify_ctx(drv, vv, p.name)
                if cold:
                    invalidate_mat_a(drv)
                t1 = ns()
                st, h = drv.run_job("verify", lvl, hedged=False, ext_mu=True)
                t2 = ns()
                # run_job already read STATUS + HPM; the result byte is the STATUS read inside wait_done
                t3 = ns()
                assert st.verify_valid and st.cache_hit == (not cold), f"{p.name} Verify {st}"
                jobs.append({"op": "verify", "tcId": vv["tcId"], "cache": "Cold-A" if cold else "Warm-A",
                             "msg_bytes": len(vv["msg"]), "upload_ns": t1 - t0, "job_ns": t2 - t1,
                             "readback_ns": t3 - t2, "e2e_ns": t3 - t0, "core_cyc": int(h["total_cyc"])})

        summ: Dict[str, object] = {}
        for op in ("keygen", "sign", "verify"):
            for cache in ("Cold-A", "Warm-A"):
                js = [j for j in jobs if j["op"] == op and j["cache"] == cache]
                summ[f"{op}/{cache}"] = {
                    "e2e_us": _summ([j["e2e_ns"] / 1e3 for j in js]),
                    "upload_us": _summ([j["upload_ns"] / 1e3 for j in js]),
                    "job_wall_us": _summ([j["job_ns"] / 1e3 for j in js]),
                    "readback_us": _summ([j["readback_ns"] / 1e3 for j in js]),
                    "core_us": _summ([j["core_cyc"] / d.CLK_FREQ_MHZ for j in js]),
                }
        out[p.name] = {"jobs": jobs, "summary": summ}
        s = summ
        print(f"[E2E] {p.name}: KeyGen cold {s['keygen/Cold-A']['e2e_us']['median']/1e3:.1f} ms "
              f"(core {s['keygen/Cold-A']['core_us']['median']:.1f} us) | Sign cold "
              f"{s['sign/Cold-A']['e2e_us']['median']/1e3:.1f} ms (core {s['sign/Cold-A']['core_us']['median']:.1f} us) | "
              f"Verify cold {s['verify/Cold-A']['e2e_us']['median']/1e3:.1f} ms "
              f"(core {s['verify/Cold-A']['core_us']['median']:.1f} us)", flush=True)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", default=None)
    ap.add_argument("--baud", type=int, default=3_000_000)
    ap.add_argument("--bitstream", required=True)
    ap.add_argument("--build-tag", default="NUM_CTX1")
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--json", required=True)
    a = ap.parse_args()
    port = a.port or d.find_digilent_port(a.baud)
    ser = d.open_serial(port, a.baud, timeout=2.0)
    try:
        cl = d.UartAxiClient(ser)
        drv = d.McsaBoardDriver(cl)
        drv.reset_and_check()
        num_ctx = d.read_num_ctx(cl)
        res = {"schema": "mcsa.compare.e2e/1", "boundary": "E2E", "build_tag": a.build_tag, "num_ctx": num_ctx,
               "port": port, "baud": a.baud, "clk_mhz": d.CLK_FREQ_MHZ, "reps": a.reps,
               "timer": "time.perf_counter_ns on the host", "levels": bench(drv, a.reps),
               "manifest": manifest(bitstream=a.bitstream, build_tag=a.build_tag)}
    finally:
        ser.close()
    Path(a.json).parent.mkdir(parents=True, exist_ok=True)
    Path(a.json).write_text(json.dumps(res, indent=2) + "\n")
    print(f"[E2E] wrote {a.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
