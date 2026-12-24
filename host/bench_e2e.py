#!/usr/bin/env python3
"""End-to-end latency table (eval_plan.md claim C5, E2E part; workstream board_perf).

Per level and op, >= 100 Cold-A jobs with fresh inputs, each timed with time.perf_counter_ns() and split
into the three host phases (boundary E2E: first host UART byte of the job -> last result byte read):

  upload   : KeyGen  xi (32 B) -> META_XI
             Sign    sk unpack (strict packer, 3 Mbps UART) + ctx||msg streamed into Mu-Gen, mu_done polled
             Verify  pk unpack + HASH_TR (Keccak-1) + c_tilde/z unpack + HINT_UNPACK + ctx||msg into Mu-Gen
  core     : JOB_CFG/START written -> STATUS done observed by the host (wall), next to the HPM CORE cycles
  readback : HPM read + results: KeyGen pk+sk (packer), Sign signature (c_tilde + z packer + HINT_PACK FIFO),
             Verify the STATUS word (already read) -> nothing more

Every job uses a new random key / xi (so the Matrix-A rho tag misses: Cold-A, cache_hit == 0 asserted),
random message 0..1024 B (70 % <= 64 B) and ctx 0..32 B, deterministic Sign; every result is checked against
mldsa-native (KeyGen pk+sk bit-exact, Sign bit-exact, Verify valid). Context 0 only.

Usage (under the board lock): python3 host/bench_e2e.py --build numctx1|numctx2 [--jobs 100]
"""
from __future__ import annotations

import argparse
import gzip
import json
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from host import board_perf_common as c  # noqa: E402
from host.board_perf_common import d, ref  # noqa: E402
from ops.toolchain_manifest import manifest  # noqa: E402


def ns() -> int:
    return time.perf_counter_ns()


def run_level(drv: d.McsaBoardDriver, lvl: int, n: int, rng: random.Random) -> Dict[str, List[Dict[str, Any]]]:
    p = c.params(lvl)
    im = c.ext()
    cl = drv.client
    rows: Dict[str, List[Dict[str, Any]]] = {"keygen": [], "sign": [], "verify": []}
    for i in range(n):
        # ---------------- KeyGen ----------------
        xi = rng.randbytes(32)
        exp_pk, exp_sk = im.keygen(lvl, xi)
        t0 = ns()
        drv.host_write_bytes(d.BANK_META, d.META_XI_POLY, xi)
        t1 = ns()
        cl.batch_ops(c.start_ops("keygen", lvl, False))
        st = c.wait_status(cl)
        t2 = ns()
        hpm = c.read_hpm_fast(cl)
        pk, sk = drv.pack_pk(p), drv.pack_sk(p)
        t3 = ns()
        rows["keygen"].append({"i": i, "upload_ns": t1 - t0, "core_wall_ns": t2 - t1, "readback_ns": t3 - t2,
                               "e2e_ns": t3 - t0, "cyc": int(hpm["total_cyc"]), "cache_hit": int(st.cache_hit),
                               "ok": pk == exp_pk and sk == exp_sk, "up_bytes": 32, "rd_bytes": len(pk) + len(sk)})
        # ---------------- Sign (new key) ----------------
        pk_s, sk_s = im.keygen(lvl, rng.randbytes(32))
        msg, ctx = c.rand_msg_ctx(rng)
        exp_sig = im.sign(lvl, sk_s, msg, ctx)
        t0 = ns()
        assert drv.unpack_sk(sk_s, p, strict=1)
        cl.batch_ops(c.mu_ops(ctx + msg, 0, len(ctx)))
        c.wait_mu_done(cl)
        t1 = ns()
        cl.batch_ops(c.start_ops("sign", lvl, False))
        st = c.wait_status(cl)
        t2 = ns()
        hpm = c.read_hpm_fast(cl)
        sig = c.read_sig(drv, p)
        t3 = ns()
        rows["sign"].append({"i": i, "upload_ns": t1 - t0, "core_wall_ns": t2 - t1, "readback_ns": t3 - t2,
                             "e2e_ns": t3 - t0, "cyc": int(hpm["total_cyc"]), "cache_hit": int(st.cache_hit),
                             "attempts": st.final_kappa // p.l + 1, "ok": sig == exp_sig, "mlen": len(msg),
                             "clen": len(ctx), "up_bytes": len(sk_s) + len(ctx) + len(msg), "rd_bytes": len(sig)})
        # ---------------- Verify (new key) ----------------
        pk_v, sk_v = im.keygen(lvl, rng.randbytes(32))
        msg, ctx = c.rand_msg_ctx(rng)
        sig_v = im.sign(lvl, sk_v, msg, ctx)
        t0 = ns()
        ok_dec = drv.unpack_pk_and_sig_for_verify(pk_v, sig_v, p, compute_tr=True)
        cl.batch_ops(c.mu_ops(ctx + msg, 0, len(ctx)))
        c.wait_mu_done(cl)
        t1 = ns()
        cl.batch_ops(c.start_ops("verify", lvl, False))
        st = c.wait_status(cl)
        t2 = ns()
        hpm = c.read_hpm_fast(cl)
        t3 = ns()
        rows["verify"].append({"i": i, "upload_ns": t1 - t0, "core_wall_ns": t2 - t1, "readback_ns": t3 - t2,
                               "e2e_ns": t3 - t0, "cyc": int(hpm["total_cyc"]), "cache_hit": int(st.cache_hit),
                               "ok": bool(ok_dec and st.verify_valid), "mlen": len(msg), "clen": len(ctx),
                               "up_bytes": len(pk_v) + len(sig_v) + len(ctx) + len(msg), "rd_bytes": 4})
    return rows


def table_row(rs: List[Dict[str, Any]]) -> Dict[str, Any]:
    us = lambda k: c.summary([r[k] / 1e3 for r in rs])  # noqa: E731
    cyc = c.summary([r["cyc"] for r in rs])
    e2e = us("e2e_ns")
    return {"jobs": len(rs), "correct": sum(1 for r in rs if r["ok"]),
            "cold_a_jobs": sum(1 for r in rs if r["cache_hit"] == 0),
            "e2e_us": e2e, "upload_us": us("upload_ns"), "core_wall_us": us("core_wall_ns"),
            "readback_us": us("readback_ns"),
            "core_hpm_cyc": cyc, "core_hpm_us": {k: (v / d.CLK_FREQ_MHZ if k != "n" else v) for k, v in cyc.items()},
            "core_share_of_e2e_pct": 100.0 * (cyc["mean"] / d.CLK_FREQ_MHZ) / e2e["mean"],
            "mean_up_bytes": sum(r["up_bytes"] for r in rs) / len(rs),
            "mean_rd_bytes": sum(r["rd_bytes"] for r in rs) / len(rs)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--build", required=True, choices=sorted(c.BITSTREAMS))
    ap.add_argument("--bitstream", default=None)
    ap.add_argument("--port", default=None)
    ap.add_argument("--levels", default="44,65,87")
    ap.add_argument("--jobs", type=int, default=100)
    ap.add_argument("--seed", default="v1")
    a = ap.parse_args()
    bit = Path(a.bitstream) if a.bitstream else c.BITSTREAMS[a.build]
    c.extref_selfcheck()
    ser, cl, drv, num_ctx, port = c.open_board(a.port)
    if num_ctx != c.BUILD_NUM_CTX[a.build]:
        raise SystemExit(f"board NUM_CTX={num_ctx} != build {a.build}")
    rng = random.Random(f"board_perf|e2e|{a.seed}|{a.build}")
    t_all = time.monotonic()
    raw: Dict[str, Any] = {}
    try:
        for lvl in [int(x) for x in a.levels.split(",")]:
            t = time.monotonic()
            raw[c.params(lvl).name] = run_level(drv, lvl, a.jobs, rng)
            print(f"[e2e] ML-DSA-{lvl}: {a.jobs} x 3 ops in {time.monotonic() - t:.0f}s", flush=True)
    finally:
        ser.close()
    table: Dict[str, Any] = {}
    bad = 0
    for name, ops in raw.items():
        table[name] = {}
        for op, rs in ops.items():
            row = table_row(rs)
            table[name][op] = row
            bad += row["jobs"] - row["correct"] + row["jobs"] - row["cold_a_jobs"]
            print(f"  {name} {op:6s}: E2E {row['e2e_us']['mean']:9.0f} us = upload {row['upload_us']['mean']:8.0f} + "
                  f"core(wall) {row['core_wall_us']['mean']:6.0f} + readback {row['readback_us']['mean']:7.0f} | "
                  f"CORE HPM {row['core_hpm_us']['mean']:7.1f} us ({row['core_share_of_e2e_pct']:.2f}% of E2E) "
                  f"ok {row['correct']}/{row['jobs']} cold {row['cold_a_jobs']}/{row['jobs']}")
    out = {"workstream": "board_perf", "claim": "C5 (E2E part)", "build": a.build, "num_ctx": num_ctx,
           "clk_mhz": d.CLK_FREQ_MHZ, "uart_baud": 3_000_000, "context": 0,
           "boundary": "E2E: host perf_counter_ns from the first UART byte of the job to the last result byte; "
                       "core_wall = START write -> STATUS done seen by the host; CORE = HPM total_cyc / 150 MHz",
           "phases": {"keygen": "upload xi | job | readback HPM + pk + sk",
                      "sign": "upload sk (strict unpack) + ctx||msg into Mu-Gen | job | readback HPM + signature",
                      "verify": "upload pk + HASH_TR + c_tilde/z + HINT_UNPACK + ctx||msg into Mu-Gen | job | HPM"},
           "note": "core_wall has a ~2 ms floor: the START batch ACK and each STATUS poll are full USB round trips "
                   "(~1 ms each, FTDI latency); the CORE time is the HPM column",
           "cache": "Cold-A: a new random key per job (rho tag miss); cache_hit == 0 asserted",
           "jobs_per_level_per_op": a.jobs, "elapsed_s": time.monotonic() - t_all, "table": table,
           "status": "PASS" if bad == 0 and a.jobs >= 100 else ("FAIL" if bad else "PARTIAL"),
           "manifest": manifest(bitstream=str(bit), build_tag=a.build.upper())}
    path = c.RESULTS / f"e2e_{a.build}.json"
    path.write_text(json.dumps(out, indent=1) + "\n")
    with gzip.open(c.RESULTS / f"e2e_{a.build}.jsonl.gz", "wt") as f:
        for name, ops in raw.items():
            for op, rs in ops.items():
                for r in rs:
                    f.write(json.dumps({"param": name, "op": op, **r}) + "\n")
    print(f"[e2e] wrote {path} status={out['status']}")
    return 0 if out["status"] != "FAIL" else 1


if __name__ == "__main__":
    sys.exit(main())
