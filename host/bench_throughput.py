#!/usr/bin/env python3
"""On-board sustained throughput, NUM_CTX=1 and NUM_CTX=2 (eval_plan.md claim C7, workstream board_perf).

What the on-chip burst generator (rtl/top/burst_gen.sv, Mode 2) can express: one context replays the
*identical* job (same JOB_CFG, same on-chip inputs) N times back to back at line rate; BURST_DONE_CNT and
BURST_VALID_CNT count completions / verify_valid; the context's HPM total_cyc spans the whole burst.
Consequences, and how each workload is measured here:

  BURST boundary (ops/s = jobs x 150 MHz / HPM cycles; for several contexts the makespan is
  max(total_cyc) + START-frame skew):
    * KeyGen stream     : burst of one xi -> every job after the first is Warm-A (same rho). Labelled Warm-A.
    * Verify stream     : burst of one (pk, msg, sig) -> Warm-A. BURST_VALID_CNT == N required.
    * Sign stream       : a burst repeats one message, so all its jobs have the same attempts count. The
                          stream is therefore R rounds x n jobs, a fresh random message per round
                          (attempts distribution sampled over the rounds); the last signature of every
                          round is checked bit-exact against mldsa-native.
    * 70/30 mix         : the burst generator runs one op type per context. NUM_CTX=1: Sign and Verify burst
                          segments in a 3:7 job ratio, back to back (sum of HPM cycles). NUM_CTX=2:
                          (a) "dedicated": ctx0 Sign burst, ctx1 Verify burst, 3:7 jobs, fired together;
                          (b) "symmetric": both contexts Sign the same message, then both Verify.
  NUM_CTX=2 runs every single-op stream on both contexts at once (same inputs on both) and on ctx0 alone.

  HOST-DRIVEN back-to-back jobs (workloads the burst generator cannot express: a new input per job). Both
  the CORE-cycle-derived rate (jobs x 150 MHz / sum of per-job HPM cycles) and the wall-clock rate (jobs /
  perf_counter_ns window, UART upload + readback included) are reported, labelled:
    * KeyGen Cold-A (new xi per job, pk+sk read back), Sign Warm-A (fixed key, new message per job, sig read
      back), Verify Warm-A (fixed pk, new message + sig per job), Verify Cold-A (new pk per job), and a
      70/30 Verify/Sign mix in random order.

Usage (under the board lock, bitstream flashed): python3 host/bench_throughput.py --build numctx1|numctx2
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from host import board_perf_common as c  # noqa: E402
from host.board_perf_common import d, ref  # noqa: E402
from ops.toolchain_manifest import manifest  # noqa: E402

SKEW_CYC_PER_CTX = int(9 * 10 / 3_000_000 * c.CLK_HZ)   # one 9-byte START frame at 3 Mbps


def xi_for(tag: str) -> bytes:
    return hashlib.sha256(f"board_perf|throughput|{tag}".encode()).digest()


def arm(cl: d.UartAxiClient, op: str, lvl: int, count: int) -> None:
    cl.clear_hpm()
    cl.write_csr(d.CSR_JOB_CFG, d.pack_job_cfg(op, lvl, ext_mu=True))
    cl.write_csr(d.CSR_BURST_CNT, count)


def fire_and_wait(cls: Sequence[d.UartAxiClient], timeout_s: float = 300.0) -> Tuple[List[d.StatusReg], List[Dict[str, Any]], int]:
    d._fire_bursts(list(cls))
    sts, both_busy = d._wait_all_done(list(cls), timeout_s)
    return sts, [d._burst_counts(cl) for cl in cls], both_busy


def check_sign_burst(drv: d.McsaBoardDriver, st: d.StatusReg, res: Dict[str, Any], count: int,
                     vec: Dict[str, Any], label: str) -> None:
    """Like demo_cli._check_sign_burst, but the HINT_PACK FIFO may hold only job #1's packet (NUM_CTX=1
    build): >= 1 packet required, the first two compared when present; c_tilde/z are the last job's."""
    p = vec["params"]
    assert res["burst_done_cnt"] == count, f"{label}: Sign burst done {res['burst_done_cnt']} != {count}"
    assert res["burst_valid_cnt"] == 0, f"{label}: Sign burst counted verify_valid"
    assert st.final_kappa == vec["final_kappa"], f"{label}: final kappa {st.final_kappa} != {vec['final_kappa']}"
    assert st.cache_hit, f"{label}: Sign burst expected Warm-A"
    beats = drv.drain_hint_fifo()
    hw = c.hint_words(p)
    assert len(beats) >= hw, f"{label}: hint FIFO holds {len(beats)} beats, need {hw}"
    if len(beats) >= 2 * hw:
        assert beats[:hw] == beats[hw:2 * hw], f"{label}: burst jobs #1/#2 hints differ"
    drv.last_hint_beats = beats[:hw]
    assert drv.pack_sig(p) == vec["sig"], f"{label}: Sign burst signature mismatch vs mldsa-native"


def makespan(res: Sequence[Dict[str, Any]]) -> int:
    return max(int(r["total_cyc"]) for r in res) + SKEW_CYC_PER_CTX * (len(res) - 1)


def rate(jobs: int, cyc: int) -> float:
    return jobs * c.CLK_HZ / cyc if cyc else 0.0


class Ctx:
    """One context's driver + the key material loaded on it."""

    def __init__(self, drv: d.McsaBoardDriver, ctx: int) -> None:
        self.drv, self.ctx, self.cl = drv, ctx, drv.client


class Bench:
    def __init__(self, cl0: d.UartAxiClient, num_ctx: int, a) -> None:
        self.a = a
        self.ext = c.ext()
        self.ctxs = [Ctx(c.ctx_driver(cl0, i) if i else d.McsaBoardDriver(cl0), i) for i in range(num_ctx)]
        self.rng = random.Random(f"board_perf|throughput|{a.seed}")

    # ------------------------------------------------------------------ loaders
    def load_sign(self, cx: Ctx, lvl: int, sk: bytes, msg: bytes, ctx: bytes, upload_sk: bool = True
                  ) -> Dict[str, Any]:
        """sk + mu on cx, one Mode-1 reference Sign checked bit-exact. Returns the burst check vector."""
        p = c.params(lvl)
        if upload_sk:
            assert cx.drv.unpack_sk(sk, p, strict=1), "sk unpack"
        cx.drv.stream_mu_gen(ctx + msg, ext_mu_mode=0, ctx_len=len(ctx))
        st, hpm = cx.drv.run_job("sign", lvl, hedged=False, ext_mu=True)
        sig = cx.drv.pack_sig(p)
        exp = self.ext.sign(lvl, sk, msg, ctx)
        assert sig == exp, f"ctx{cx.ctx} ML-DSA-{lvl} Mode-1 reference Sign mismatch vs mldsa-native"
        return {"params": p, "final_kappa": st.final_kappa, "sig": exp, "ref_cyc": int(hpm["total_cyc"]),
                "attempts": st.final_kappa // p.l + 1, "cache_hit": int(st.cache_hit)}

    def load_verify(self, cx: Ctx, lvl: int, pk: bytes, sig: bytes, msg: bytes, ctx: bytes) -> int:
        p = c.params(lvl)
        d._prep_verify_ctx(cx.drv, {"params": p, "pk": pk, "sig": sig, "msg": msg, "ctx": ctx}, f"ctx{cx.ctx}")
        st, hpm = cx.drv.run_job("verify", lvl, hedged=False, ext_mu=True)
        assert st.verify_valid, f"ctx{cx.ctx} ML-DSA-{lvl} Mode-1 reference Verify invalid"
        return int(hpm["total_cyc"])

    def load_keygen(self, cx: Ctx, lvl: int, xi: bytes) -> int:
        p = c.params(lvl)
        cx.drv.host_write_bytes(d.BANK_META, d.META_XI_POLY, xi)
        st, hpm = cx.drv.run_job("keygen", lvl)
        pk, sk = self.ext.keygen(lvl, xi)
        assert cx.drv.pack_pk(p) == pk and cx.drv.pack_sk(p) == sk, f"ctx{cx.ctx} KeyGen mismatch"
        return int(hpm["total_cyc"])

    # ------------------------------------------------------------------ BURST streams
    def keygen_stream(self, lvl: int, ctxs: List[Ctx], n: int) -> Dict[str, Any]:
        p = c.params(lvl)
        xi = xi_for(f"kg{lvl}")
        pk, _ = self.ext.keygen(lvl, xi)
        for cx in ctxs:
            self.load_keygen(cx, lvl, xi)
            arm(cx.cl, "keygen", lvl, n)
        sts, res, both = fire_and_wait([cx.cl for cx in ctxs])
        for cx, st, r in zip(ctxs, sts, res):
            assert r["burst_done_cnt"] == n and st.cache_hit, f"KeyGen burst ctx{cx.ctx}: {r} {st}"
            assert cx.drv.pack_pk(p) == pk, f"KeyGen burst ctx{cx.ctx} final pk mismatch"
        ms = makespan(res)
        return {"boundary": "BURST", "cache": "Warm-A (same xi -> same rho after job 1)", "contexts": len(ctxs),
                "jobs": n * len(ctxs), "makespan_cyc": ms, "window_s": ms / c.CLK_HZ, "ops_per_s": rate(n * len(ctxs), ms),
                "per_ctx_cyc": [int(r["total_cyc"]) for r in res], "both_busy_polls": both, "pk_bit_exact": True}

    def verify_stream(self, lvl: int, ctxs: List[Ctx], n: int) -> Dict[str, Any]:
        pk, sk = self.ext.keygen(lvl, xi_for(f"v{lvl}"))
        msg, ctx = b"board_perf verify stream", b""
        sig = self.ext.sign(lvl, sk, msg, ctx)
        refs = []
        for cx in ctxs:
            refs.append(self.load_verify(cx, lvl, pk, sig, msg, ctx))
            arm(cx.cl, "verify", lvl, n)
        sts, res, both = fire_and_wait([cx.cl for cx in ctxs])
        for cx, st, r in zip(ctxs, sts, res):
            assert r["burst_done_cnt"] == n and r["burst_valid_cnt"] == n, f"Verify burst ctx{cx.ctx}: {r}"
            assert st.cache_hit
        ms = makespan(res)
        return {"boundary": "BURST", "cache": "Warm-A", "contexts": len(ctxs), "jobs": n * len(ctxs),
                "valid": sum(int(r["burst_valid_cnt"]) for r in res), "makespan_cyc": ms, "window_s": ms / c.CLK_HZ,
                "ops_per_s": rate(n * len(ctxs), ms), "solo_ref_cyc": refs,
                "per_ctx_cyc": [int(r["total_cyc"]) for r in res], "both_busy_polls": both}

    def sign_stream(self, lvl: int, ctxs: List[Ctx], rounds: int, n: int) -> Dict[str, Any]:
        pk, sk = self.ext.keygen(lvl, xi_for(f"s{lvl}"))
        tot_jobs, tot_cyc, rows = 0, 0, []
        for r_i in range(rounds):
            # same messages for ctx0-only / all-ctx streams and for both builds -> same attempts -> clean gain
            msg, ctx = c.rand_msg_ctx(random.Random(f"board_perf|throughput|{self.a.seed}|sign|{lvl}|{r_i}"))
            vecs = [self.load_sign(cx, lvl, sk, msg, ctx, upload_sk=(r_i == 0)) for cx in ctxs]
            for cx in ctxs:
                cx.cl.write_csr(d.MMIO_AUX_OUT_CTRL, 0x2)
                arm(cx.cl, "sign", lvl, n)
            sts, res, both = fire_and_wait([cx.cl for cx in ctxs])
            for cx, st, r, v in zip(ctxs, sts, res, vecs):
                check_sign_burst(cx.drv, st, r, n, v, f"ML-DSA-{lvl} ctx{cx.ctx} round {r_i}")
            ms = makespan(res)
            tot_jobs += n * len(ctxs)
            tot_cyc += ms
            rows.append({"attempts": vecs[0]["attempts"], "solo_ref_cyc": vecs[0]["ref_cyc"], "makespan_cyc": ms,
                         "per_ctx_cyc": [int(x["total_cyc"]) for x in res], "both_busy_polls": both})
        mean_att = sum(r["attempts"] for r in rows) / rounds
        return {"boundary": "BURST", "cache": "Warm-A (fixed key)", "contexts": len(ctxs),
                "rounds": rounds, "jobs_per_ctx_per_round": n, "jobs": tot_jobs, "sum_makespan_cyc": tot_cyc,
                "window_s": tot_cyc / c.CLK_HZ, "ops_per_s": rate(tot_jobs, tot_cyc),
                "round_mean_attempts": mean_att, "expected_attempts": c.EXPECTED_ATTEMPTS[lvl],
                "all_round_sigs_bit_exact": True, "rounds_detail": rows,
                "note": "one random message per round (seeded by level and round, identical for ctx0-only, all-ctx and both builds); rate depends on the sampled attempts (see round_mean_attempts); "
                        "the distribution-weighted rate is 150e6 / mean CORE cycles from sign_dist"}

    # ------------------------------------------------------------------ 70/30 mix (BURST)
    def mix_bursts(self, lvl: int, rounds: int, m: int) -> Dict[str, Any]:
        """Per round: 3m Sign + 7m Verify jobs (Warm-A, same key; Verify of a fresh mldsa-native signature)."""
        pk, sk = self.ext.keygen(lvl, xi_for(f"mix{lvl}"))
        ns, nv = 3 * m, 7 * m
        out: Dict[str, Any] = {"boundary": "BURST", "cache": "Warm-A (fixed key)", "sign_jobs_per_round": ns,
                               "verify_jobs_per_round": nv, "rounds": rounds}
        sched: Dict[str, Dict[str, int]] = {}
        for r_i in range(rounds):
            msg, ctx = c.rand_msg_ctx(random.Random(f"board_perf|throughput|{self.a.seed}|mix|{lvl}|{r_i}"))
            sig = self.ext.sign(lvl, sk, msg, ctx)
            if len(self.ctxs) == 1:
                cx = self.ctxs[0]
                v = self.load_sign(cx, lvl, sk, msg, ctx)
                cx.cl.write_csr(d.MMIO_AUX_OUT_CTRL, 0x2)
                arm(cx.cl, "sign", lvl, ns)
                sts, res, _ = fire_and_wait([cx.cl])
                check_sign_burst(cx.drv, sts[0], res[0], ns, v, f"mix sign r{r_i}")
                cyc_s = int(res[0]["total_cyc"])
                self.load_verify(cx, lvl, pk, sig, msg, ctx)
                arm(cx.cl, "verify", lvl, nv)
                sts, res, _ = fire_and_wait([cx.cl])
                assert res[0]["burst_valid_cnt"] == nv and res[0]["burst_done_cnt"] == nv
                s = sched.setdefault("serial", {"jobs": 0, "cyc": 0})
                s["jobs"] += ns + nv
                s["cyc"] += cyc_s + int(res[0]["total_cyc"])
            else:
                c0, c1 = self.ctxs[0], self.ctxs[1]
                # (a) dedicated: ctx0 signs 3m, ctx1 verifies 7m, fired together
                v0 = self.load_sign(c0, lvl, sk, msg, ctx)
                self.load_verify(c1, lvl, pk, sig, msg, ctx)
                for cx in (c0, c1):
                    cx.cl.write_csr(d.MMIO_AUX_OUT_CTRL, 0x2)
                arm(c0.cl, "sign", lvl, ns)
                arm(c1.cl, "verify", lvl, nv)
                sts, res, _ = fire_and_wait([c0.cl, c1.cl])
                check_sign_burst(c0.drv, sts[0], res[0], ns, v0, f"mix dedicated sign r{r_i}")
                d._check_verify_burst(c1.drv, sts[1], res[1], nv, True, f"mix dedicated verify r{r_i}")
                s = sched.setdefault("dedicated", {"jobs": 0, "cyc": 0})
                s["jobs"] += ns + nv
                s["cyc"] += makespan(res)
                # (b) symmetric: both sign 3m/2, then both verify 7m/2
                vs = [self.load_sign(cx, lvl, sk, msg, ctx) for cx in (c0, c1)]
                for cx in (c0, c1):
                    cx.cl.write_csr(d.MMIO_AUX_OUT_CTRL, 0x2)
                    arm(cx.cl, "sign", lvl, ns // 2)
                sts, res, _ = fire_and_wait([c0.cl, c1.cl])
                for cx, st, r, v in zip((c0, c1), sts, res, vs):
                    check_sign_burst(cx.drv, st, r, ns // 2, v, f"mix symmetric sign r{r_i}")
                ms_s = makespan(res)
                for cx in (c0, c1):
                    self.load_verify(cx, lvl, pk, sig, msg, ctx)
                    arm(cx.cl, "verify", lvl, nv // 2)
                sts, res, _ = fire_and_wait([c0.cl, c1.cl])
                for cx, st, r in zip((c0, c1), sts, res):
                    d._check_verify_burst(cx.drv, st, r, nv // 2, True, f"mix symmetric verify r{r_i}")
                s = sched.setdefault("symmetric", {"jobs": 0, "cyc": 0})
                s["jobs"] += 2 * (ns // 2) + 2 * (nv // 2)
                s["cyc"] += ms_s + makespan(res)
        for k, s in sched.items():
            s["window_s"] = s["cyc"] / c.CLK_HZ
            s["ops_per_s"] = rate(s["jobs"], s["cyc"])
        out["schedules"] = sched
        out["best_schedule"] = max(sched, key=lambda k: sched[k]["ops_per_s"])
        out["ops_per_s"] = sched[out["best_schedule"]]["ops_per_s"]
        return out

    # ------------------------------------------------------------------ HOST-DRIVEN streams (ctx0)
    def host_stream(self, lvl: int, kind: str, n: int) -> Dict[str, Any]:
        p = c.params(lvl)
        cx = self.ctxs[0]
        drv, cl = cx.drv, cx.cl
        pk, sk = self.ext.keygen(lvl, xi_for(f"h{lvl}"))
        if kind in ("sign_warm", "mix_70v_30s"):
            assert drv.unpack_sk(sk, p, strict=1)
        if kind in ("verify_warm", "mix_70v_30s"):
            # pk / tr stay on chip; per job only the signature + message are uploaded
            drv.unpack_pk_and_sig_for_verify(pk, self.ext.sign(lvl, sk, b"x", b""), p, compute_tr=True)
        seq = (["V"] * 7 + ["S"] * 3) * (n // 10) if kind == "mix_70v_30s" else []
        random.Random(f"mix{lvl}").shuffle(seq)
        cyc_sum, hits, ok = 0, [], 0
        pre = []   # inputs generated before the window so host-side crypto is not in it
        for i in range(n):
            msg, ctx = c.rand_msg_ctx(self.rng)
            if kind == "keygen_cold":
                pre.append({"xi": self.rng.randbytes(32)})
            elif kind == "verify_cold":
                pk_i, sk_i = self.ext.keygen(lvl, self.rng.randbytes(32))
                pre.append({"pk": pk_i, "msg": msg, "ctx": ctx, "sig": self.ext.sign(lvl, sk_i, msg, ctx)})
            else:
                pre.append({"msg": msg, "ctx": ctx, "sig": self.ext.sign(lvl, sk, msg, ctx)})
        t0 = time.perf_counter_ns()
        for i, j in enumerate(pre):
            op = kind
            if kind == "mix_70v_30s":
                op = "sign_warm" if seq[i] == "S" else "verify_warm"
            if op == "keygen_cold":
                drv.host_write_bytes(d.BANK_META, d.META_XI_POLY, j["xi"])
                st, hpm = c.run_job_fast(drv, "keygen", lvl)
                got = (drv.pack_pk(p), drv.pack_sk(p))
                good = got == self.ext.keygen(lvl, j["xi"])
            elif op == "sign_warm":
                cl.batch_ops(c.mu_ops(j["ctx"] + j["msg"], 0, len(j["ctx"])))
                c.wait_mu_done(cl)
                st, hpm = c.run_job_fast(drv, "sign", lvl)
                good = c.read_sig(drv, p) == j["sig"]
            else:
                if op == "verify_cold":
                    drv.unpack_pk_and_sig_for_verify(j["pk"], j["sig"], p, compute_tr=True)
                else:
                    off = p.c_tilde_bytes
                    drv.host_write_bytes(d.BANK_META, d.META_CTILDE_POLY, j["sig"][:off])
                    zs = 32 * p.gamma1_bits
                    zm = d.MODE_W18 if p.sec_lvl_code == 0 else d.MODE_W20
                    for k in range(p.l):
                        drv.packer_unpack_poly(j["sig"][off:off + zs], zm, 1, d.BANK_SCRATCH, d.SCR_Z_BASE + k,
                                               p.sec_lvl_code, strict=0)
                        off += zs
                    assert drv.run_hint_unpack(j["sig"][off:], p.sec_lvl_code) == 0
                cl.batch_ops(c.mu_ops(j["ctx"] + j["msg"], 0, len(j["ctx"])))
                c.wait_mu_done(cl)
                st, hpm = c.run_job_fast(drv, "verify", lvl)
                good = st.verify_valid
            cyc_sum += int(hpm["total_cyc"])
            hits.append(int(st.cache_hit))
            ok += bool(good)
        wall = time.perf_counter_ns() - t0
        return {"boundary_core": "CORE (sum of per-job HPM total_cyc)", "boundary_wall": "E2E wall-clock window "
                "(perf_counter_ns; per-job upload + job + result readback over 3 Mbps UART)",
                "kind": kind, "jobs": n, "correct": ok, "cache_hit_jobs": sum(hits),
                "core_cyc_sum": cyc_sum, "core_ops_per_s": rate(n, cyc_sum),
                "wall_s": wall / 1e9, "wall_ops_per_s": n / (wall / 1e9)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--build", required=True, choices=sorted(c.BITSTREAMS))
    ap.add_argument("--bitstream", default=None)
    ap.add_argument("--port", default=None)
    ap.add_argument("--levels", default="44,65,87")
    ap.add_argument("--kg-jobs", type=int, default=2000)
    ap.add_argument("--verify-jobs", type=int, default=5000)
    ap.add_argument("--sign-rounds", type=int, default=60)
    ap.add_argument("--sign-jobs", type=int, default=100)
    ap.add_argument("--mix-rounds", type=int, default=20)
    ap.add_argument("--mix-m", type=int, default=100)
    ap.add_argument("--host-jobs", type=int, default=100)
    ap.add_argument("--seed", default="v1")
    ap.add_argument("--out", default=None)
    ap.add_argument("--gain-only", action="store_true", help="recompute numctx2_gain in throughput_numctx2.json")
    a = ap.parse_args()
    if a.gain_only:
        p2 = c.RESULTS / "throughput_numctx2.json"
        o2 = json.loads(p2.read_text())
        add_gain(o2)
        p2.write_text(json.dumps(o2, indent=1) + "\n")
        print(json.dumps(o2["numctx2_gain"], indent=1))
        return 0
    levels = [int(x) for x in a.levels.split(",")]
    bit = Path(a.bitstream) if a.bitstream else c.BITSTREAMS[a.build]
    c.extref_selfcheck()
    ser, cl0, drv0, num_ctx, port = c.open_board(a.port)
    if num_ctx != c.BUILD_NUM_CTX[a.build]:
        raise SystemExit(f"board NUM_CTX={num_ctx} != build {a.build}")
    out: Dict[str, Any] = {"workstream": "board_perf", "claim": "C7", "build": a.build, "num_ctx": num_ctx,
                           "clk_mhz": d.CLK_FREQ_MHZ, "skew_cyc_per_extra_ctx": SKEW_CYC_PER_CTX,
                           "burst_generator": "rtl/top/burst_gen.sv: one context replays one identical job N times "
                                              "(BURST_CNT); HPM total_cyc spans the burst; no per-job input change",
                           "levels": {}}
    t_all = time.monotonic()
    try:
        b = Bench(cl0, num_ctx, a)
        for lvl in levels:
            name = c.params(lvl).name
            L: Dict[str, Any] = {"burst": {}, "host_driven": {}}
            sets = [("ctx0", b.ctxs[:1])] + ([("all_ctx", b.ctxs)] if num_ctx > 1 else [])
            for tag, cxs in sets:
                t = time.monotonic()
                L["burst"][f"keygen_{tag}"] = b.keygen_stream(lvl, cxs, a.kg_jobs)
                L["burst"][f"verify_{tag}"] = b.verify_stream(lvl, cxs, a.verify_jobs)
                L["burst"][f"sign_{tag}"] = b.sign_stream(lvl, cxs, a.sign_rounds, a.sign_jobs)
                print(f"[throughput] {name} {tag}: KeyGen {L['burst'][f'keygen_{tag}']['ops_per_s']:,.0f} "
                      f"Verify {L['burst'][f'verify_{tag}']['ops_per_s']:,.0f} Sign {L['burst'][f'sign_{tag}']['ops_per_s']:,.0f} "
                      f"ops/s (BURST, Warm-A) [{time.monotonic() - t:.0f}s]", flush=True)
            L["burst"]["mix_70v_30s"] = b.mix_bursts(lvl, a.mix_rounds, a.mix_m)
            print(f"[throughput] {name} mix 70V/30S: {L['burst']['mix_70v_30s']['ops_per_s']:,.0f} ops/s "
                  f"({L['burst']['mix_70v_30s']['best_schedule']})", flush=True)
            for kind in ("keygen_cold", "sign_warm", "verify_warm", "verify_cold", "mix_70v_30s"):
                h = b.host_stream(lvl, kind, a.host_jobs)
                assert h["correct"] == h["jobs"], f"{name} host stream {kind}: {h['correct']}/{h['jobs']} correct"
                L["host_driven"][kind] = h
                print(f"[throughput] {name} host-driven {kind}: CORE {h['core_ops_per_s']:,.0f} ops/s, "
                      f"wall {h['wall_ops_per_s']:,.1f} ops/s, cache_hit {h['cache_hit_jobs']}/{h['jobs']}", flush=True)
            out["levels"][name] = L
    finally:
        ser.close()
    out["elapsed_s"] = time.monotonic() - t_all
    add_gain(out)
    out["status"] = "PASS"
    out["manifest"] = manifest(bitstream=str(bit), build_tag=a.build.upper())
    path = Path(a.out) if a.out else c.RESULTS / f"throughput_{a.build}.json"
    path.write_text(json.dumps(out, indent=1) + "\n")
    print(f"[throughput] wrote {path} ({out['elapsed_s']:.0f}s)")
    if out.get("numctx2_gain"):
        print(json.dumps(out["numctx2_gain"], indent=1))
    return 0


def add_gain(out: Dict[str, Any]) -> None:
    num_ctx = out["num_ctx"]
    # NUM_CTX=2 gain vs the NUM_CTX=1 build (if its result exists) and vs ctx0 alone on this build
    gain: Dict[str, Any] = {}
    if num_ctx > 1:
        other = c.RESULTS / "throughput_numctx1.json"
        o = json.loads(other.read_text()) if other.exists() else None
        for name, L in out["levels"].items():
            g: Dict[str, Any] = {}
            for op in ("keygen", "verify", "sign"):
                agg = L["burst"][f"{op}_all_ctx"]["ops_per_s"]
                g[op] = {"numctx2_all_ctx": agg, "numctx2_ctx0_only": L["burst"][f"{op}_ctx0"]["ops_per_s"],
                         "gain_vs_ctx0_same_build": agg / L["burst"][f"{op}_ctx0"]["ops_per_s"]}
                if o and name in o["levels"]:
                    n1 = o["levels"][name]["burst"][f"{op}_ctx0"]["ops_per_s"]
                    g[op]["numctx1_build"] = n1
                    g[op]["gain_vs_numctx1_build"] = agg / n1
            mx = L["burst"]["mix_70v_30s"]["ops_per_s"]
            g["mix_70v_30s"] = {"numctx2_best": mx, "schedule": L["burst"]["mix_70v_30s"]["best_schedule"]}
            if o and name in o["levels"]:
                n1 = o["levels"][name]["burst"]["mix_70v_30s"]["ops_per_s"]
                g["mix_70v_30s"].update({"numctx1_build": n1, "gain_vs_numctx1_build": mx / n1})
            gain[name] = g
        out["numctx2_gain"] = gain
        out["numctx1_reference"] = ({"path": str(other), "sha256": c.sha256_file(other),
                                     "bitstream_sha256": o["manifest"].get("bitstream_sha256")} if o else None)


if __name__ == "__main__":
    sys.exit(main())
