#!/usr/bin/env python3
"""Measurement-boundary audit (eval_plan.md claim C5) -> docs/validation/results/compare/boundaries.json.

Every latency / throughput number the project currently reports is listed with the eval_plan section 2
boundary label (CORE, CORE+MUGEN, E2E, BURST) and with what lies inside / outside the counted window.
The facts below come from reading the code (file:line references in "evidence"); the numbers are
pulled from the bench JSON files, not retyped.  host/compare_report.py renders the JSON into
docs/validation/measurement_boundaries.md.

Usage: python3 host/compare_boundaries.py [--out docs/validation/results/compare/boundaries.json]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from ops.toolchain_manifest import manifest  # noqa: E402

BITS = {
    "NUM_CTX1": REPO / "vivado/output/mcsa_lite_v2_nexys_a7_100t_numctx1.bit",
    "NUM_CTX2": REPO / "vivado/output/mcsa_lite_v2_nexys_a7_100t.bit",
}

# --------------------------------------------------------------------------------------------
# The HPM instrument (applies to every CORE / BURST number)
# --------------------------------------------------------------------------------------------
INSTRUMENT = {
    "counter": "HPM_TOTAL_CYC (64-bit, CSR 0x020/0x024), clk_sys = 150 MHz",
    "increments_when": "hpm_active = sys_busy = (burst_gen.state != BG_IDLE)",
    "starts": ("cycle after the host's CTRL.START write is decoded (start_job_pulse registered in "
               "mcsa_csr_hpm, burst_gen moves BG_IDLE -> BG_DISPATCH); all job inputs are already in on-chip BRAM"),
    "stops": ("cycle in which core_job_done (ctx_sequencer state ST_DONE) is seen in BG_WAIT_DONE; "
              "for Mode-2 bursts, when the N-th job's done is seen"),
    "handshake_overhead": ("+1 dispatch cycle per job (BG_DISPATCH until job_ready = ST_IDLE) and the "
                           "BG_WAIT_DONE -> BG_DISPATCH turnaround between burst jobs; demo_cli asserts burst "
                           "total within 4 cycles/job of N x Mode-1 job (MODE2_DET_TOL_CYC_PER_JOB)"),
    "cleared_by": "separate CTRL.HPM_CLR write before JOB_CFG and START (UartAxiClient.run_single_job / run_burst)",
    "not_counted": ("anything the host drives while burst_gen is idle: packer unpack/pack, host BRAM writes and "
                    "reads, HASH_TR / HINT_UNPACK commands on the host MMIO ports, and Mu-Gen streaming "
                    "(Mu-Gen does not raise sys_busy, so CORE+MUGEN is not measurable with the HPM without an "
                    "RTL change)"),
    "evidence": [
        "rtl/top/mcsa_nexys_top.sv:~315 .hpm_active(sys_busy[gb])",
        "rtl/top/mcsa_csr_hpm.sv:214-232 (if (hpm_active) hpm_total_cyc <= hpm_total_cyc + 1)",
        "rtl/top/burst_gen.sv (assign sys_busy = (state != BG_IDLE); BG_IDLE/BG_DISPATCH/BG_WAIT_DONE)",
        "rtl/core/ctx_sequencer.sv:619-620 (job_ready = ST_IDLE, job_done = ST_DONE)",
        "host/demo_cli.py:301-339 (run_single_job / run_burst: clear_hpm -> JOB_CFG -> START -> wait_done -> read_hpm)",
    ],
}

# What each core job does inside the counted window (from rtl/core/ctx_sequencer.sv state machine + header)
OP_SCOPE = {
    "keygen": {
        "inside": ["SeedExpand H(xi||k||l) (ST_KG_SEED_EXPAND)", "rho tag check + ExpandA (Cold-A only)",
                   "RejBoundedPoly s1,s2", "NTT(s1), A*s1^, INTT", "+s2, Power2Round -> t1,t0",
                   "tr = H(pk) on Keccak-1 (ST_KG_HASH_TR, inside the job)"],
        "outside": ["upload of xi (host BRAM write)", "pk / sk encoding and readback (host-driven packer after the job)"],
    },
    "sign": {
        "inside": ["rho'' = H(K||rnd||mu) (K1_OP_RHO_PP in ST_SG_PREP)", "rho tag check + ExpandA (Cold-A only)",
                   "per-job NTT(s1)/NTT(s2) key-cache track", "every rejection attempt: ExpandMask, NTT(y), A*y, INTT, "
                   "HighBits/w1Encode, c_tilde = H(mu||w1), SampleInBall, z, r0/ct0 checks, NTT(t0)*c, MakeHint, "
                   "hint weight check (2-stage speculative overlap)", "hint packet into the aux output FIFO"],
        "outside": ["sk decoding: rho, K, tr written to BANK_META and s1/s2/t0 unpacked by the host-driven packer "
                    "(McsaBoardDriver.unpack_sk) before START",
                    "mu = H(tr || M') : streamed through on-chip Mu-Gen (stream_mu_gen, ext_mu_mode=0) before START; "
                    "the job runs with ext_mu=1",
                    "signature encoding: c_tilde readback, z bit-packing by the packer, hint FIFO drain (pack_sig)"],
    },
    "verify": {
        "inside": ["||z||inf check (ST_VF_NORM_Z)", "rho tag check + ExpandA (Cold-A only)", "SampleInBall(c)",
                   "NTT(z), NTT(t1), NTT(c), A*z^ - c^*t1^*2^13, INTT", "UseHint, w1Encode, c_tilde' = H(mu||w1'), compare"],
        "outside": ["pk decoding (rho write + packer t1 unpack) and sig decoding (c_tilde write, packer z unpack, "
                    "HINT_UNPACK on the host aux port)",
                    "tr = H(pk): HASH_TR issued by the host on the Keccak-1 MMIO port before START "
                    "(unpack_pk_and_sig_for_verify(compute_tr=True))",
                    "mu = H(tr || M'): Mu-Gen streaming before START (ext_mu=1 job)", "verify_valid status readback"],
    },
}


def _round(x, n=1):
    return None if x is None else round(float(x), n)


def rows_from_bench(build: str, js: dict) -> list:
    f = float(js["clk_mhz"])
    out = []
    for lvl, r in js["levels"].items():
        for op in ("keygen", "sign", "verify"):
            for state in ("cold", "warm"):
                if op == "sign":
                    cyc = r["sign"][f"{state}_model_cyc"]
                    stat = (f"model: least-squares base + per_attempt x attempts over n={len(r['sign']['vectors'])} "
                            f"deterministic ACVP vectors, evaluated at FIPS 204 E[attempts] = {r['sign']['expected_attempts']}"
                            " (not a measured mean)")
                    n = len(r["sign"]["vectors"])
                else:
                    cyc = r[op][f"{state}_cyc"]
                    stat = f"single measured job (ACVP tcId {r[op]['tcId']}); fixed-latency op"
                    n = 1
                out.append({
                    "source": "README.md + docs/bench/results.md (host/bench_cold_warm.py -> docs/bench/cold_warm_"
                              f"{build.lower().replace('_', '')}.json)",
                    "build": build, "level": lvl, "op": op,
                    "cache": "Cold-A" if state == "cold" else "Warm-A",
                    "cycles": _round(cyc, 0), "us": _round(cyc / f, 2), "clk_mhz": f,
                    "boundary": "CORE", "statistic": stat, "n": n,
                    "inside": OP_SCOPE[op]["inside"] if state == "cold" else
                    [s for s in OP_SCOPE[op]["inside"] if not s.startswith("rho tag")] + ["rho tag check (hit: ExpandA skipped)"],
                    "outside": OP_SCOPE[op]["outside"],
                })
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=str(REPO / "docs/validation/results/compare/boundaries.json"))
    a = ap.parse_args()

    rows = []
    for build, fn in (("NUM_CTX1", "cold_warm_numctx1.json"), ("NUM_CTX2", "cold_warm_numctx2.json")):
        rows += rows_from_bench(build, json.loads((REPO / "docs/bench" / fn).read_text()))

    other = [
        {"source": "host/bench_cold_warm.py field host_prep_s (in docs/bench/cold_warm_*.json)",
         "what": "Sign: sk unpack + Mu-Gen streaming; Verify: pk/sig unpack + HASH_TR + HINT_UNPACK + Mu-Gen, wall time",
         "boundary": "none (partial host time)",
         "note": ("time.monotonic() around host preparation only; excludes START, the job, and signature readback. "
                  "It is NOT E2E and is not reported as a latency.")},
        {"source": "host/demo_cli.py --live-board Mode-2 (run_mode2_bursts): mean_job_us, mean_job_cyc, ops_per_sec",
         "what": "10,000 back-to-back ML-DSA-65 Sign (one fixed ACVP vector, 5 attempts, kappa = 20) and 10,000 Verify jobs",
         "boundary": "BURST",
         "note": ("HPM total over N jobs / N; Warm-A (Mode-1 reference runs precede the burst, cache_hit asserted); "
                  "ext_mu=1 with mu loaded once (stream_mu_gen ext_mu_mode=1, no hashing); includes the per-job "
                  "dispatch turnaround (<= 4 cyc/job checked); ops/s = N x f / total_cyc.  Same inputs every job, so "
                  "this is a throughput figure for one 5-attempt Sign, not a latency distribution.")},
        {"source": "README.md 'Sprint 1 baseline (ML-DSA-65, Warm-A) Sign 482.9 us, Verify 76.3 us'",
         "what": "historic Sprint-1 RTL",
         "boundary": "BURST (Verify measured) / BURST-derived extrapolation (Sign)",
         "note": ("docs/sprint_1_showcase_report.md: Mode-2 10k burst, Warm-A, ext_mu=1: Sign 361.19 us/job on a 3-attempt "
                  "vector (tcId 31), Verify 76.28 us/job.  482.85 us is the action-plan extrapolation of the 3-attempt "
                  "burst to 5.10 attempts (docs/mcsa_lite_v2_0_ranked_nexys_a7_100t_action_plan.md Rank 2.1), not a "
                  "measurement.  Superseded RTL; Sprint-1 Verify ran without a matching pk/sig.")},
        {"source": "docs/sprint_1_showcase_report.md Mode-1 table (KeyGen 91.05/156.05/252.98 us, SigGen single vectors)",
         "what": "historic Sprint-1 RTL, single ACVP vectors",
         "boundary": "CORE",
         "note": "Superseded RTL; Sign rows are single vectors with kappa 8/10/84 (not averages)."},
        {"source": "README.md architecture bullets (~129 cyc/poly NTT 2-slot, ~65 cyc/poly aux, 32 cyc/poly PWM)",
         "what": "engine throughput rates",
         "boundary": "engine-level (not a job latency)",
         "note": "Per-polynomial issue rates of one engine in simulation; not comparable to any job latency."},
        {"source": "docs/s2_12_numctx2_timing_rca.md (Mode-2 Sign 199.33 us/job, Verify 26.81 us, KeyGen-65 78.81 us)",
         "what": "S2_12 silicon check, NUM_CTX=2",
         "boundary": "BURST (Sign/Verify), CORE (KeyGen)",
         "note": "Pre-hint-FIFO-fix bitstream; superseded by docs/bench/results.md."},
        {"source": "tb/integration t13 soak latency report (make gate_t13_soak)",
         "what": "simulated core latencies of 1,000 random jobs",
         "boundary": "CORE (simulation)",
         "note": "Cycles from the cocotb driver's job_valid/job_done on mcsa_core; not quoted in README."},
    ]
    e2e_def = {
        "boundary": "E2E",
        "starts": "first UART byte of the job's host flow (key / pk+sig upload, Mu-Gen stream, JOB_CFG, START)",
        "ends": "last result byte read by the host (pk+sk / signature / verify status)",
        "instrument": "host time.perf_counter_ns(), 3 Mbps UART (UartAxiClient, ~13 bytes per 32-bit register write)",
        "status": "measured by host/compare_e2e.py -> docs/validation/results/compare/e2e_numctx1.json (if present)",
    }
    res = {
        "schema": "mcsa.compare.boundaries/1",
        "eval_plan_section": "2",
        "instrument": INSTRUMENT,
        "op_scope": OP_SCOPE,
        "core_rows": rows,
        "other_numbers": other,
        "e2e_definition": e2e_def,
        "core_mugen_note": ("No currently reported number uses CORE+MUGEN: Mu-Gen runs before START while burst_gen "
                            "is idle, so the HPM does not count it. Every Sign/Verify CORE number therefore excludes "
                            "mu = H(tr||M') (and Verify excludes tr = H(pk))."),
        "bench_json_manifest_caveat": ("docs/bench/cold_warm_numctx{1,2}.json predate the toolchain manifest (no "
                                       "embedded manifest); the bitstream hashes below are of the files in "
                                       "vivado/output/ now, assumed to be the benched ones (commit e89f3b1 rebuilt them)."),
        "manifest": manifest(),
        "bitstreams": {k: {"path": str(v.relative_to(REPO)),
                           "sha256": manifest(bitstream=str(v))["bitstream_sha256"]} for k, v in BITS.items()},
    }
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=2) + "\n")
    print(f"[compare] wrote {out} ({len(rows)} CORE rows, {len(other)} other numbers)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
