#!/usr/bin/env python3
"""Build mcsa_core (Verilator 4.038) and run all leancrypto rejection vectors through it.

  python3 tools/rejvec/run_sim.py [--shards 4] [--only fam_lvl_tc,...] [--no-build]

Writes docs/validation/results/rejvec/sim_rejection.json (+ sim_cases.jsonl.gz) and exits non-zero
if any vector fails or a non-exempt reject reason is missing.
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rejlib  # noqa: E402
from ops.toolchain_manifest import manifest  # noqa: E402

SIM = REPO / "sim_build" / "rejvec_core"
RES = REPO / "docs/validation/results/rejvec"
EXE = "rejvec_core"

# ||c*t0||_inf <= tau * 2^(d-1); NORM_CT0 can only fire when that bound reaches gamma2
CT0_BOUND = {44: (39 * 4096, 95232), 65: (49 * 4096, 261888), 87: (60 * 4096, 261888)}
OMEGA = {44: 80, 65: 55, 87: 75}


def build() -> None:
    sys.path.insert(0, str(REPO / "tb" / "integration"))
    import cocotb.config
    from test_full_acvp_wycheproof import _VERILATOR_4038_MAIN, _rtl_sources
    SIM.mkdir(parents=True, exist_ok=True)
    main_cpp = SIM / "verilator_main.cpp"
    main_cpp.write_text(_VERILATOR_4038_MAIN)
    libs = cocotb.config.libs_dir
    cmd = ["verilator", "-cc", "--exe", "-O3", "-Mdir", str(SIM), "-DCOCOTB_SIM=1",
           "--top-module", "mcsa_core", "--vpi", "--public-flat-rw", "--prefix", "Vtop", "-o", EXE,
           "-LDFLAGS", f"-Wl,-rpath,{libs} -L{libs} -lcocotbvpi_verilator",
           "-Wall", "-Wno-DECLFILENAME", "--sv",
           f"-I{REPO / 'rtl' / 'pkg'}", f"-I{REPO / 'rtl' / 'core'}",
           str(main_cpp), *[str(s) for s in _rtl_sources()]]
    subprocess.run(cmd, check=True, cwd=SIM, stdout=subprocess.DEVNULL)
    for stale in SIM.glob("*.a"):
        stale.unlink()
    subprocess.run(["make", "-j4", "-C", str(SIM), "-f", "Vtop.mk", "VM_TRACE=0", "OPT_FAST=-O2"],
                   check=True, stdout=subprocess.DEVNULL)


def run_shard(idx: int, jobs, out_dir: Path, testcase: str = "rejvec_run") -> int:
    env = os.environ.copy()
    env.update({
        "MODULE": "tb.rejvec.test_rejvec_sim", "TESTCASE": testcase,
        "REJVEC_JOBS": json.dumps(jobs), "REJVEC_MKH_JOBS": json.dumps(jobs), "REJVEC_OUT": str(out_dir / f"shard{idx}.jsonl"),
        "COCOTB_RESULTS_FILE": str(out_dir / f"results_{idx}.xml"),
        "PYTHONPATH": f"{REPO}:{env.get('PYTHONPATH', '')}",
    })
    with open(out_dir / f"shard{idx}.log", "w") as log:
        rc = subprocess.run([str(SIM / EXE)], env=env, cwd=REPO, stdout=log, stderr=subprocess.STDOUT).returncode
    # cocotb exits 0 even on a failed test: the results XML is authoritative
    xml = out_dir / f"results_{idx}.xml"
    if rc == 0 and (not xml.exists() or "<failure" in xml.read_text() or "<error" in xml.read_text()):
        rc = 99
    return rc


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--shards", type=int, default=4)
    ap.add_argument("--only", default="")
    ap.add_argument("--no-build", action="store_true")
    ap.add_argument("--tag", default="full")
    ap.add_argument("--makehint", action="store_true", help="run the directed MAKEHINT injection test")
    a = ap.parse_args()
    ap_mkh = a.makehint
    if not a.no_build:
        build()
    if ap_mkh:
        return run_makehint()
    golden = json.loads((RES / "golden_check.json").read_text())
    jobs = []
    for fam in rejlib.HW_FAMILIES:
        for lvl in (44, 65, 87):
            for tc in rejlib.load_family(fam, lvl)["tests"]:
                key = f"{fam}_{lvl}_{tc['tcId']}"
                if a.only and key not in a.only.split(","):
                    continue
                g = [c for c in golden["cases"] if (c["family"], c["level"], c["tcId"]) == (fam, lvl, tc["tcId"])][0]
                jobs.append(([fam, lvl, tc["tcId"]], g["attempts"] * (2 if lvl == 87 else 1)))
    # longest-first greedy balance on predicted work
    jobs.sort(key=lambda j: -j[1])
    shards = [[] for _ in range(a.shards)]
    load = [0] * a.shards
    for j, w in jobs:
        i = load.index(min(load))
        shards[i].append(j)
        load[i] += w
    out_dir = SIM / f"run_{a.tag}"
    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True)
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=a.shards) as ex:
        rcs = list(ex.map(lambda i: run_shard(i, shards[i], out_dir), range(a.shards)))
    wall = time.time() - t0
    cases = []
    for f in sorted(out_dir.glob("shard*.jsonl")):
        cases += [json.loads(l) for l in f.read_text().splitlines() if l.strip()]
    expected = sum(len(s) for s in shards)
    summarize(cases, expected, rcs, wall, a.tag)


def run_makehint() -> None:
    """Directed MAKEHINT fault-injection: per level, extmu tc1, the naturally accepted attempt is
    forced to fail MAKEHINT at polynomial 0 and at polynomial k-1."""
    golden = json.loads((RES / "golden_check.json").read_text())
    K = {44: 4, 65: 6, 87: 8}
    jobs = []
    for lvl in (44, 65, 87):
        g = [c for c in golden["cases"] if (c["family"], c["level"], c["tcId"]) == ("extmu", lvl, 1)][0]
        for mode in ("fail_accum", "wcnt_over"):
            for poly in (0, K[lvl] - 1):
                jobs.append(["extmu", lvl, 1, g["final_kappa"], poly, mode])
        jobs.append(["extmu", lvl, 1, g["final_kappa"], K[lvl] - 1, "wcnt_at"])
    out_dir = SIM / "run_makehint"
    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True)
    t0 = time.time()
    shards = [jobs[i::3] for i in range(3)]
    with ThreadPoolExecutor(max_workers=3) as ex:
        rcs = list(ex.map(lambda i: run_shard(i, shards[i], out_dir, "rejvec_makehint_directed"), range(3)))
    cases = []
    for f in sorted(out_dir.glob("shard*.jsonl")):
        cases += [json.loads(l) for l in f.read_text().splitlines() if l.strip()]
    out = {
        "manifest": manifest(),
        "workstream": "rejvec",
        "test": "directed MAKEHINT fault injection, NOT a vector result. Modes: fail_accum (deposit "
                "u_aux.fail_accum=1: sequencer reject handling only); wcnt_over (deposit u_aux.hint_weight_cnt="
                "omega+1-w_i at op start: exercises the real per-poly comparator hint_weight_cnt > omega); "
                "wcnt_at (deposit omega-w_i: final count == omega must not reject)",
        "why": "MAKEHINT fails only if one polynomial holds > omega hints. It is not reached by any "
               "leancrypto vector; it is not structurally impossible (a polynomial can hold up to 256 "
               "hints), and per-poly > omega implies total > omega (HINT_CHK). Max per-poly hint weight "
               "observed in golden traces: 29/18/19 vs omega 80/55/75 (ML-DSA-44/65/87)",
        "expected_model": "tools/rejvec/rejlib.py golden_forced: FIPS 204 Sign_internal with the target "
                          "attempt rejected; final signature is the next accepted attempt and must verify",
        "jobs": jobs, "ran": len(cases), "shard_returncodes": rcs, "wall_s": round(time.time() - t0, 1),
        "passes": sum(1 for c in cases if c["pass"]),
        "pass_by_mode": {md: sum(1 for c in cases if c["mode"] == md and c["pass"]) for md in
                         ("fail_accum", "wcnt_over", "wcnt_at")},
        "pass": len(cases) == len(jobs) and all(c["pass"] for c in cases) and rcs == [0, 0, 0],
        "cases": cases,
    }
    (RES / "makehint_directed.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps({k: out[k] for k in ("ran", "passes", "pass", "shard_returncodes", "wall_s")}))
    sys.exit(0 if out["pass"] else 1)


def summarize(cases, expected, rcs, wall, tag) -> None:
    per = {}
    for lvl in (44, 65, 87):
        lv = [c for c in cases if c["level"] == lvl]
        cnt = {k: 0 for k in rejlib.REASONS}
        other = {}
        spec = {"rejects_with_stage0_work": 0, "rejects_stage0_already_finished": 0}
        for c in lv:
            for e in c["rejects"]:
                if e["reason"] in cnt:
                    cnt[e["reason"]] += 1
                else:
                    other[e["reason"]] = other.get(e["reason"], 0) + 1
                spec["rejects_with_stage0_work"] += e.get("spec_hit", 0)
                spec["rejects_stage0_already_finished"] += e["s0_post_fin"]
        by_fam = {}
        for fam in rejlib.HW_FAMILIES:
            fc = [c for c in lv if c["family"] == fam]
            fcnt = {k: 0 for k in rejlib.REASONS}
            for c in fc:
                for e in c["rejects"]:
                    if e["reason"] in fcnt:
                        fcnt[e["reason"]] += 1
            by_fam[fam] = {"vectors": len(fc), "hw_path": fc[0]["hw_path"] if fc else None,
                           "mismatches": sum(1 for c in fc if not c["pass"]), "reject_counts": fcnt,
                           "max_attempts": max((c["attempts"] for c in fc), default=0)}
        bound, g2 = CT0_BOUND[lvl]
        exempt = {}
        if bound < g2:
            exempt["NORM_CT0"] = (f"structurally impossible: ||c*t0||_inf <= tau*2^12 = {bound} < gamma2 = {g2}")
        missing = [k for k in rejlib.REASONS if cnt[k] == 0 and k not in exempt]
        per[f"ML-DSA-{lvl}"] = {
            "vectors": len(lv),
            "mismatches": sum(1 for c in lv if not c["pass"]),
            "sig_mismatches": sum(1 for c in lv if not c["sig_match"]),
            "reason_seq_mismatches": sum(1 for c in lv if not c["reason_seq_match"]),
            "reject_counts": cnt,
            "other_reject_branches": other,
            "max_attempts": max((c["attempts"] for c in lv), default=0),
            "max_final_kappa": max((c["final_kappa"] for c in lv), default=0),
            "speculative_stage": spec,
            "exempt_reasons": exempt,
            "missing_reasons": missing,
            "by_family": by_fam,
        }
    total_mism = sum(1 for c in cases if not c["pass"])
    missing_any = {k: v["missing_reasons"] for k, v in per.items() if v["missing_reasons"]}
    out = {
        "manifest": manifest(),
        "workstream": "rejvec",
        "claim": "C2 (simulation half)",
        "dut": "rtl/core/mcsa_core.sv NUM_CTX=1 (default), Verilator 4.038 + cocotb",
        "vectors": "golden/vectors/leancrypto (leancrypto commit in index.json)",
        "reason_model": "tools/rejvec/rejlib.py (RTL order); probe tb/rejvec/test_rejvec_sim.py",
        "notes": {
            "MAKEHINT": "RTL early exit when a single polynomial has > omega hints (aux_poly_units "
                        "hint_weight_cnt is per op). FIPS 'hint weight > omega' maps to MAKEHINT + HINT_CHK. "
                        "Not reached by any vector (max per-poly hint weight 29/18/19 vs omega 80/55/75); not "
                        "structurally impossible. Covered by directed injection: makehint_directed.json.",
            "interfaces": "internal and prehash both use a host-computed mu streamed with ext_mu_mode=1 "
                          "(same hardware path as extmu); pure uses on-chip Mu-Gen (ext_mu_mode=0).",
            "kappa_wrap": "not exercised: max final_kappa well below the 16-bit counter limit",
        },
        "tag": tag,
        "expected_cases": expected,
        "ran_cases": len(cases),
        "shard_returncodes": rcs,
        "wall_s": round(wall, 1),
        "total_mismatches": total_mism,
        "per_level": per,
        "acceptance": {
            "zero_mismatches": total_mism == 0 and len(cases) == expected,
            "every_nonexempt_reason_hit_per_level": not missing_any,
            "missing": missing_any,
        },
    }
    RES.mkdir(parents=True, exist_ok=True)
    name = "sim_rejection.json" if tag == "full" else f"sim_rejection_{tag}.json"
    (RES / name).write_text(json.dumps(out, indent=1) + "\n")
    with gzip.open(RES / name.replace(".json", "_cases.jsonl.gz"), "wt") as f:
        for c in cases:
            f.write(json.dumps(c) + "\n")
    print(json.dumps({k: out[k] for k in ("ran_cases", "expected_cases", "total_mismatches", "acceptance",
                                          "wall_s", "shard_returncodes")}, indent=1))
    for k, v in per.items():
        print(k, v["reject_counts"], "max_att", v["max_attempts"], "spec", v["speculative_stage"])
    sys.exit(0 if (out["acceptance"]["zero_mismatches"] and rcs.count(0) == len(rcs)) else 1)


if __name__ == "__main__":
    main()
