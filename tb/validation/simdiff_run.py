#!/usr/bin/env python3
"""simdiff (eval_plan C4) campaign driver: build, run segments in parallel, aggregate, check.

  python3 tb/validation/simdiff_run.py build                       # sim_build/simdiff_ctx{1,2}
  python3 tb/validation/simdiff_run.py run --campaign full --segments 600 --seg-jobs 300 --workers 13
  python3 tb/validation/simdiff_run.py aggregate --campaign full    # -> summary_full.json
  python3 tb/validation/simdiff_run.py check --campaign quick --min-per-level 50

Segments are the checkpoint unit. Segment i of campaign C uses seed H(C, i); it is "done" only when
results/simdiff/<C>/seg_<kind>_<i>.json exists with njobs_done == njobs_planned (a non-zero exit,
a missing JSON or a stale results.xml never counts). `run` skips done segments, so it resumes.
Every 20th segment (--ctx2-every) is a NUM_CTX=2 segment (~5 % of jobs).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
RES = REPO_ROOT / "docs" / "validation" / "results" / "simdiff"
# SIMDIFF_BUILD_PREFIX lets the quick gate use its own models while a long campaign runs on the default ones
_BP = os.environ.get("SIMDIFF_BUILD_PREFIX", "simdiff")
BUILD = {"ctx1": REPO_ROOT / "sim_build" / f"{_BP}_ctx1", "ctx2": REPO_ROOT / "sim_build" / f"{_BP}_ctx2"}
TESTCASE = {"ctx1": "cocotb_simdiff_ctx1", "ctx2": "cocotb_simdiff_ctx2"}


def build(kind: str, jobs: int = 6) -> Path:
    import cocotb.config
    from tb.integration import test_1000_job_soak as soak

    sb = BUILD[kind]
    sb.mkdir(parents=True, exist_ok=True)
    exe = sb / f"simdiff_{kind}"
    (sb / "verilator_main.cpp").write_text(soak._VERILATOR_4038_MAIN, encoding="utf-8")
    libs = cocotb.config.libs_dir
    cmd = ["verilator", "-cc", "--exe", "-O3", "-Mdir", str(sb), "-DCOCOTB_SIM=1",
           "--top-module", "mcsa_core", *(["-GNUM_CTX=2"] if kind == "ctx2" else []),
           "--vpi", "--public-flat-rw", "--prefix", "Vtop", "-o", exe.name,
           "-LDFLAGS", f"-Wl,-rpath,{libs} -L{libs} -lcocotbvpi_verilator",
           "-Wall", "-Wno-DECLFILENAME", "--sv",
           f"-I{REPO_ROOT / 'rtl' / 'pkg'}", f"-I{REPO_ROOT / 'rtl' / 'core'}",
           str(sb / "verilator_main.cpp"), *[str(s) for s in soak._rtl_sources()]]
    subprocess.run(cmd, check=True, cwd=sb, stdout=subprocess.DEVNULL)
    for stale in sb.glob("*.a"):   # verilated.mk appends to Vtop__ALL.a
        stale.unlink()
    subprocess.run(["make", f"-j{jobs}", "-C", str(sb), "-f", "Vtop.mk", "VM_TRACE=0", "OPT_FAST=-O2"],
                   check=True, stdout=subprocess.DEVNULL)
    assert exe.exists(), exe
    return exe


def seg_seed(campaign: str, i: int) -> int:
    return int.from_bytes(hashlib.sha256(f"mcsa-simdiff|{campaign}|{i}".encode()).digest()[:6], "little")


def seg_kind(i: int, ctx2_every: int) -> str:
    return "ctx2" if ctx2_every and i % ctx2_every == ctx2_every - 1 else "ctx1"


def seg_prefix(campaign: str, kind: str, i: int) -> Path:
    return RES / campaign / f"seg_{kind}_{i:05d}"


def seg_done(prefix: Path) -> bool:
    j = Path(str(prefix) + ".json")
    if not j.exists():
        return False
    try:
        d = json.loads(j.read_text())
    except Exception:  # noqa: BLE001
        return False
    return d.get("njobs_done") == d.get("njobs_planned") or d.get("status") == "aborted_errors"


def run_segment(campaign: str, kind: str, i: int, njobs: int, directed: bool, timeout_s: int) -> Dict[str, Any]:
    prefix = seg_prefix(campaign, kind, i)
    prefix.parent.mkdir(parents=True, exist_ok=True)
    for old in prefix.parent.glob(prefix.name + "*"):
        old.unlink()
    sb = BUILD[kind]
    xml = sb / f"results_{campaign}_{i:05d}.xml"
    xml.unlink(missing_ok=True)
    env = os.environ.copy()
    env.update({"MODULE": "tb.validation.test_simdiff", "TESTCASE": TESTCASE[kind],
                "SIMDIFF_SEED": str(seg_seed(campaign, i)), "SIMDIFF_NJOBS": str(njobs),
                "SIMDIFF_OUT": str(prefix), "SIMDIFF_DIRECTED": "1" if directed else "0",
                "COCOTB_RESULTS_FILE": str(xml), "COCOTB_REDUCED_LOG_FMT": "1",
                "PYTHONPATH": f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}", "OMP_NUM_THREADS": "1"})
    log = Path(str(prefix) + ".log")
    t0 = time.time()
    with open(log, "w") as lf:
        try:
            rc = subprocess.run([str(sb / f"simdiff_{kind}")], env=env, cwd=REPO_ROOT, stdout=lf,
                                stderr=subprocess.STDOUT, timeout=timeout_s).returncode
        except subprocess.TimeoutExpired:
            rc = "timeout"
    res = {"seg": i, "kind": kind, "rc": rc, "wall_s": round(time.time() - t0, 1), "done": seg_done(prefix)}
    xml_ok = False
    if xml.exists():
        root = ET.fromstring(xml.read_text())
        xml_ok = bool(root.findall(".//testcase")) and not (root.findall(".//failure") + root.findall(".//error"))
        xml.unlink()
    res["xml_pass"] = xml_ok
    if res["done"] and xml_ok and rc == 0:
        # keep the log small: only the tail is useful once the segment passed
        lines = log.read_text(errors="replace").splitlines()
        log.write_text("\n".join(lines[-20:]) + "\n")
    else:
        subprocess.run(["gzip", "-f", str(log)])
    return res


def cmd_run(a) -> int:
    for k in (("ctx1", "ctx2") if a.ctx2_every else ("ctx1",)):
        exe = BUILD[k] / f"simdiff_{k}"
        if not exe.exists() or a.rebuild:
            print(f"[simdiff] building {k}", flush=True)
            build(k)
    todo = []
    for i in range(a.segments):
        kind = seg_kind(i, a.ctx2_every)
        if not seg_done(seg_prefix(a.campaign, kind, i)):
            todo.append((kind, i))
    print(f"[simdiff] campaign {a.campaign}: {a.segments} segments x {a.seg_jobs} jobs, {len(todo)} to run, "
          f"{a.workers} workers", flush=True)
    progress = RES / f"progress_{a.campaign}.jsonl"
    stop_file = RES / f"STOP_{a.campaign}"
    n_fail = 0
    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        futs = {}
        it = iter(todo)

        def submit_next() -> bool:
            if stop_file.exists():
                return False
            try:
                kind, i = next(it)
            except StopIteration:
                return False
            nj = a.seg_jobs if kind == "ctx1" else a.ctx2_seg_jobs
            futs[ex.submit(run_segment, a.campaign, kind, i, nj, a.directed, a.seg_timeout)] = (kind, i)
            return True

        for _ in range(a.workers):
            submit_next()
        while futs:
            done = next(as_completed(list(futs)))
            futs.pop(done)
            r = done.result()
            r["t"] = time.strftime("%Y-%m-%dT%H:%M:%S")
            with open(progress, "a") as pf:
                pf.write(json.dumps(r) + "\n")
            if not (r["done"] and r["xml_pass"] and r["rc"] == 0):
                n_fail += 1
                print(f"[simdiff] segment {r} NOT clean", flush=True)
            submit_next()
    print(f"[simdiff] run finished, {n_fail} unclean segments", flush=True)
    return 0 if n_fail == 0 else 1


# ----------------------------------------------------------------------------------------------
def aggregate(campaign: str) -> Dict[str, Any]:
    from ops.toolchain_manifest import manifest
    segs = sorted((RES / campaign).glob("seg_*.json"))
    tot: Dict[str, Counter] = defaultdict(Counter)
    att: Dict[str, Counter] = defaultdict(Counter)
    cyc: Dict[str, List[float]] = defaultdict(lambda: [0, 0.0, None, None])
    chain = hashlib.sha256(f"simdiff|{campaign}".encode())
    mism, errs, wall, incomplete = [], [], 0.0, []
    per_kind = Counter()
    for s in segs:
        d = json.loads(s.read_text())
        if d["njobs_done"] != d["njobs_planned"]:
            incomplete.append(s.name)
        per_kind[d["test"]] += d["njobs_done"]
        wall += d["wall_s"]
        chain.update(f"{s.name}:{d['output_hash_chain']}".encode())
        for k, v in d["counters"].items():
            if k == "msg_len_max":
                tot[k]["max"] = max(tot[k]["max"], v.get("max", 0))
                continue
            tot[k].update(v)
        for lv, h in d["attempts_hist"].items():
            att[lv].update({int(x): n for x, n in h.items()})
        for k, v in d["cycles"].items():
            c = cyc[k]
            c[0] += v["n"]
            c[1] += v["mean"] * v["n"]
            c[2] = v["min"] if c[2] is None else min(c[2], v["min"])
            c[3] = v["max"] if c[3] is None else max(c[3], v["max"])
        mism += [dict(m, segment=s.stem) for m in d["mismatches"]]
        errs += [dict(e, segment=s.stem) for e in d["errors"]]
    jobs = {lv: tot["jobs"].get(lv, 0) for lv in ("44", "65", "87")}
    att_stats = {}
    for lv, h in att.items():
        n = sum(h.values())
        att_stats[lv] = {"n_sign": n, "mean_attempts": round(sum(a * c for a, c in h.items()) / n, 4) if n else None,
                         "max_attempts": max(h) if h else None, "hist": {str(a): h[a] for a in sorted(h)}}
    out = {
        "workstream": "simdiff", "claim": "C4", "campaign": campaign,
        "oracle": "mldsa-native v2.1.0 (tools/extref, AVX2 backend); classification third opinions: "
                  "pqcrystals-ref, golden/fips204_ref.py",
        "dut": "rtl/core/mcsa_core.sv, Verilator 4.038 + cocotb 1.9.2 (NUM_CTX=1 and NUM_CTX=2 models)",
        "segments": len(segs), "incomplete_segments": incomplete,
        "jobs_total": sum(jobs.values()), "jobs_per_level": jobs, "jobs_per_build": dict(per_kind),
        "mismatches_total": len(mism), "errors_total": len(errs),
        "mismatch_per_level": {lv: tot["mismatch"].get(lv, 0) for lv in ("44", "65", "87")},
        "mismatches": mism[:200], "errors": errs[:200],
        "cache_model_mismatch": dict(tot.get("cache_model_mismatch", {})),
        "counters": {k: dict(sorted(v.items())) for k, v in tot.items()},
        "attempts": att_stats,
        "fips204_expected_attempts": {"44": 4.25, "65": 5.10, "87": 3.85},
        "cycles": {k: {"n": v[0], "mean": round(v[1] / v[0], 1) if v[0] else None, "min": v[2], "max": v[3]}
                   for k, v in sorted(cyc.items())},
        "sim_cpu_seconds": round(wall, 1),
        "jobs_per_cpu_second": round(sum(jobs.values()) / wall, 4) if wall else None,
        "output_hash": chain.hexdigest(),
        "manifest": manifest(),
    }
    return out


def cmd_aggregate(a) -> int:
    out = aggregate(a.campaign)
    path = RES / f"summary_{a.campaign}.json"
    path.write_text(json.dumps(out, indent=1))
    print(json.dumps({k: out[k] for k in ("campaign", "segments", "jobs_total", "jobs_per_level", "jobs_per_build",
                                          "mismatches_total", "errors_total", "cache_model_mismatch",
                                          "jobs_per_cpu_second")}, indent=1))
    print(f"[simdiff] wrote {path}")
    return 0


def cmd_check(a) -> int:
    out = aggregate(a.campaign)
    (RES / f"summary_{a.campaign}.json").write_text(json.dumps(out, indent=1))
    c = out["counters"]
    problems = []
    if out["mismatches_total"] or out["errors_total"]:
        problems.append(f"{out['mismatches_total']} mismatches, {out['errors_total']} errors")
    if out["incomplete_segments"]:
        problems.append(f"incomplete segments {out['incomplete_segments']}")
    if out["cache_model_mismatch"]:
        problems.append(f"cache_hit model mismatches {out['cache_model_mismatch']}")
    for lv in ("44", "65", "87"):
        if out["jobs_per_level"][lv] < a.min_per_level:
            problems.append(f"ML-DSA-{lv}: {out['jobs_per_level'][lv]} < {a.min_per_level} jobs")
        for op in ("KEYGEN", "SIGN", "VERIFY"):
            if not c.get("jobs_op", {}).get(f"{op}:{lv}"):
                problems.append(f"no {op} job at ML-DSA-{lv}")
        for op in ("SIGN", "VERIFY"):
            for hm in ("hit", "miss"):
                if not c.get("cache", {}).get(f"{op}:{lv}:{hm}"):
                    problems.append(f"no {op} cache {hm} at ML-DSA-{lv}")
    if a.expect_segments:
        # every planned segment must have a JSON, and its latest progress entry must be clean
        names = set(range(a.expect_segments))
        have = {int(p.stem.rsplit("_", 1)[1]) for p in (RES / a.campaign).glob("seg_*.json")}
        if out["segments"] != a.expect_segments:
            problems.append(f"{out['segments']} segment JSONs, expected {a.expect_segments}")
        missing = sorted(n for n in names if n not in have)
        if missing:
            problems.append(f"missing segments {missing[:10]}")
        last: Dict[int, Dict[str, Any]] = {}
        prog = RES / f"progress_{a.campaign}.jsonl"
        if prog.exists():
            for line in prog.read_text().splitlines():
                if line.strip():
                    e = json.loads(line)
                    last[e["seg"]] = e
        unclean = sorted(i for i in range(a.expect_segments)
                         if not (i in last and last[i].get("done") and last[i].get("rc") == 0
                                 and last[i].get("xml_pass")))
        if unclean:
            problems.append(f"{len(unclean)} segments without a clean progress entry, e.g. {unclean[:10]}")
    if a.require_ctx2 and not out["jobs_per_build"].get("ctx2"):
        problems.append("no NUM_CTX=2 jobs")
    if not c.get("verify_expected"):
        problems.append("no Verify jobs")
    elif not any(k.endswith(":False") for k in c["verify_expected"]):
        problems.append("no expected-invalid Verify")
    if not c.get("uploads", {}).get("sk_upload") or not c.get("uploads", {}).get("sk_resident"):
        problems.append("sk residency paths not both exercised")
    print(f"[simdiff] {a.campaign}: {out['jobs_total']} jobs {out['jobs_per_level']} builds {out['jobs_per_build']} "
          f"mismatches {out['mismatches_total']} errors {out['errors_total']}")
    if problems:
        print("[simdiff] CHECK FAIL: " + "; ".join(problems))
        return 1
    print("[simdiff] CHECK PASS")
    return 0


def cmd_negctl(a) -> int:
    """Negative control: segment run with SIMDIFF_INJECT_HW_FLIP=0,1,2 must report exactly those 3 jobs as
    RTL-class mismatches (KeyGen, Sign, Verify of the directed prologue)."""
    os.environ["SIMDIFF_INJECT_HW_FLIP"] = "0,1,2"
    shutil.rmtree(RES / "negctl", ignore_errors=True)
    if not (BUILD["ctx1"] / "simdiff_ctx1").exists():
        build("ctx1")
    r = run_segment("negctl", "ctx1", 0, 8, True, 1800)
    d = json.loads(Path(str(seg_prefix("negctl", "ctx1", 0)) + ".json").read_text())
    got = sorted((m["idx"], m["op"], m["class"]) for m in d["mismatches"])
    want = [(0, "KEYGEN", "RTL"), (1, "SIGN", "RTL"), (2, "VERIFY", "RTL")]
    from ops.toolchain_manifest import manifest
    out = {"workstream": "simdiff", "test": "negative_control", "injected_jobs": [0, 1, 2], "detected": got,
           "segment_xml_pass": r["xml_pass"], "pass": got == [list(w) for w in want] or got == want,
           "njobs_done": d["njobs_done"], "manifest": manifest()}
    out["pass"] = [tuple(x) for x in got] == want and not r["xml_pass"] and d["njobs_done"] == 8
    (RES / "negative_control.json").write_text(json.dumps(out, indent=1))
    print(f"[simdiff] negative control detected {got}: {'PASS' if out['pass'] else 'FAIL'}")
    return 0 if out["pass"] else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--kinds", default="ctx1,ctx2")
    r = sub.add_parser("run")
    r.add_argument("--campaign", required=True)
    r.add_argument("--segments", type=int, required=True)
    r.add_argument("--seg-jobs", type=int, default=300)
    r.add_argument("--ctx2-seg-jobs", type=int, default=0, help="default: same as --seg-jobs")
    r.add_argument("--ctx2-every", type=int, default=20)
    r.add_argument("--workers", type=int, default=13)
    r.add_argument("--seg-timeout", type=int, default=6 * 3600)
    r.add_argument("--directed", type=int, default=1)
    r.add_argument("--rebuild", action="store_true")
    sub.add_parser("negctl")
    for name in ("aggregate", "check"):
        g = sub.add_parser(name)
        g.add_argument("--campaign", required=True)
        g.add_argument("--min-per-level", type=int, default=0)
        g.add_argument("--require-ctx2", type=int, default=1)
        g.add_argument("--expect-segments", type=int, default=0)
    a = ap.parse_args()
    if a.cmd == "build":
        for k in a.kinds.split(","):
            print(f"[simdiff] build {k} -> {build(k)}")
        return 0
    if a.cmd == "run":
        a.ctx2_seg_jobs = a.ctx2_seg_jobs or a.seg_jobs
        a.directed = bool(a.directed)
        return cmd_run(a)
    if a.cmd == "negctl":
        return cmd_negctl(a)
    return cmd_aggregate(a) if a.cmd == "aggregate" else cmd_check(a)


if __name__ == "__main__":
    sys.exit(main())
