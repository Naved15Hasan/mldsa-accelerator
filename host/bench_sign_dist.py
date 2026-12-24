#!/usr/bin/env python3
"""On-board ML-DSA Sign latency distribution (eval_plan.md claim C6, workstream board_perf).

Per level and per build: >= 10^4 Warm-A Sign jobs (a few random keys, sk uploaded once per key) and
>= 10^3 Cold-A Sign jobs (Matrix-A rho tag invalidated before every job, several random keys), each with
a random message (length spread 0..1024 B, 70 % <= 64 B) and a random context (0..32 B), through the
external/pure interface with the on-chip Mu-Gen (ctx || msg streamed, ext_mu_mode=0). 75 % deterministic,
25 % hedged with a random rnd written to META_RND_POLY.

Every signature is read back and checked inline:
  * bit-exact against mldsa-native v2.1.0 (tools/extref) sign(level, sk, msg, ctx, rnd), and
  * mldsa-native verify(pk, msg, ctx, sig) == True.
After the board run, the HW attempts counter (final_kappa / l + 1) is checked for every job against the
final kappa of the golden-model Sign trace (golden/fips204_ref.py), in 4 worker processes.

Latency boundary: CORE (HPM total_cyc, job_start accepted -> job_done, all inputs on chip). Wall time
per job (perf_counter_ns, host side, upload + job + readback) is logged too, labelled E2E.

Output: docs/validation/results/board_perf/sign_dist_<build>.json (+ .jsonl.gz per-job log).
Checkpointed (<out>.partial.jsonl, bound to the bitstream SHA-256), resumable.

Usage (under the board lock, bitstream already flashed):
  python3 host/bench_sign_dist.py --build numctx1 [--warm-jobs 10000 --cold-jobs 1000] [--max-hours 3]
  python3 host/bench_sign_dist.py --build numctx1 --finalize-only
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import random
import shutil
import sys
import time
import traceback
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from host import board_perf_common as c  # noqa: E402
from host.board_perf_common import d, ref  # noqa: E402
from ops.toolchain_manifest import manifest  # noqa: E402


def key_xi(seed: str, lvl: int, phase: str, key: int) -> bytes:
    return hashlib.sha256(f"board_perf|{seed}|{lvl}|{phase}|{key}".encode()).digest()


def job_rng(seed: str, lvl: int, phase: str, key: int, idx: int) -> random.Random:
    return random.Random(f"board_perf|{seed}|{lvl}|{phase}|{key}|{idx}")


def tasks(a) -> List[Tuple[int, str, int, int]]:
    """(lvl, phase, key, n_jobs); ordered so a time-limited run stays balanced over the levels."""
    out: List[Tuple[int, str, int, int]] = []
    cold_per_key = -(-a.cold_jobs // a.cold_keys)
    warm_per_key = -(-a.warm_jobs // a.warm_keys)
    for lvl in a.levels:
        for k in range(a.cold_keys):
            n = min(cold_per_key, a.cold_jobs - k * cold_per_key)
            if n > 0:
                out.append((lvl, "cold", k, n))
    for k in range(a.warm_keys):
        for lvl in a.levels:
            n = min(warm_per_key, a.warm_jobs - k * warm_per_key)
            if n > 0:
                out.append((lvl, "warm", k, n))
    return out


class SignRunner:
    def __init__(self, drv: d.McsaBoardDriver) -> None:
        self.drv = drv
        self.ext = c.ext()

    def load_key(self, lvl: int, xi: bytes) -> Tuple[bytes, bytes]:
        pk, sk = self.ext.keygen(lvl, xi)
        if not self.drv.unpack_sk(sk, c.params(lvl), strict=1):
            raise RuntimeError(f"ML-DSA-{lvl}: strict sk unpack failed for a valid key")
        return pk, sk

    def sign_job(self, lvl: int, pk: bytes, sk: bytes, msg: bytes, ctx: bytes, rnd: bytes, cold: bool
                 ) -> Dict[str, Any]:
        p = c.params(lvl)
        drv, cl = self.drv, self.drv.client
        hedged = rnd != bytes(32)
        t0 = time.perf_counter_ns()
        ops = c.write_bytes_ops(d.BANK_META, d.META_RND_POLY, rnd) if hedged else []
        cl.batch_ops(ops + c.mu_ops(ctx + msg, ext_mu_mode=0, ctx_len=len(ctx)))
        c.wait_mu_done(cl)
        pre = c.write_bytes_ops(c.BANK_MAT_A, 0, b"\x00" * 8) if cold else []
        st, hpm = c.run_job_fast(drv, "sign", lvl, hedged=hedged, pre_ops=pre)
        sig = c.read_sig(drv, p)
        t1 = time.perf_counter_ns()
        exp = self.ext.sign(lvl, sk, msg, ctx, rnd)
        return {"kappa": st.final_kappa, "attempts": st.final_kappa // p.l + 1, "cyc": int(hpm["total_cyc"]),
                "spec": int(hpm["spec_hits"]), "cache_hit": int(st.cache_hit), "match": sig == exp,
                "verify_ok": bool(self.ext.verify(lvl, pk, msg, ctx, sig)),
                "sig_sha256": hashlib.sha256(sig).hexdigest()[:16], "wall_ns": t1 - t0}


def load_ckpt(path: Path, bit_sha: str) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    recs = []
    with open(path) as f:
        for i, line in enumerate(f):
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue   # torn last line after a crash
            if r.get("_session"):
                continue
            if r.get("_header"):
                if r["bitstream_sha256"] != bit_sha:
                    raise SystemExit(f"{path}: checkpoint is for bitstream {r['bitstream_sha256']}, not {bit_sha}; "
                                     "move it away to start over")
                continue
            recs.append(r)
    return recs


def run_board(a, bit: Path, bit_sha: str, ckpt: Path) -> Dict[str, Any]:
    done = load_ckpt(ckpt, bit_sha)
    have: Dict[Tuple[int, str, int], int] = {}
    for r in done:
        if r["phase"] in ("cold", "warm"):
            kk = (r["lvl"], r["phase"], r["key"])
            have[kk] = max(have.get(kk, 0), r["idx"] + 1)
    ser, cl, drv, num_ctx, port = c.open_board(a.port)
    if num_ctx != c.BUILD_NUM_CTX[a.build]:
        raise SystemExit(f"board reports NUM_CTX={num_ctx}, build {a.build} expects {c.BUILD_NUM_CTX[a.build]}")
    runner = SignRunner(drv)
    fh = open(ckpt, "a")
    if not done:
        fh.write(json.dumps({"_header": True, "build": a.build, "bitstream": str(bit), "bitstream_sha256": bit_sha,
                             "seed": a.seed, "started": time.strftime("%Y-%m-%dT%H:%M:%S")}) + "\n")
    t_start = time.monotonic()
    deadline = t_start + a.max_hours * 3600 if a.max_hours else None
    n_new, errors, fails = 0, 0, 0
    stopped_early = False
    print(f"[sign_dist] {a.build} NUM_CTX={num_ctx} port={port} resume={len(done)} jobs", flush=True)
    try:
        for lvl, phase, key, n_jobs in tasks(a):
            start_idx = have.get((lvl, phase, key), 0)
            if start_idx >= n_jobs:
                continue
            if deadline and time.monotonic() > deadline:
                stopped_early = True
                break
            xi = key_xi(a.seed, lvl, phase, key)
            pk, sk = runner.load_key(lvl, xi)
            primed = phase == "cold"
            idx = start_idx
            while idx < n_jobs:
                if deadline and time.monotonic() > deadline:
                    stopped_early = True
                    break
                rng = job_rng(a.seed, lvl, phase, key, idx)
                msg, ctx = c.rand_msg_ctx(rng)
                hedged = rng.random() < a.hedged_frac
                rnd = rng.randbytes(32) if hedged else bytes(32)
                try:
                    if not primed:
                        # first job after the key upload is Cold-A by construction (new rho): log, exclude from Warm-A
                        pr = runner.sign_job(lvl, pk, sk, msg, ctx, rnd, cold=False)
                        rec = {"lvl": lvl, "phase": "warm_prime", "key": key, "idx": idx, **pr,
                               "mlen": len(msg), "clen": len(ctx), "hedged": hedged,
                               "msg": msg.hex(), "ctx": ctx.hex(), "rnd": rnd.hex() if hedged else ""}
                        fh.write(json.dumps(rec) + "\n")
                        primed = True
                        if not (pr["match"] and pr["verify_ok"]):
                            fails += 1
                    res = runner.sign_job(lvl, pk, sk, msg, ctx, rnd, cold=(phase == "cold"))
                except Exception as e:  # noqa: BLE001
                    errors += 1
                    print(f"[sign_dist] ERROR ML-DSA-{lvl} {phase} key={key} idx={idx}: {e!r}", flush=True)
                    traceback.print_exc()
                    if errors > a.max_errors:
                        raise
                    try:
                        ser.reset_input_buffer()
                    except Exception:  # noqa: BLE001
                        pass
                    time.sleep(0.5)
                    drv.reset_and_check()
                    pk, sk = runner.load_key(lvl, xi)
                    primed = phase == "cold"
                    continue
                rec = {"lvl": lvl, "phase": phase, "key": key, "idx": idx, **res, "mlen": len(msg),
                       "clen": len(ctx), "hedged": hedged, "msg": msg.hex(), "ctx": ctx.hex(),
                       "rnd": rnd.hex() if hedged else ""}
                expect_hit = 0 if phase == "cold" else 1
                rec["cache_ok"] = res["cache_hit"] == expect_hit
                if not (res["match"] and res["verify_ok"] and rec["cache_ok"]):
                    fails += 1
                    print(f"[sign_dist] FAIL {json.dumps(rec)}", flush=True)
                fh.write(json.dumps(rec) + "\n")
                n_new += 1
                idx += 1
                if n_new % 500 == 0:
                    fh.flush()
                    os.fsync(fh.fileno())
                    el = time.monotonic() - t_start
                    print(f"[sign_dist] {a.build} +{n_new} jobs ({len(done) + n_new} total), {el:.0f}s, "
                          f"{el / n_new * 1e3:.1f} ms/job, fails={fails}, errors={errors} | ML-DSA-{lvl} {phase} "
                          f"key={key} idx={idx}/{n_jobs}", flush=True)
            if stopped_early:
                break
    finally:
        fh.flush()
        os.fsync(fh.fileno())
        fh.close()
        ser.close()
    el = time.monotonic() - t_start
    info = {"new_jobs": n_new, "errors": errors, "fails": fails, "elapsed_s": el,
            "ms_per_job": (el / n_new * 1e3) if n_new else None, "stopped_early": stopped_early}
    with open(ckpt, "a") as fh2:
        fh2.write(json.dumps({"_session": True, "ended": time.strftime("%Y-%m-%dT%H:%M:%S"), **info}) + "\n")
    return {"new_jobs": n_new, "errors": errors, "fails": fails, "elapsed_s": el,
            "ms_per_job": (el / n_new * 1e3) if n_new else None, "stopped_early": stopped_early}


def golden_check(a, recs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """HW attempts counter vs golden-model Sign trace final kappa, every job."""
    sks: Dict[Tuple[int, str, int], str] = {}
    im = c.ext()
    args = []
    for r in recs:
        ph = "cold" if r["phase"] == "cold" else "warm"
        kk = (r["lvl"], ph, r["key"])
        if kk not in sks:
            sks[kk] = im.keygen(r["lvl"], key_xi(a.seed, r["lvl"], ph, r["key"]))[1].hex()
        args.append((r["lvl"], sks[kk], r["msg"], r["ctx"], r["rnd"] or "00" * 32))
    t0 = time.monotonic()
    with ProcessPoolExecutor(max_workers=a.workers) as ex:
        kap = list(ex.map(c.golden_kappa, args, chunksize=64))
    mism = [(r["lvl"], r["phase"], r["key"], r["idx"], r["kappa"], k) for r, k in zip(recs, kap) if r["kappa"] != k]
    return {"checked": len(recs), "kappa_mismatches": len(mism), "examples": mism[:20],
            "elapsed_s": time.monotonic() - t0, "workers": a.workers}


def sessions(ckpt: Path) -> List[Dict[str, Any]]:
    out = []
    if ckpt.exists():
        for line in open(ckpt):
            if '"_session"' in line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return out


def _sw_args(seed: str, lvl: int, n_keys: int) -> List[Tuple[int, str, str, str, str]]:
    im = c.ext()
    out = []
    for k in range(n_keys):
        sk = im.keygen(lvl, key_xi(seed, lvl, "swctl", k))[1]
        msg, ctx = c.rand_msg_ctx(job_rng(seed, lvl, "swctl", k, 0))
        out.append((lvl, sk.hex(), msg.hex(), ctx.hex(), "00" * 32))
    return out


def software_control(a) -> Dict[str, Any]:
    """Golden-model attempts with one random message for each of many random keys (no board): tests whether
    the population over keys follows the geometric model with the FIPS 204 E[attempts]."""
    res: Dict[str, Any] = {"keys_per_level": a.sw_keys, "messages_per_key": 1}
    with ProcessPoolExecutor(max_workers=a.workers) as ex:
        for lvl in a.levels:
            kap = list(ex.map(c.golden_kappa, _sw_args(a.seed, lvl, a.sw_keys), chunksize=32))
            res[c.params(lvl).name] = c.attempts_gof([k // c.L_PARAM[lvl] + 1 for k in kap], c.EXPECTED_ATTEMPTS[lvl])
    return res


def key_homogeneity(rs: List[Dict[str, Any]], lvl: int) -> Dict[str, Any]:
    """Per-key attempts mean / GOF and a chi-square contingency test of attempts-bin x key independence."""
    from scipy import stats
    keys = sorted({r["key"] for r in rs})
    edges = [1, 2, 3, 4, 5, 6, 8, 11, 10 ** 9]
    table, per_key = [], {}
    for k in keys:
        att = [r["attempts"] for r in rs if r["key"] == k]
        table.append([sum(1 for x in att if lo <= x < hi) for lo, hi in zip(edges[:-1], edges[1:])])
        g = c.attempts_gof(att, c.EXPECTED_ATTEMPTS[lvl])
        per_key[str(k)] = {"n": len(att), "mean_attempts": g["sample_mean"], "chi2_p_value": g["chi2_p_value"],
                           "mean_p_value": g["mean_p_value"]}
    cols = [j for j in range(len(edges) - 1) if sum(row[j] for row in table) > 0]
    tab = [[row[j] for j in cols] for row in table]
    out: Dict[str, Any] = {"per_key": per_key, "bins": [[edges[j], edges[j + 1] - 1] for j in cols]}
    if len(keys) > 1:
        chi2, pv, dof, _ = stats.chi2_contingency(tab)
        out.update({"contingency_chi2": float(chi2), "dof": int(dof), "p_value": float(pv)})
    return out


def finalize(a, bit: Path, bit_sha: str, ckpt: Path, run_info: Dict[str, Any]) -> Dict[str, Any]:
    recs = load_ckpt(ckpt, bit_sha)
    gk = golden_check(a, recs) if not a.skip_golden else {"skipped": True}
    out: Dict[str, Any] = {
        "workstream": "board_perf", "claim": "C6", "build": a.build, "num_ctx": c.BUILD_NUM_CTX[a.build],
        "boundary": "CORE (HPM total_cyc, job_start accepted -> job_done; sk, rnd and mu already on chip); "
                    "wall_ms is E2E per job (host perf_counter_ns: rnd+msg upload, Mu-Gen, job, HPM read, sig readback)",
        "clk_mhz": d.CLK_FREQ_MHZ, "seed": a.seed,
        "targets": {"warm_jobs_per_level": a.warm_jobs, "cold_jobs_per_level": a.cold_jobs,
                    "warm_keys": a.warm_keys, "cold_keys": a.cold_keys, "hedged_frac": a.hedged_frac},
        "inputs": "random messages 0-1024 B (70% <=64 B, 25% 65-256 B, 5% 257-1024 B), ctx 0-32 B (50% empty), "
                  "external/pure interface, on-chip Mu-Gen (ext_mu_mode=0)",
        "checker": {"bit_exact": "mldsa-native v2.1.0 sign(level, sk, msg, ctx, rnd) (tools/extref)",
                    "verify": "mldsa-native verify(pk, msg, ctx, sig)",
                    "attempts": "golden/fips204_ref.py Sign trace final_kappa", "extref_pins": c.extref_pins(),
                    "extref_selfcheck": c.extref_selfcheck()},
        "software_control": software_control(a) if not a.skip_golden else {"skipped": True},
        "run": run_info, "board_sessions": sessions(ckpt), "golden_kappa_check": gk, "levels": {},
    }
    tot = {"jobs": 0, "mismatch": 0, "verify_fail": 0, "cache_fail": 0}
    for lvl in a.levels:
        p = c.params(lvl)
        L: Dict[str, Any] = {}
        for phase in ("warm", "cold"):
            rs = [r for r in recs if r["lvl"] == lvl and r["phase"] == phase]
            if not rs:
                continue
            cyc = [r["cyc"] for r in rs]
            att = [r["attempts"] for r in rs]
            by_att: Dict[str, Any] = {}
            for k in sorted(set(att)):
                by_att[str(k)] = c.summary([r["cyc"] for r in rs if r["attempts"] == k])
            mism = sum(1 for r in rs if not r["match"])
            vf = sum(1 for r in rs if not r["verify_ok"])
            cf = sum(1 for r in rs if not r.get("cache_ok", True))
            tot["jobs"] += len(rs)
            tot["mismatch"] += mism
            tot["verify_fail"] += vf
            tot["cache_fail"] += cf
            cs = c.summary(cyc)
            L[phase] = {
                "jobs": len(rs), "keys": len({r["key"] for r in rs}), "hedged_jobs": sum(1 for r in rs if r["hedged"]),
                "sig_mismatches": mism, "verify_failures": vf, "cache_flag_failures": cf,
                "cache_hit_expected": 1 if phase == "warm" else 0,
                "cycles": cs, "latency_us": {k: (v / d.CLK_FREQ_MHZ if k != "n" else v) for k, v in cs.items()},
                "attempts": c.attempts_gof(att, c.EXPECTED_ATTEMPTS[lvl]),
                "cycles_vs_attempts_fit": c.linfit(att, cyc),
                "cycles_by_attempts": by_att,
                "key_homogeneity": key_homogeneity(rs, lvl),
                "spec_hits": c.summary([r["spec"] for r in rs]),
                "msg_len": c.summary([r["mlen"] for r in rs]), "ctx_len": c.summary([r["clen"] for r in rs]),
                "wall_ms_per_job": c.summary([r["wall_ns"] / 1e6 for r in rs]),
                "core_derived_ops_per_s": c.CLK_HZ / cs["mean"],
            }
            f = L[phase]["cycles_vs_attempts_fit"]
            L[phase]["model_cycles_at_expected_attempts"] = f["base"] + f["per_attempt"] * c.EXPECTED_ATTEMPTS[lvl]
        prime = [r for r in recs if r["lvl"] == lvl and r["phase"] == "warm_prime"]
        L["warm_prime_jobs"] = {"jobs": len(prime), "sig_mismatches": sum(1 for r in prime if not r["match"]),
                                "note": "first job after each sk upload in the Warm-A phase (new rho -> Cold-A); "
                                        "checked but excluded from the Warm-A statistics"}
        tot["jobs"] += len(prime)
        tot["mismatch"] += L["warm_prime_jobs"]["sig_mismatches"]
        if "warm" in L and "cold" in L:
            L["cold_minus_warm_mean_cyc"] = L["cold"]["cycles"]["mean"] - L["warm"]["cycles"]["mean"]
        out["levels"][p.name] = L
    out["totals"] = tot
    enough = all(out["levels"].get(c.params(l).name, {}).get("warm", {}).get("jobs", 0) >= 10000
                 and out["levels"].get(c.params(l).name, {}).get("cold", {}).get("jobs", 0) >= 1000 for l in c.LEVELS)
    clean = (tot["mismatch"] == 0 and tot["verify_fail"] == 0 and tot["cache_fail"] == 0
             and gk.get("kappa_mismatches", 1) == 0)
    out["status"] = ("PASS" if enough else "PARTIAL") if clean else "FAIL"
    out["manifest"] = manifest(bitstream=str(bit), build_tag=a.build.upper())
    jpath = c.RESULTS / f"sign_dist_{a.build}.json"
    jpath.write_text(json.dumps(out, indent=1) + "\n")
    gz = c.RESULTS / f"sign_dist_{a.build}.jsonl.gz"
    with open(ckpt, "rb") as fi, gzip.open(gz, "wb") as fo:
        shutil.copyfileobj(fi, fo)
    print(f"[sign_dist] wrote {jpath} status={out['status']} totals={tot} golden={gk.get('kappa_mismatches')}")
    for name, L in out["levels"].items():
        for ph in ("warm", "cold"):
            if ph in L:
                s, at = L[ph]["cycles"], L[ph]["attempts"]
                print(f"  {name} {ph}: n={s['n']} mean={s['mean']:.0f} med={s['median']:.0f} p90={s['p90']:.0f} "
                      f"p99={s['p99']:.0f} min={s['min']:.0f} max={s['max']:.0f} sd={s['stddev']:.0f} cyc | "
                      f"attempts mean={at['sample_mean']:.3f} (E={at['expected_mean']}) chi2={at['chi2']:.1f}/"
                      f"{at['chi2_dof']} p={at['chi2_p_value']:.3f}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--build", required=True, choices=sorted(c.BITSTREAMS))
    ap.add_argument("--bitstream", default=None)
    ap.add_argument("--port", default=None)
    ap.add_argument("--levels", default="44,65,87")
    ap.add_argument("--warm-jobs", type=int, default=10000)
    ap.add_argument("--cold-jobs", type=int, default=1000)
    ap.add_argument("--warm-keys", type=int, default=4)
    ap.add_argument("--cold-keys", type=int, default=10)
    ap.add_argument("--hedged-frac", type=float, default=0.25)
    ap.add_argument("--seed", default="v1")
    ap.add_argument("--max-hours", type=float, default=0.0)
    ap.add_argument("--max-errors", type=int, default=20)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--sw-keys", type=int, default=3000, help="software-control keys per level (golden model)")
    ap.add_argument("--tag", default="", help="suffix for a pilot run's checkpoint (not the final result)")
    ap.add_argument("--finalize-only", action="store_true")
    ap.add_argument("--skip-golden", action="store_true")
    a = ap.parse_args()
    a.levels = tuple(int(x) for x in a.levels.split(","))
    bit = Path(a.bitstream) if a.bitstream else c.BITSTREAMS[a.build]
    bit_sha = c.sha256_file(bit)
    c.RESULTS.mkdir(parents=True, exist_ok=True)
    ckpt = c.RESULTS / f"sign_dist_{a.build}{a.tag}.partial.jsonl"
    c.extref_selfcheck()
    run_info: Dict[str, Any] = {"finalize_only": True}
    if not a.finalize_only:
        run_info = run_board(a, bit, bit_sha, ckpt)
        print(f"[sign_dist] board run: {run_info}", flush=True)
    if a.tag:
        print("[sign_dist] pilot tag set: not finalizing")
        return 0
    out = finalize(a, bit, bit_sha, ckpt, run_info)
    return 0 if out["status"] in ("PASS", "PARTIAL") else 1


if __name__ == "__main__":
    sys.exit(main())
