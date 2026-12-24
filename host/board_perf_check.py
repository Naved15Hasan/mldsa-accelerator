#!/usr/bin/env python3
"""Gate for the board_perf workstream (no board access): validates the result JSONs in
docs/validation/results/board_perf/ against eval_plan.md C5 (E2E), C6 and C7.

  sign_dist_<build>.json : >= --min-warm Warm-A and >= --min-cold Cold-A jobs per level, 0 signature
                           mismatches / verify failures / cache-flag failures, golden kappa check run with
                           0 mismatches, attempts GOF present, every latency number labelled CORE.
  throughput_<build>.json: KeyGen/Sign/Verify streams + 70/30 mix per level, NUM_CTX=2 gain section.
  e2e_<build>.json       : >= --min-e2e jobs per level per op, all correct and Cold-A.
  all                    : manifest present, bitstream SHA-256 == the current .bit, num_ctx == build.

Usage: python3 host/board_perf_check.py [--builds numctx1,numctx2] [--min-warm 10000 --min-cold 1000]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from host import board_perf_common as c  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--builds", default="numctx1,numctx2")
    ap.add_argument("--min-warm", type=int, default=10000)
    ap.add_argument("--min-cold", type=int, default=1000)
    ap.add_argument("--min-e2e", type=int, default=100)
    a = ap.parse_args()
    errs, notes = [], []

    def need(cond: bool, msg: str) -> None:
        if not cond:
            errs.append(msg)

    for b in a.builds.split(","):
        sha = c.sha256_file(c.BITSTREAMS[b])
        for kind in ("sign_dist", "throughput", "e2e"):
            p = c.RESULTS / f"{kind}_{b}.json"
            if not p.exists():
                errs.append(f"{p.name}: missing")
                continue
            r = json.loads(p.read_text())
            m = r.get("manifest", {})
            need(m.get("bitstream_sha256") == sha, f"{p.name}: bitstream SHA {m.get('bitstream_sha256')} != current {sha}")
            need(r.get("num_ctx") == c.BUILD_NUM_CTX[b], f"{p.name}: num_ctx {r.get('num_ctx')}")
            need(r.get("status") in ("PASS",), f"{p.name}: status {r.get('status')}")
            if kind == "sign_dist":
                gk = r.get("golden_kappa_check", {})
                need(gk.get("kappa_mismatches") == 0 and gk.get("checked", 0) == r["totals"]["jobs"],
                     f"{p.name}: golden kappa check {gk.get('kappa_mismatches')} mismatches / {gk.get('checked')} checked")
                t = r["totals"]
                need(t["mismatch"] == 0 and t["verify_fail"] == 0 and t["cache_fail"] == 0, f"{p.name}: totals {t}")
                for lvl in c.LEVELS:
                    L = r["levels"].get(c.params(lvl).name, {})
                    for ph, mn in (("warm", a.min_warm), ("cold", a.min_cold)):
                        n = L.get(ph, {}).get("jobs", 0)
                        need(n >= mn, f"{p.name}: ML-DSA-{lvl} {ph} {n} < {mn} jobs")
                        if ph in L:
                            at = L[ph]["attempts"]
                            need("chi2_p_value" in at and "histogram" in at, f"{p.name}: {lvl} {ph} no GOF")
                            notes.append(f"{b} ML-DSA-{lvl} {ph}: n={n} mean={L[ph]['cycles']['mean']:.0f} cyc "
                                         f"p99={L[ph]['cycles']['p99']:.0f} attempts {at['sample_mean']:.3f} vs "
                                         f"{at['expected_mean']} chi2 p={at['chi2_p_value']:.3f}")
                need(r.get("boundary", "").startswith("CORE"), f"{p.name}: boundary label")
            elif kind == "throughput":
                for lvl in c.LEVELS:
                    L = r["levels"].get(c.params(lvl).name)
                    if not L:
                        errs.append(f"{p.name}: ML-DSA-{lvl} missing")
                        continue
                    for k in ("keygen_ctx0", "verify_ctx0", "sign_ctx0", "mix_70v_30s"):
                        need(k in L["burst"] and L["burst"][k]["ops_per_s"] > 0, f"{p.name}: {lvl} burst {k}")
                    if c.BUILD_NUM_CTX[b] > 1:
                        for k in ("keygen_all_ctx", "verify_all_ctx", "sign_all_ctx"):
                            need(k in L["burst"], f"{p.name}: {lvl} burst {k}")
                    for k, h in L["host_driven"].items():
                        need(h["correct"] == h["jobs"], f"{p.name}: {lvl} host {k} {h['correct']}/{h['jobs']}")
                if c.BUILD_NUM_CTX[b] > 1:
                    g = r.get("numctx2_gain", {})
                    need(bool(g), f"{p.name}: no numctx2_gain")
                    for name, gl in g.items():
                        need("gain_vs_numctx1_build" in gl.get("mix_70v_30s", {}),
                             f"{p.name}: {name} mix gain vs NUM_CTX=1 build missing (run numctx1 first)")
                        notes.append(f"{b} {name} gain: " + ", ".join(
                            f"{op} x{gl[op].get('gain_vs_numctx1_build', float('nan')):.2f}"
                            for op in ("keygen", "sign", "verify", "mix_70v_30s")))
            else:
                for lvl in c.LEVELS:
                    T = r["table"].get(c.params(lvl).name, {})
                    for op in ("keygen", "sign", "verify"):
                        row = T.get(op)
                        if not row:
                            errs.append(f"{p.name}: {lvl} {op} missing")
                            continue
                        need(row["jobs"] >= a.min_e2e and row["correct"] == row["jobs"]
                             and row["cold_a_jobs"] == row["jobs"], f"{p.name}: {lvl} {op} {row['correct']}/"
                             f"{row['jobs']} correct, {row['cold_a_jobs']} cold")
    for n in notes:
        print("  " + n)
    if errs:
        print(f"[board_perf_check] FAIL ({len(errs)})")
        for e in errs:
            print("  - " + e)
        return 1
    print("[board_perf_check] PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
