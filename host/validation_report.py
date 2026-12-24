#!/usr/bin/env python3
"""Assemble docs/validation/summary.md from the raw Phase A result JSON (eval_plan.md §5).

Every number in the summary is read from docs/validation/results/**; nothing is typed by hand.
Usage: python3 host/validation_report.py [--out docs/validation/summary.md]
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Dict, List, Optional

REPO = Path(__file__).resolve().parents[1]
RES = REPO / "docs/validation/results"
LEVELS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]


def load(rel: str) -> Optional[Dict]:
    p = RES / rel
    return json.loads(p.read_text()) if p.exists() else None


def ok(b: bool) -> str:
    return "**met**" if b else "**not met**"


def sec_c1(out: List[str]) -> None:
    out.append("## C1: Conformance on the board (NIST ACVP + C2SP Wycheproof)\n")
    out.append("| Build | Vectors | Pass | Mismatch | Error | Expected reject on host precheck | Cache hits on Cold-A jobs |\n"
               "|---|---:|---:|---:|---:|---:|---:|\n")
    met = True
    for tag, f in (("NUM_CTX=1", "conformance_numctx1"), ("NUM_CTX=2 ctx0", "conformance_numctx2"),
                   ("NUM_CTX=2 ctx1", "conformance_numctx2_ctx1")):
        d = load(f"board_conf/{f}.json")
        if not d:
            continue
        t = d["totals"]
        met &= t["mismatch"] == 0 and t["error"] == 0 and t["vectors"] == 1466
        out.append(f"| {tag} | {t['vectors']} | {t['pass']} | {t['mismatch']} | {t['error']} | {t['host_reject']} | "
                   f"{t.get('hw_jobs_cache_hit_nonzero', 'n/a')} |\n")
    out.append(f"\nAcceptance (0 mismatches on all 1,466 vectors, both builds): {ok(met)}. A *host precheck* row "
               "is a vector whose expected result is *reject*, refused by the host before a job (e.g. context > 255 B); "
               "it counts as a pass of the expected outcome. Raw: `docs/validation/results/board_conf/`.\n\n")


def sec_c2(out: List[str]) -> None:
    out.append("## C2: Rejection-loop coverage (leancrypto vectors)\n")
    s = load("rejvec/sim_rejection.json")
    if s:
        out.append("Simulation (mcsa_core, Verilator 4.038), rejected attempts by reason:\n\n"
                   "| Level | Vectors | Mismatch | NORM_Z | LOWBITS_CHK | NORM_CT0 | HINT_CHK | MAKEHINT | Max attempts | Missing reasons |\n"
                   "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|\n")
        for l in LEVELS:
            v = s["per_level"][l]
            rc = v["reject_counts"]
            out.append(f"| {l} | {v['vectors']} | {v['mismatches']} | {rc.get('NORM_Z', 0)} | {rc.get('LOWBITS_CHK', 0)} | "
                       f"{rc.get('NORM_CT0', 0)} | {rc.get('HINT_CHK', 0)} | {rc.get('MAKEHINT', 0)} | {v['max_attempts']} | "
                       f"{', '.join(v.get('missing_reasons', [])) or '—'} |\n")
        mh = load("rejvec/makehint_directed.json")
        if mh:
            out.append(f"\nMAKEHINT is not reached by any vector's data path; directed injection run: "
                       f"`rejvec/makehint_directed.json` ({mh['passes']}/{mh['ran']} pass). "
                       "Structurally impossible reasons per level are explained in `rejvec/sim_rejection.json` → `notes`.\n")
    out.append("\nBoard (Cold-A; max rejected attempts before the accepted one, 44/65/87; every vector is also an end-to-end hint-FIFO regression):\n\n| Build | Vectors | Bit-exact | Attempts exact | Max rejected before accept |\n|---|---:|---:|---:|---:|\n")
    for tag, f in (("NUM_CTX=1", "rejection_numctx1"), ("NUM_CTX=2 ctx0", "rejection_numctx2"),
                   ("NUM_CTX=2 ctx1", "rejection_numctx2_ctx1")):
        d = load(f"board_rej/{f}.json")
        if not d:
            continue
        t = d.get("totals", {})
        ex = t["vectors"] - t["attempts_mismatch"]
        mx = "/".join(str(t["per_level"][l]["max_rejected_before_accept"]) for l in LEVELS)
        out.append(f"| {tag} | {t['vectors']}/{t['expected_vectors']} | {t['pass'] - t['sig_mismatch'] if t['mismatch'] == 0 else t['pass']} | "
                   f"{ex} | {mx} |\n")
    out.append("\nRaw: `docs/validation/results/{rejvec,board_rej}/`.\n\n")


def sec_c3(out: List[str]) -> None:
    out.append("## C3: Golden model vs external implementations\n")
    x = load("xcheck/xcheck_full.json")
    if not x:
        out.append("missing\n\n")
        return
    out.append(f"- Cases: {x['cases_per_level']:,} per level (target {x['target_per_level']:,}), seed `{x['seed'][:16]}…`, "
               f"implementations: {', '.join(x['impls'])}; independent external families: "
               f"{', '.join(x['independent_external_families'])}.\n- Verdict recorded by the campaign: **{x['verdict']}**. "
               "Per-operation disagreement counts and the negative-test breakdown (including the FIPS 204-consistent "
               "ExternalMu pk-t1 low-bit flips that all implementations accept) are in `xcheck/xcheck_full.json`.\n\n")


def sec_c4(out: List[str]) -> None:
    out.append("## C4: Random differential simulation (RTL vs mldsa-native)\n")
    d = load("simdiff/summary_full.json")
    if not d:
        out.append("missing\n\n")
        return
    jl = d["jobs_per_level"]
    met = d["mismatches_total"] == 0 and d["errors_total"] == 0 and min(jl.values()) >= 100000 and not d["incomplete_segments"]
    out.append("| Level | Jobs | KeyGen | Sign | Verify | Mismatch |\n|---|---:|---:|---:|---:|---:|\n")
    ops = d["counters"]["jobs_op"]
    for lv in ("44", "65", "87"):
        out.append(f"| ML-DSA-{lv} | {jl[lv]:,} | {ops.get('KEYGEN:' + lv, 0):,} | {ops.get('SIGN:' + lv, 0):,} | "
                   f"{ops.get('VERIFY:' + lv, 0):,} | {d['mismatch_per_level'][lv]} |\n")
    out.append(f"\nSegments {d['segments']}, jobs per build {d['jobs_per_build']}, errors {d['errors_total']}. "
               f"Acceptance (≥ 10⁵ jobs per level, 0 mismatches): {ok(met)}. Raw: `docs/validation/results/simdiff/`.\n\n")


def sec_c6(out: List[str]) -> None:
    out.append("## C6: Sign latency distribution on the board (CORE boundary, cycles)\n")
    out.append("| Build | Level | Mode | Jobs | Mean | p50 | p90 | p99 | Min | Max | Sig mismatch |\n"
               "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|\n")
    for n in (1, 2):
        d = load(f"board_perf/sign_dist_numctx{n}.json")
        if not d:
            continue
        for l in LEVELS:
            for mode in ("cold", "warm"):
                v = d["levels"][l][mode]
                c = v["cycles"]
                g = lambda k: f"{c[k]:,.0f}" if isinstance(c.get(k), (int, float)) else "n/a"
                out.append(f"| NUM_CTX={n} | {l} | {mode.capitalize()}-A | {v['jobs']:,} | {g('mean')} | {g('median')} | "
                           f"{g('p90')} | {g('p99')} | {g('min')} | {g('max')} | {v['sig_mismatches']} |\n")
    out.append("\nAttempts histograms and the goodness-of-fit against the FIPS 204 acceptance model are in "
               "`board_perf/sign_dist_numctx{1,2}.json`.\n\n")


def sec_c7(out: List[str]) -> None:
    out.append("## C7: Throughput and NUM_CTX=2 gain\n")
    d = load("board_perf/throughput_numctx2.json")
    if not d:
        out.append("missing\n\n")
        return
    out.append("| Level | Op | NUM_CTX=1 build ops/s | NUM_CTX=2 (both contexts) ops/s | Gain |\n|---|---|---:|---:|---:|\n")
    for l in LEVELS:
        for op, v in d["numctx2_gain"][l].items():
            a = v.get("numctx1_build")
            b = v.get("numctx2_all_ctx", v.get("numctx2_best"))
            gain = v.get("gain_vs_numctx1_build")
            if a is None or b is None:
                continue
            out.append(f"| {l} | {op} | {a:,.0f} | {b:,.0f} | {gain:.2f}× |\n" if gain else f"| {l} | {op} | {a:,.0f} | {b:,.0f} | n/a |\n")
    out.append("\nBoundary and window per row: `board_perf/throughput_numctx{1,2}.json` (BURST / host-driven, labelled).\n\n")


def sec_misc(out: List[str]) -> None:
    out.append("## C5, C8, C9 and supporting documents\n")
    rows = [
        ("C5 measurement boundaries", "docs/validation/measurement_boundaries.md", "compare/boundaries.json"),
        ("C5 end-to-end latency", "board_perf/e2e_numctx{1,2}.json", "board_perf/e2e_numctx1.json"),
        ("C8 comparison with prior work", "docs/validation/comparison.md", "compare/prior_work.json"),
        ("C9 toolchain + container", "docs/toolchain.md, docker/sim/", "docs/docker_sim_test.json"),
        ("Threat model", "docs/threat_model.md", None),
        ("Timing-source inventory", "docs/validation/timing_sources.md", "docs/timing_sources.json"),
        ("External oracles", "tools/extref/", "extref/oracle_selftest.json"),
    ]
    out.append("| Item | Document | Raw data present |\n|---|---|---|\n")
    for name, doc, raw in rows:
        present = "—" if raw is None else ("yes" if list(RES.glob(raw.replace("{1,2}", "1"))) else "**missing**")
        out.append(f"| {name} | `{doc}` | {present} |\n")
    out.append("\n")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=str(REPO / "docs/validation/summary.md"))
    a = ap.parse_args()
    out = ["# Phase A (P0) validation summary\n\n",
           "Generated by `host/validation_report.py` from `docs/validation/results/`. Claims, boundaries and acceptance "
           "criteria: [`eval_plan.md`](eval_plan.md). Independent audit: [`audit.md`](audit.md).\n\n"]
    for f in (sec_c1, sec_c2, sec_c3, sec_c4, sec_c6, sec_c7, sec_misc):
        try:
            f(out)
        except Exception as e:  # noqa: BLE001  — never hide a section silently
            out.append(f"\n> **{f.__name__} failed to render: {e!r}** — check the raw JSON schema.\n\n")
    Path(a.out).write_text("".join(out))
    print(f"wrote {a.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
