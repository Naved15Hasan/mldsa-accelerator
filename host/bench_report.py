#!/usr/bin/env python3
"""Turn bench_cold_warm.py JSON + Vivado post-route utilization into a results table.

For every build and level it reports cycles, µs at the build clock and the
area-time products used by prior FPGA ML-DSA work (LUT x µs, DSP x µs, BRAM x µs),
for Cold-A (headline: Matrix-A regenerated from rho) and Warm-A (same key / same
public key, rho-cache hit) separately.

Usage:
  python3 host/bench_report.py --run docs/bench/cold_warm_numctx1.json:docs/bench/util_numctx1.rpt \
                               --run docs/bench/cold_warm_numctx2.json:docs/bench/util_numctx2.rpt \
                               [--md docs/bench/results.md]
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Dict, List


def parse_util(rpt: Path) -> Dict[str, float]:
    txt = rpt.read_text(errors="replace")

    def grab(label: str) -> float:
        m = re.search(r"^\|\s*" + re.escape(label) + r"\s*\|\s*([0-9.]+)\s*\|", txt, re.M)
        if not m:
            raise ValueError(f"{rpt}: no '{label}' row")
        return float(m.group(1))

    return {"lut": grab("Slice LUTs"), "ff": grab("Slice Registers"),
            "bram": grab("Block RAM Tile"), "dsp": grab("DSPs")}


def rows_for(res: Dict, area: Dict[str, float]) -> List[Dict]:
    mhz = float(res["clk_mhz"])
    out = []
    for lvl, r in res["levels"].items():
        ops = [("KeyGen", r["keygen"]["cold_cyc"], r["keygen"]["warm_cyc"], "1 vector")]
        s = r["sign"]
        ops.append(("Sign", s["cold_model_cyc"], s["warm_model_cyc"],
                    f"fit @ E[attempts]={s['expected_attempts']:.2f}, {len(s['vectors'])} vectors"))
        ops.append(("Verify", r["verify"]["cold_cyc"], r["verify"]["warm_cyc"], "1 vector"))
        for op, cold, warm, note in ops:
            for mode, cyc in (("Cold-A", cold), ("Warm-A", warm)):
                us = cyc / mhz
                out.append({"build": res["build_tag"], "num_ctx": res["num_ctx"], "level": lvl, "op": op,
                            "mode": mode, "cycles": round(cyc), "us": us,
                            "lut_us": area["lut"] * us, "dsp_us": area["dsp"] * us,
                            "bram_us": area["bram"] * us, "note": note})
    return out


def md_table(rows: List[Dict], mode: str) -> str:
    hdr = ("| Build | Level | Op | Cycles | µs | LUT·µs (×10⁶) | DSP·µs | BRAM·µs |\n"
           "|---|---|---|---:|---:|---:|---:|---:|\n")
    body = "".join(
        f"| {r['build']} | {r['level']} | {r['op']} | {r['cycles']:,} | {r['us']:.2f} | "
        f"{r['lut_us'] / 1e6:.3f} | {r['dsp_us']:,.0f} | {r['bram_us']:,.0f} |\n"
        for r in rows if r["mode"] == mode)
    return hdr + body


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--run", action="append", required=True, help="bench.json:post_route_util.rpt")
    ap.add_argument("--md", default=None)
    a = ap.parse_args()

    rows, areas = [], []
    for spec in a.run:
        js, rpt = spec.split(":", 1)
        res = json.loads(Path(js).read_text())
        area = parse_util(Path(rpt))
        areas.append((res["build_tag"], res["num_ctx"], res["clk_mhz"], area))
        rows += rows_for(res, area)

    md = ["## Area (post-route, XC7A100T-1)\n",
          "| Build | NUM_CTX | Clock | LUT | FF | DSP | BRAM tiles |\n|---|---:|---:|---:|---:|---:|---:|\n"]
    md += [f"| {b} | {n} | {mhz:.0f} MHz | {ar['lut']:,.0f} | {ar['ff']:,.0f} | {ar['dsp']:.0f} | {ar['bram']:g} |\n"
           for b, n, mhz, ar in areas]
    md.append("\n## Cold-A (headline: Matrix A expanded from rho on every job)\n\n")
    md.append(md_table(rows, "Cold-A"))
    md.append("\n## Warm-A (same key / same public key: rho-cache hit, Matrix A reused)\n\n")
    md.append(md_table(rows, "Warm-A"))
    md.append("\nSign cycles are the least-squares fit `base + per_attempt × attempts` over all deterministic "
              "ACVP vectors, evaluated at the FIPS 204 expected attempt count. KeyGen and Verify use one ACVP "
              "vector each (fixed-latency operations). Area-time products use whole-design post-route area "
              "(including the UART/MMIO shell) for every operation.\n")
    text = "".join(md)
    print(text)
    if a.md:
        Path(a.md).write_text(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
